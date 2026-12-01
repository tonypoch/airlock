import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { access, mkdir, mkdtemp, open, lstat, readFile, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { oci, platform as validPlatform } from './classify';
import { IntegrityError, type Adapter, type Signal } from './admission';
import type { Policy } from './config';
import { run } from './process';
import { trivy } from './trivy';
import { startStagedRegistry } from './oci-registry';

type Options = {skopeo?:string; docker?:string; scanner?:typeof trivy; certDir?:string; accountHome?:string};
type Descriptor = {digest:string; size:number; mediaType?:string; platform?:{os:string; architecture:string; variant?:string}};
const digest = (data:Uint8Array) => `sha256:${createHash('sha256').update(data).digest('hex')}`;
const isDigest = (v:unknown):v is string => typeof v === 'string' && /^sha256:[a-f0-9]{64}$/.test(v);
const manifests = ['application/vnd.oci.image.manifest.v1+json','application/vnd.docker.distribution.manifest.v2+json'];
const indexes = ['application/vnd.oci.image.index.v1+json','application/vnd.docker.distribution.manifest.list.v2+json'];
function descriptor(v:any):v is Descriptor { return v && isDigest(v.digest) && Number.isSafeInteger(v.size) && v.size >= 0 && v.urls === undefined; }
function parse(data:Buffer):any { try { const v = JSON.parse(data.toString('utf8')); if (!v || typeof v !== 'object' || Array.isArray(v)) throw 0; return v; } catch { throw new IntegrityError('Invalid JSON'); } }
async function dockerImage(socket:string, name:string, signal:AbortSignal):Promise<any | null> {
  return await new Promise((resolve,reject) => {
    const req = httpRequest({socketPath:socket, path:`/images/${encodeURIComponent(name)}/json`, signal}, response => {
      if (response.statusCode === 404) { response.resume(); resolve(null); return; }
      if (response.statusCode !== 200) { response.resume(); reject(new Error('Docker inspect unavailable')); return; }
      const chunks:Buffer[] = []; let size = 0;
      response.on('data', (chunk:Buffer) => { size += chunk.length; if (size > 16*1024*1024) response.destroy(new Error('Docker inspect too large')); else chunks.push(chunk); });
      response.on('error',reject);
      response.on('end',() => { try { resolve(JSON.parse(Buffer.concat(chunks).toString())); } catch (e) { reject(e); } });
    });
    req.on('error',reject); req.end();
  });
}
async function verifyBlob(path:string, desc:Descriptor) {
  const hash = createHash('sha256'); let size = 0;
  for await (const chunk of createReadStream(path)) { size += chunk.length; if (size > desc.size) throw new IntegrityError('Descriptor mismatch'); hash.update(chunk); }
  if (size !== desc.size || `sha256:${hash.digest('hex')}` !== desc.digest) throw new IntegrityError('Descriptor mismatch');
}
async function firstExisting(paths:string[]) {
  for (const path of paths) { try { await access(path); return path; } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; } }
  return undefined;
}
function normalize(source:string) {
  if (!oci(source)) throw new Error('Invalid image reference');
  const [name, pinned] = source.split('@');
  const slash = name.lastIndexOf('/');
  const colon = name.lastIndexOf(':');
  if (pinned && colon <= slash) throw new Error('Digest-only reference unsupported');
  const tagged = colon > slash ? name : `${name}:latest`;
  const repo = tagged.slice(0, tagged.lastIndexOf(':'));
  const parts = repo.split('/');
  let registry = parts.length > 1 && (parts[0] === 'localhost' || /[.:]/.test(parts[0]) || parts[0].startsWith('[')) ? parts.shift()! : 'docker.io';
  if (registry === 'index.docker.io') registry = 'docker.io';
  if (registry === 'docker.io' && parts.length === 1) parts.unshift('library');
  return {registry, repo:`${registry}/${parts.join('/')}`, source:tagged + (pinned ? `@${pinned}` : ''), pinned};
}
export function ociDestinationKey(source:string) {
  const ref = normalize(source), destination = ref.source.split('@')[0];
  return `${ref.repo}:${destination.slice(destination.lastIndexOf(':') + 1)}`;
}
function verify(data:Buffer, desc:Descriptor) { if (data.length !== desc.size || digest(data) !== desc.digest) throw new IntegrityError('Descriptor mismatch'); }
async function verifyStage(dir:string, selected:Descriptor) {
  try {
    const manifest = await readFile(join(dir,'manifest.json')); verify(manifest, selected);
    const m = parse(manifest);
    if (m.schemaVersion !== 2 || !manifests.includes(m.mediaType) || (selected.mediaType && selected.mediaType !== m.mediaType) || !descriptor(m.config) || !Array.isArray(m.layers) || !m.layers.every(descriptor)) throw new IntegrityError('Invalid image manifest');
    const config = await readFile(join(dir,m.config.digest.slice(7))); verify(config,m.config);
    for (const layer of m.layers) await verifyBlob(join(dir,layer.digest.slice(7)),layer);
    return {manifest:m, config:parse(config), configBytes:config};
  } catch (error) {
    if (error instanceof IntegrityError) throw error;
    throw new IntegrityError('Staged content unavailable');
  }
}
// Hash archive entries in bounded chunks without extracting untrusted paths.
async function verifyArchive(path:string, configBytes:Buffer, config:any, signal:AbortSignal) {
  const file = await open(path, 'r');
  const files = new Map<string,string>();
  let manifest:Buffer | undefined, offset = 0;
  const buffer = Buffer.alloc(64 * 1024);
  const read = async (position:number, length:number) => {
    if (signal.aborted) throw new Error('Cancelled');
    let done = 0;
    while (done < length) {
      const {bytesRead} = await file.read(buffer, done, length - done, position + done);
      if (!bytesRead) throw new Error('Incomplete archive');
      done += bytesRead;
      if (signal.aborted) throw new Error('Cancelled');
    }
  };
  try {
    while (true) {
      await read(offset,512);
      const h = buffer.subarray(0,512);
      if (h.every(v => v === 0)) break;
      const text = (b:Buffer) => b.toString('utf8').replace(/\0.*$/s,'');
      const name = text(h.subarray(0,100)), prefix = text(h.subarray(345,500));
      const sizeText = text(h.subarray(124,136)).trim();
      if (!/^[0-7]+$/.test(sizeText)) throw new Error('Unsupported archive');
      const size = parseInt(sizeText,8), full = prefix ? `${prefix}/${name}` : name;
      if (!Number.isSafeInteger(size) || !Number.isSafeInteger(offset + 512 + Math.ceil(size/512)*512)) throw new Error('Invalid archive');
      const regular = h[156] === 0 || h[156] === 48;
      if (regular && (!full || files.has(full))) throw new Error('Invalid archive');
      if (regular && full === 'manifest.json' && size > 16 * 1024 * 1024) throw new Error('Archive manifest too large');
      const hash = createHash('sha256'), parts:Buffer[] = [];
      for (let at = 0; at < size;) {
        const n = Math.min(buffer.length, size - at);
        await read(offset + 512 + at,n);
        if (regular) { hash.update(buffer.subarray(0,n)); if (full === 'manifest.json') parts.push(Buffer.from(buffer.subarray(0,n))); }
        at += n;
      }
      if (regular) { files.set(full, `sha256:${hash.digest('hex')}`); if (full === 'manifest.json') manifest = Buffer.concat(parts); }
      offset += 512 + Math.ceil(size/512)*512;
    }
  } finally { await file.close(); }
  if (!manifest) throw new Error('Missing archive manifest');
  let entries:any; try { entries = JSON.parse(manifest.toString()); } catch { throw new Error('Invalid archive manifest'); }
  if (!Array.isArray(entries) || entries.length !== 1 || typeof entries[0]?.Config !== 'string' || !Array.isArray(entries[0].Layers) || !entries[0].Layers.every((x:unknown) => typeof x === 'string')) throw new Error('Invalid archive manifest');
  if (files.get(entries[0].Config) !== digest(configBytes)) throw new IntegrityError('Archive config mismatch');
  const ids = config.rootfs?.diff_ids;
  if (!Array.isArray(ids) || !ids.every(isDigest) || ids.length !== entries[0].Layers.length) throw new IntegrityError('Invalid rootfs');
  for (let i=0;i<ids.length;i++) { const layer = files.get(entries[0].Layers[i]); if (!layer) throw new Error('Missing archive layer'); if (layer !== ids[i]) throw new IntegrityError('Archive layer mismatch'); }
}
export function ociAdapter(policy:Policy, options:Options = {}):Adapter {
  return async (request, signal) => {
    if (request.kind !== 'oci' || (request.platform && !validPlatform(request.platform))) throw new Error('Invalid OCI request');
    const ref = normalize(request.source);
    const host = process.env.DOCKER_HOST;
    if ((host && !host.startsWith('unix:///')) || (host && process.env.DOCKER_CONTEXT)) throw new Error('Remote or ambiguous daemon unsupported');
    const dockerEnv:Record<string,string> = {HOME:homedir(), PATH:'/usr/bin:/bin', LANG:'C'};
    for (const key of ['DOCKER_HOST','DOCKER_CONTEXT','DOCKER_CONFIG','DOCKER_API_VERSION','XDG_RUNTIME_DIR']) if (process.env[key]) dockerEnv[key] = process.env[key]!;
    let pinnedHost:string | undefined, ensureDaemon:(() => Promise<void>) | undefined;
    const command = async (argv:[string,...string[]], env:Record<string,string>, s:AbortSignal) => { if (pinnedHost && argv[0] === (options.docker ?? '/usr/bin/docker')) { await ensureDaemon!(); argv = [argv[0],'--host',pinnedHost,...argv.slice(1)]; } const r = await run(argv,{cwd:homedir(),env,signal:s,timeoutMs:60_000,maxBytes:16*1024*1024}); if (r.code !== 0) throw new Error('Command failed'); return r.stdout; };
    const docker = options.docker ?? '/usr/bin/docker';
    if (!docker.startsWith('/')) throw new Error('Invalid docker path');
    const context = host ? undefined : JSON.parse(await command([docker,'context','inspect'],dockerEnv,signal));
    const endpoint = host ?? (Array.isArray(context) && context.length === 1 ? context[0]?.Endpoints?.docker?.Host : undefined);
    if (typeof endpoint !== 'string' || !endpoint.startsWith('unix:///') || endpoint.includes('?') || endpoint.includes('#')) throw new Error('Remote daemon unsupported');
    const socket = endpoint.slice('unix://'.length);
    const canonicalSocket = await realpath(socket);
    if (!(await stat(canonicalSocket)).isSocket()) throw new Error('Invalid daemon socket');
    ensureDaemon = async () => {
      if (await realpath(socket) !== canonicalSocket || !(await stat(canonicalSocket)).isSocket()) throw new Error('Docker daemon socket changed');
    };
    const inspectImage = async (name:string, s:AbortSignal) => { await ensureDaemon!(); return await dockerImage(socket,name,s); };
    pinnedHost = endpoint;
    dockerEnv.DOCKER_HOST = endpoint;
    delete dockerEnv.DOCKER_CONTEXT;
    const info = JSON.parse(await command([docker,'info','--format','{{json .}}'],dockerEnv,signal));
    const target = request.platform ?? `${String(info.OSType).toLowerCase()}/${String(info.Architecture).replace(/^x86_64$/,'amd64').replace(/^aarch64$/,'arm64')}`;
    if (!validPlatform(target)) throw new Error('Invalid daemon platform');
    const dir = await mkdtemp(join(tmpdir(),'prescan-oci-'));
    const stage = join(dir,'stage'); const archive = join(dir,'scan.tar');
    let owned = true, cleanupFailed = false, committed = false;
    const dispose = async () => { if (owned) { owned = false; try { await rm(dir,{recursive:true,force:true}); } catch { cleanupFailed = true; } } if (cleanupFailed) throw new Error(committed ? 'Published image cleanup failed' : 'Cleanup failed'); };
    try {
      const registries = join(dir,'registries.conf'); await writeFile(registries,'unqualified-search-registries = []\n');
      const configHome = join(dir,'config');
      const dropins = join(configHome,'containers','registries.conf.d');
      await mkdir(dropins,{recursive:true});
      let systemDropins:string[] = [];
      try { systemDropins = await readdir('/etc/containers/registries.conf.d'); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; }
      for (const name of systemDropins) if (name.endsWith('.conf')) await writeFile(join(dropins,name),'');
      const home = process.env.HOME && isAbsolute(process.env.HOME) ? process.env.HOME : homedir();
      const userConfig = process.env.XDG_CONFIG_HOME && isAbsolute(process.env.XDG_CONFIG_HOME) ? process.env.XDG_CONFIG_HOME : join(home,'.config');
      const configPaths = [join(userConfig,'containers','registries.conf'),join(home,'.config','containers','registries.conf'),join(homedir(),'.config','containers','registries.conf'),'/etc/containers/registries.conf'];
      for (const base of [join(userConfig,'containers','registries.conf.d'),join(home,'.config','containers','registries.conf.d'),join(homedir(),'.config','containers','registries.conf.d'),'/etc/containers/registries.conf.d']) {
        try { for (const name of await readdir(base)) if (name.endsWith('.conf')) configPaths.push(join(base,name)); }
        catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; }
      }
      for (const path of new Set(configPaths)) {
        try {
          const text = await readFile(path,'utf8');
          let aliases = false;
          for (const line of text.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            if (trimmed === '[aliases]') { aliases = true; continue; }
            if (aliases && /^"[^"]+"\s*=\s*"[^"]+"\s*(?:#.*)?$/.test(trimmed)) continue;
            throw new Error('Custom registry controls unsupported');
          }
        } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; }
      }
      const signaturePolicy = await firstExisting([join(home,'.config','containers','policy.json'),'/etc/containers/policy.json']);
      if (!signaturePolicy) throw new Error('Registry trust policy unavailable');
      const policyBytes = await readFile(signaturePolicy);
      const rules = parse(policyBytes);
      const dockerRules = rules.transports?.docker ?? {};
      if (!dockerRules || typeof dockerRules !== 'object' || Array.isArray(dockerRules)) throw new Error('Unsupported trust policy');
      for (const [scope,requirements] of Object.entries(dockerRules)) {
        const slash = scope.lastIndexOf('/');
        if (scope.includes('@') || /^index\.docker\.io(?:\/|$)/.test(scope) || (slash >= 0 ? scope.lastIndexOf(':') > slash : scope.includes(':') && !/:\d+$/.test(scope))) throw new Error('Tag, digest or alias trust policy unsupported');
        if (!Array.isArray(requirements) || requirements.some((r:any) => r?.type !== 'reject' && r?.type !== 'insecureAcceptAnything')) throw new Error('Signature trust policy unsupported');
      }
      if (!Array.isArray(rules.default) || rules.default.some((r:any) => r?.type !== 'reject' && r?.type !== 'insecureAcceptAnything')) throw new Error('Signature trust policy unsupported');
      const policySnapshot = join(dir,'upstream-policy.json');
      await writeFile(policySnapshot,policyBytes,{mode:0o600});
      const localPolicy = join(dir,'local-policy.json');
      await writeFile(localPolicy,JSON.stringify({default:[{type:'reject'}],transports:{dir:{'':[{type:'insecureAcceptAnything'}]}}}));
      const signatureDir = await firstExisting([join(userConfig,'containers','registries.d'),join(home,'.config','containers','registries.d'),'/etc/containers/registries.d']);
      const certDir = options.certDir ?? join(dir,'certs');
      if (!options.certDir) await mkdir(certDir);
      const isolation = ['--registries-conf',registries,'--policy',policySnapshot,...(signatureDir ? ['--registries.d',signatureDir] : [])];
      const isolatedRuntime = join(dir,'runtime');
      await mkdir(join(isolatedRuntime,'containers'),{recursive:true});
      await mkdir(join(dir,'.docker'),{recursive:true});
      const runtime = process.env.XDG_RUNTIME_DIR;
      const authSources = [
        ...(runtime && isAbsolute(runtime) ? [[join(runtime,'containers','auth.json'),join(isolatedRuntime,'containers','auth.json')]] : []),
        [join(home,'.docker','config.json'),join(dir,'.docker','config.json')]
      ];
      for (const [source,destination] of authSources) {
        try { await writeFile(destination,await readFile(source),{mode:0o600}); }
        catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; }
      }
      const skopeoEnv:Record<string,string> = {HOME:dir, PATH:'/usr/bin:/bin', LANG:'C', XDG_CONFIG_HOME:configHome, XDG_RUNTIME_DIR:isolatedRuntime};
      const skopeo = options.skopeo ?? '/usr/bin/skopeo';
      if (!skopeo.startsWith('/')) throw new Error('Invalid skopeo path');
      const tls = ['--tls-verify=true', '--cert-dir',certDir];
      const raw = Buffer.from(await command([skopeo,...isolation,'inspect','--raw',...tls,`docker://${ref.pinned ? `${ref.repo}@${ref.pinned}` : ref.source}`],skopeoEnv,signal));
      const topDigest = digest(raw); if (ref.pinned && ref.pinned !== topDigest) throw new IntegrityError('Pinned digest mismatch');
      const top = parse(raw); let selected:Descriptor;
      if (indexes.includes(top.mediaType)) {
        if (top.schemaVersion !== 2 || !Array.isArray(top.manifests)) throw new IntegrityError('Invalid index');
        const [os,arch,variant] = target.split('/');
        const matches = top.manifests.filter((d:any) => descriptor(d) && manifests.includes(d.mediaType ?? '') && d.platform?.os === os && d.platform?.architecture === arch && (variant === undefined || d.platform?.variant === variant));
        if (matches.length !== 1) throw new Error('Platform unavailable or ambiguous');
        selected = matches[0];
      } else {
        if (!manifests.includes(top.mediaType)) throw new Error('Unsupported manifest');
        selected = {digest:topDigest,size:raw.length,mediaType:top.mediaType};
      }
      const selectedRaw = selected.digest === topDigest ? raw : Buffer.from(await command([skopeo,...isolation,'inspect','--raw',...tls,`docker://${ref.repo}@${selected.digest}`],skopeoEnv,signal));
      verify(selectedRaw,selected);
      const selectedManifest = parse(selectedRaw);
      if (selectedManifest.schemaVersion !== 2 || !manifests.includes(selectedManifest.mediaType) || selectedManifest.mediaType !== selected.mediaType || !descriptor(selectedManifest.config) || !Array.isArray(selectedManifest.layers) || !selectedManifest.layers.every(descriptor)) throw new IntegrityError('Invalid image manifest');
      await command([skopeo,...isolation,'copy','--preserve-digests','--src-tls-verify=true','--src-cert-dir',certDir,`docker://${ref.repo}@${selected.digest}`,`dir:${stage}`],skopeoEnv,signal);
      const checked = await verifyStage(stage,selected);
      const [os,arch,variant] = target.split('/');
      if (checked.config.os !== os || checked.config.architecture !== arch || (variant !== undefined && checked.config.variant !== variant)) throw new IntegrityError('Platform mismatch');
      const artifact = {kind:'oci' as const,id:selected.digest,source:request.source,destination:ref.source.split('@')[0]};
      return {artifact, inspect:async (s:AbortSignal) => {
        let scanSignals:Signal[];
        try {
          await command([skopeo,'--registries-conf',registries,'--policy',localPolicy,'copy',`dir:${stage}`,`docker-archive:${archive}:staged:scan`],skopeoEnv,s);
          await verifyArchive(archive,checked.configBytes,checked.config,s);
          scanSignals = await (options.scanner ?? trivy)('image',archive,s);
        } catch (e) { scanSignals = [{severity:e instanceof IntegrityError ? 'block' : 'confirm',code:e instanceof IntegrityError ? 'integrity-mismatch' : 'scanner-unavailable'}]; }
        return [...scanSignals, ...(!policy.trustedRegistries.includes(ref.registry) ? [{severity:'confirm' as const,code:'untrusted-origin'}] : [])];
      }, publish:async (s:AbortSignal) => {
        // The lock coordinates prescan publishers; unrelated same-UID Docker clients remain outside its scope.
        const destinationKey = ociDestinationKey(request.source);
        if (!process.getuid) throw new Error('Invalid lock directory');
        const uid = process.getuid();
        let account = options.accountHome;
        if (account === undefined) {
          const result = await run(['/usr/bin/getent','passwd',String(uid)],{cwd:'/',env:{PATH:'/usr/bin:/bin',LANG:'C'},signal:s,timeoutMs:60_000,maxBytes:65536});
          const fields = result.stdout.trim().split(':');
          if (result.code !== 0 || fields.length !== 7 || fields[2] !== String(uid)) throw new Error('Invalid account');
          account = fields[5];
        }
        if (!account || !isAbsolute(account) || account.split('/').some(part => part === '.' || part === '..')) throw new Error('Invalid lock directory');
        let root = '/';
        const filesystemRoot = await lstat(root);
        if (!filesystemRoot.isDirectory() || filesystemRoot.isSymbolicLink() || (filesystemRoot.uid !== 0 && filesystemRoot.uid !== uid) || (filesystemRoot.mode & 0o022)) throw new Error('Invalid lock directory');
        for (const component of account.split('/').filter(Boolean)) {
          root = join(root,component);
          const entry = await lstat(root);
          const stickyRoot = entry.uid === 0 && (entry.mode & 0o1000) !== 0;
          if (!entry.isDirectory() || entry.isSymbolicLink() || (entry.uid !== 0 && entry.uid !== uid) || ((entry.mode & 0o022) && !stickyRoot)) throw new Error('Invalid lock directory');
        }
        const homeEntry = await lstat(root);
        if (homeEntry.uid !== uid || (homeEntry.mode & 0o022)) throw new Error('Invalid lock directory');
        for (const component of ['.local','state','omp-prescan','oci-locks']) {
          root = join(root,component);
          try { await mkdir(root,{mode:0o700}); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e; }
          const entry = await lstat(root);
          if (!entry.isDirectory() || entry.isSymbolicLink() || entry.uid !== process.getuid() || (entry.mode & 0o022)) throw new Error('Invalid lock directory');
        }
        const lock = join(root,createHash('sha256').update(`${process.getuid()}:${canonicalSocket}:${destinationKey}`).digest('hex'));
        await mkdir(lock,{mode:0o700});
        try {
          if (await inspectImage(artifact.destination,s)) throw new Error('Destination tag already exists');
          await verifyStage(stage,selected);
          const registry = await startStagedRegistry(stage,{digest:selected.digest,mediaType:checked.manifest.mediaType},s);
          const transport = `${registry.address}/staged/image@${selected.digest}`;
          let attempted = false;
          try {
            const previous = await inspectImage(checked.manifest.config.digest,s) ?? await inspectImage(selected.digest,s);
            if (previous && !(previous.RepoTags?.length || previous.RepoDigests?.length)) throw new Error('Existing untagged image cannot be preserved safely');
            if (await inspectImage(transport,s)) throw new IntegrityError('Transport reference already exists');
            attempted = true;
            await command([docker,'pull',transport],dockerEnv,s);
            const image = JSON.parse(await command([docker,'image','inspect',transport],dockerEnv,s));
            const entry = Array.isArray(image) && image.length === 1 ? image[0] : null;
            if (!entry || ![checked.manifest.config.digest,selected.digest].includes(entry.Id) || !Array.isArray(entry.RepoDigests) || !entry.RepoDigests.includes(transport) || entry.Os !== checked.config.os || entry.Architecture !== checked.config.architecture || !entry.RootFS || (entry.RootFS.Layers !== undefined && !Array.isArray(entry.RootFS.Layers)) || JSON.stringify(entry.RootFS.Layers ?? []) !== JSON.stringify(checked.config.rootfs?.diff_ids)) throw new IntegrityError('Docker image mismatch');
            if (await inspectImage(artifact.destination,s)) throw new Error('Destination tag already exists');
            await command([docker,'tag',transport,artifact.destination],dockerEnv,s);
            committed = true;
          } finally { registry.close(); if (attempted) { try { await command([docker,'image','rm',transport],dockerEnv,new AbortController().signal); } catch { cleanupFailed = true; } } }
        } finally { try { await rm(lock,{recursive:true,force:true}); } catch { cleanupFailed = true; } }
      }, dispose};
    } catch (error) {
      if (error instanceof IntegrityError && !signal.aborted) {
        return {artifact:{kind:'oci' as const,id:ref.pinned ?? request.source,source:request.source,destination:ref.source.split('@')[0]}, inspect:async () => [{severity:'block' as const,code:'integrity-mismatch'}], publish:async () => { throw error; }, dispose};
      }
      await dispose(); throw error;
    }
  };
}
