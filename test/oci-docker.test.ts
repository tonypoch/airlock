import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { createServer, connect, type Server } from 'node:net';
import { ociAdapter as createOciAdapter } from '../src/oci';
import { interpretTrivy } from '../src/trivy';
import { admit, admitWithTimeouts, IntegrityError } from '../src/admission';

const host = process.env.AIRLOCK_TEST_DOCKER_HOST;
const sha = (data:Uint8Array) => `sha256:${createHash('sha256').update(data).digest('hex')}`;
const deps = process.env.AIRLOCK_TEST_DEPS ? resolve(process.env.AIRLOCK_TEST_DEPS) : undefined;
const trivyBin = deps ? join(deps, 'usr/bin/trivy') : '/usr/bin/trivy';
const trivyCache = deps ? join(deps, 'trivy-cache') : join(process.env.HOME ?? tmpdir(), '.cache/airlock/trivy');
const skopeoBin = deps ? join(deps, 'usr/bin/skopeo') : '/usr/bin/skopeo';
function tar(name:string, content:Buffer) {
  const h = Buffer.alloc(512); h.write(name,0); h.write('0000644\0',100); h.write('0000000\0',108); h.write('0000000\0',116); h.write(content.length.toString(8).padStart(11,'0')+'\0',124); h.write('00000000000\0',136); h.fill(32,148,156); h[156]=48; h.write('ustar\0',257); h.write('00',263); h.write([...h].reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148);
  return Buffer.concat([h,content,Buffer.alloc((512-content.length%512)%512),Buffer.alloc(1024)]);
}
function image(architecture:string, value:string) {
  const layer = tar('root/.env',Buffer.from(value)); const compressed = gzipSync(layer);
  const config = Buffer.from(JSON.stringify({architecture,os:'linux',rootfs:{type:'layers',diff_ids:[sha(layer)]},config:{},history:[{created_by:'fixture'}]}));
  const desc = (b:Buffer, mediaType:string) => ({mediaType,size:b.length,digest:sha(b)});
  const manifest = Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.docker.distribution.manifest.v2+json',config:desc(config,'application/vnd.docker.container.image.v1+json'),layers:[desc(compressed,'application/vnd.docker.image.rootfs.diff.tar.gzip')]}));
  return {config,compressed,manifest,descriptor:{...desc(manifest,'application/vnd.docker.distribution.manifest.v2+json'),platform:{os:'linux',architecture}}};
}
async function exec(argv:string[], env:Record<string,string>) {
  const proc = Bun.spawn(argv,{env,stdout:'pipe',stderr:'pipe'}); const [out,err,code] = await Promise.all([new Response(proc.stdout).text(),new Response(proc.stderr).text(),proc.exited]);
  if (code) throw new Error(`${argv[0]} failed: ${err}`); return out;
}

test.skipIf(!host)('TLS multi-platform image is scanned before digest-pinned publication to an isolated daemon', async () => {
  if (!host!.startsWith('unix:///')) throw new Error('test daemon must be an explicit Unix socket');
  const dir = await mkdtemp(join(tmpdir(),'oci-docker-test-'));
  const ociAdapter = (policy:Parameters<typeof createOciAdapter>[0], options:NonNullable<Parameters<typeof createOciAdapter>[1]>) => createOciAdapter(policy,{...options,accountHome:dir});
  const env = {HOME:dir,PATH:'/usr/bin:/bin',LANG:'C',DOCKER_HOST:host!,DOCKER_API_VERSION:'1.56'};
  const before = {...process.env}; let server:ReturnType<typeof Bun.serve> | undefined;
  try {
    await mkdir(join(dir,'.config','containers','registries.conf.d'),{recursive:true});
    await mkdir(join(dir,'xdg','containers'),{recursive:true});
    await mkdir(join(dir,'runtime','containers'),{recursive:true});
    await writeFile(join(dir,'.config','containers','policy.json'), JSON.stringify({default:[{type:'reject'}]}));
    await writeFile(join(dir,'xdg','containers','policy.json'), JSON.stringify({default:[{type:'insecureAcceptAnything'}]}));
    process.env.HOME = dir; process.env.XDG_CONFIG_HOME = join(dir,'xdg'); process.env.XDG_RUNTIME_DIR = join(dir,'runtime');
    await exec(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(dir,'key.pem'),'-out',join(dir,'ca.crt'),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost'],env);
    const first = image('amd64',await readFile(join(dir,'key.pem'),'utf8'));
    const second = image('arm64','fixture arm64\n');
    const emptyConfig = Buffer.from(JSON.stringify({architecture:'amd64',os:'linux',rootfs:{type:'layers',diff_ids:[]},config:{},history:[]}));
    const emptyManifest = Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.docker.distribution.manifest.v2+json',config:{mediaType:'application/vnd.docker.container.image.v1+json',size:emptyConfig.length,digest:sha(emptyConfig)},layers:[]}));
    const index = Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.docker.distribution.manifest.list.v2+json',manifests:[first.descriptor,second.descriptor]}));
    const blobs = new Map<string,Buffer>(); for (const i of [first,second]) for (const b of [i.config,i.compressed]) blobs.set(sha(b),b);
    blobs.set(sha(emptyConfig),emptyConfig);
    const foreign = Buffer.from(JSON.stringify({...JSON.parse(first.manifest.toString()),layers:[{...JSON.parse(first.manifest.toString()).layers[0],urls:['https://example.invalid/layer']}]}));
    let tag = index, authRequired = false;
    server = Bun.serve({hostname:'127.0.0.1',port:0,tls:{key:await readFile(join(dir,'key.pem')),cert:await readFile(join(dir,'ca.crt'))},fetch(req) {
      if (authRequired && req.headers.get('authorization') !== `Basic ${Buffer.from('fixture:secret').toString('base64')}`) return new Response(null,{status:401,headers:{'WWW-Authenticate':'Basic realm="fixture"'}});
      const p = new URL(req.url).pathname;
      if (p === '/v2/' || p === '/v2') return new Response(null,{headers:{'Docker-Distribution-Api-Version':'registry/2.0'}});
      if (p.startsWith('/v2/fixture/image/manifests/')) { const key = p.split('/').pop(); const body = key === 'latest' ? tag : key === 'bad' || key === 'tamper' || key === 'containerd' || key === 'concurrent' || key === 'restart' || key === 'cleanup' || key === 'cleanup-bad' || key === 'timeout' ? index : key === 'empty' || key === sha(emptyManifest) ? emptyManifest : key === 'foreign' ? foreign : key === sha(index) ? index : key === sha(first.manifest) ? first.manifest : key === sha(second.manifest) ? second.manifest : undefined; if (!body) return new Response(null,{status:404}); const media = JSON.parse(body.toString()).mediaType; return new Response(req.method === 'HEAD' ? null : body,{headers:{'Content-Type':media,'Content-Length':String(body.length),'Docker-Content-Digest':sha(body)}}); }
      if (p.startsWith('/v2/fixture/image/blobs/')) { const b=blobs.get(p.split('/').pop()!); return b ? new Response(req.method === 'HEAD' ? null : new Uint8Array(b),{headers:{'Content-Length':String(b.length),'Docker-Content-Digest':sha(b)}}) : new Response(null,{status:404}); }
      return new Response(null,{status:404});
    }});
    const registry = `127.0.0.1:${server.port}`;
    process.env.DOCKER_HOST = host!; process.env.DOCKER_API_VERSION = '1.56'; delete process.env.DOCKER_CONTEXT;
    const source = `${registry}/fixture/image:latest`;
    let sawFinding = false;
    const scanner = async (_kind:'fs'|'image', path:string) => {
      const report = await exec([trivyBin,'--config=','--cache-dir',trivyCache,'image','--input',path,'--scanners','secret','--offline-scan','--skip-db-update','--skip-java-db-update','--format','json','--secret-config='],{HOME:dir,PATH:'/usr/bin:/bin',LANG:'C'});
      const signals = interpretTrivy(report); sawFinding = signals.some(s=>s.code === 'secret-found'); return signals;
    };
    const wrapper = join(dir,'skopeo');
    await writeFile(wrapper, `#!/bin/sh\n\"${skopeoBin}\" --debug \"$@\" 2>>\"${join(dir,'skopeo.log')}\"\n`);
    await chmod(wrapper,0o700);
    const adapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,certDir:dir,scanner});
    await expect(adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    const policyFile = join(dir,'.config','containers','policy.json');
    const allowFile = join(dir,'allow-policy.json');
    await writeFile(allowFile,JSON.stringify({default:[{type:'insecureAcceptAnything'}]}));
    const changingSkopeo = join(dir,'changing-skopeo');
    await writeFile(changingSkopeo,`#!/bin/sh\ncp "${allowFile}" "${policyFile}"\nexec "${skopeoBin}" "$@"\n`);
    await chmod(changingSkopeo,0o700);
    const changingAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:changingSkopeo,certDir:dir,scanner});
    await expect(changingAdapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    expect(JSON.parse(await readFile(policyFile,'utf8')).default[0].type).toBe('insecureAcceptAnything');
    await writeFile(join(dir,'.config','containers','policy.json'), JSON.stringify({default:[{type:'reject'}],transports:{docker:{[registry]:[{type:'insecureAcceptAnything'}]}}}));
    const mirror = join(dir,'.config','containers','registries.conf.d','mirror.conf');
    await writeFile(mirror,'[[ registry ]]\nprefix = "127.0.0.1"\nlocation = "127.0.0.1:1"\n');
    await expect(adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    await rm(mirror);
    authRequired = true;
    await expect(adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    await writeFile(join(dir,'runtime','containers','auth.json'),JSON.stringify({auths:{[registry]:{auth:Buffer.from('fixture:secret').toString('base64')}}}));
    await mkdir(join(dir,'.docker'),{recursive:true});
    await writeFile(join(dir,'.docker','config.json'),JSON.stringify({auths:{[registry]:{auth:Buffer.from('fixture:secret').toString('base64')}}}));
    await writeFile(join(dir,'runtime','containers','auth.json'),JSON.stringify({auths:{'unrelated.test':{auth:Buffer.from('other:secret').toString('base64')}}}));
    const fallbackStage = await adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    await fallbackStage.dispose();
    await writeFile(join(dir,'runtime','containers','auth.json'),JSON.stringify({auths:{[registry]:{auth:Buffer.from('fixture:secret').toString('base64')}}}));
    const scopedPolicy = join(dir,'.config','containers','policy.json');
    await writeFile(scopedPolicy,JSON.stringify({default:[{type:'insecureAcceptAnything'}],transports:{docker:{[source]:[{type:'reject'}]}}}));
    await expect(adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    await writeFile(scopedPolicy,JSON.stringify({default:[{type:'reject'}],transports:{docker:{[registry]:[{type:'insecureAcceptAnything'}]}}}));
    const foreignStage = await adapter({kind:'oci',source:`${registry}/fixture/image:foreign`,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { expect((await foreignStage.inspect(new AbortController().signal)).some(s => s.code === 'integrity-mismatch')).toBe(true); } finally { await foreignStage.dispose(); }
    let staged;
    try { staged = await adapter({kind:'oci',source:`${source}@${sha(index)}`,cwd:dir,platform:'linux/amd64'},new AbortController().signal); }
    catch (e) { throw new Error(`${e}: ${await readFile(join(dir,'skopeo.log'),'utf8')}`); }
    expect(await readFile(join(dir,'skopeo.log'),'utf8')).not.toContain('Loading registries configuration \"/etc/containers/registries.conf');
    await expect(exec(['/usr/bin/docker','image','inspect',sha(first.config)],env)).rejects.toThrow();
    const outcome = await admit(async () => staged, {kind:'oci',source,cwd:dir,platform:'linux/amd64'}, {id:'fixture',confirm:async (_artifact,reasons) => {
      expect(sawFinding).toBe(true); expect(reasons).toContain('secret-found');
      await expect(exec(['/usr/bin/docker','image','inspect',sha(first.config)],env)).rejects.toThrow();
      tag = second.manifest; return true;
    }}, async () => {});
    expect(outcome.status).toBe('published');
    const result = JSON.parse(await exec(['/usr/bin/docker','image','inspect',source],env));
    expect(result[0].Id).toBe(sha(first.config));
    expect((result[0].RepoDigests ?? []).some((d:string) => d.includes('/staged/image@'))).toBe(false);
    tag = index;
    const timeoutSource = `${registry}/fixture/image:timeout`;
    const timeoutAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,certDir:dir,scanner:async (_kind,_path,signal) => { const {promise,resolve} = Promise.withResolvers<void>(); signal.addEventListener('abort',() => resolve(),{once:true}); if (signal.aborted) resolve(); await promise; throw new Error('timeout'); }});
    const timeoutStage = await timeoutAdapter({kind:'oci',source:timeoutSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    let confirmed = false;
    const timed = await admitWithTimeouts(async () => timeoutStage,{kind:'oci',source:timeoutSource,cwd:dir,platform:'linux/amd64'},{id:'timeout',confirm:async (_artifact,reasons) => { confirmed = true; expect(reasons).toContain('inspection-unavailable'); return false; }},async () => {},{phaseMs:1000,confirmMs:1000});
    expect(confirmed).toBe(true); expect(timed.status).toBe('denied');
    const cleanupDocker = join(dir,'cleanup-docker');
    const cleanupTransport = join(dir,'cleanup-transport');
    await writeFile(cleanupDocker, `#!/bin/sh\n[ "$1" = --host ] && { export DOCKER_HOST="$2"; shift 2; }\n[ "$1" = pull ] && printf '%s' "$2" > "${cleanupTransport}"\n[ "$1:$2" = image:rm ] && exit 1\nif [ "$1:$2" = image:inspect ] && [ -f "${dir}/bad-cleanup" ]; then /usr/bin/docker "$@" | "${process.execPath}" -e 'let s="";process.stdin.on("data",x=>s+=x).on("end",()=>{const v=JSON.parse(s);v[0].RepoDigests=[];process.stdout.write(JSON.stringify(v))})'; exit $?; fi\nexec /usr/bin/docker "$@"\n`);
    await chmod(cleanupDocker,0o700);
    const cleanupAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,docker:cleanupDocker,certDir:dir,scanner:async () => []});
    const cleanupSource = `${registry}/fixture/image:cleanup`;
    const cleanupOutcome = await admit(cleanupAdapter,{kind:'oci',source:cleanupSource,cwd:dir,platform:'linux/amd64'},{id:'cleanup',confirm:async () => true},async () => {});
    expect(cleanupOutcome.status).toBe('published'); expect(cleanupOutcome.reasons).toContain('disposal-error');
    expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',cleanupSource],env))[0].Id).toBe(sha(first.config));
    await exec(['/usr/bin/docker','image','rm',await readFile(cleanupTransport,'utf8')],env);
    await writeFile(join(dir,'bad-cleanup'),'');
    const cleanupBadSource = `${registry}/fixture/image:cleanup-bad`;
    const cleanupBad = await admit(cleanupAdapter,{kind:'oci',source:cleanupBadSource,cwd:dir,platform:'linux/amd64'},{id:'cleanup-bad',confirm:async () => true},async () => {});
    expect(cleanupBad.status).toBe('blocked'); expect(cleanupBad.reasons).toContain('integrity-mismatch'); expect(cleanupBad.reasons).toContain('disposal-error');
    await exec(['/usr/bin/docker','image','rm',await readFile(cleanupTransport,'utf8')],env);
    const existing = await adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await expect(existing.publish(new AbortController().signal)).rejects.toThrow(); } finally { await existing.dispose(); }
    expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',source],env))[0].Id).toBe(sha(first.config));
    const containerdDocker = join(dir,'containerd-docker');
    await writeFile(containerdDocker, `#!/bin/sh\n[ "$1" = --host ] && { export DOCKER_HOST="$2"; shift 2; }\ncase "$1:$2:$3" in image:inspect:*/staged/image@*) /usr/bin/docker "$@" | "${process.execPath}" -e 'let s="";process.stdin.on("data",x=>s+=x).on("end",()=>{const v=JSON.parse(s);v[0].Id="${sha(first.manifest)}";process.stdout.write(JSON.stringify(v))})'; exit $?;; esac\nexec /usr/bin/docker "$@"\n`);
    await chmod(containerdDocker,0o700);
    const containerdSource = `${registry}/fixture/image:containerd`;
    const containerdAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,docker:containerdDocker,certDir:dir,scanner});
    const containerdStage = await containerdAdapter({kind:'oci',source:containerdSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await containerdStage.publish(new AbortController().signal); } finally { await containerdStage.dispose(); }
    expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',containerdSource],env))[0].Id).toBe(sha(first.config));
    const emptySource = `${registry}/fixture/image:empty`;
    const emptyDocker = join(dir,'empty-docker');
    await writeFile(emptyDocker, `#!/bin/sh\n[ "$1" = --host ] && { export DOCKER_HOST="$2"; shift 2; }\ncase "$1:$2:$3" in image:inspect:*/staged/image@*) /usr/bin/docker "$@" | "${process.execPath}" -e 'let s="";process.stdin.on("data",x=>s+=x).on("end",()=>{const v=JSON.parse(s);delete v[0].RootFS.Layers;process.stdout.write(JSON.stringify(v))})'; exit $?;; esac\nexec /usr/bin/docker "$@"\n`);
    await chmod(emptyDocker,0o700);
    const emptyAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,docker:emptyDocker,certDir:dir,scanner});
    const emptyStage = await emptyAdapter({kind:'oci',source:emptySource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { expect(await emptyStage.inspect(new AbortController().signal)).toEqual([]); await emptyStage.publish(new AbortController().signal); } finally { await emptyStage.dispose(); }
    expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',emptySource],env))[0].Id).toBe(sha(emptyConfig));
    const concurrentSource = `${registry}/fixture/image:concurrent`;
    const firstStage = await adapter({kind:'oci',source:concurrentSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    const socketAlias = join(dir,'daemon.sock');
    await symlink(host!.slice('unix://'.length),socketAlias);
    process.env.DOCKER_HOST = `unix://${socketAlias}`;
    const secondStage = await adapter({kind:'oci',source:concurrentSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    process.env.DOCKER_HOST = host!;
    try {
      const results = await Promise.allSettled([firstStage.publish(new AbortController().signal),secondStage.publish(new AbortController().signal)]);
      expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
      expect(results.filter(result => result.status === 'rejected')).toHaveLength(1);
    } finally { await firstStage.dispose(); await secondStage.dispose(); }
    // Replace a forwarding endpoint at the same path, as with a daemon restart.
    const relayPath = join(dir,'relay.sock');
    const listenRelay = async () => {
      const relay = createServer(client => {
        const upstream = connect(host!.slice('unix://'.length));
        client.on('error',() => upstream.destroy()); upstream.on('error',() => client.destroy());
        client.pipe(upstream).pipe(client);
      });
      const {promise,resolve,reject} = Promise.withResolvers<void>();
      relay.once('error',reject).listen(relayPath,resolve);
      await promise;
      return relay;
    };
    const closeRelay = async (relay:Server) => {
      const {promise,resolve,reject} = Promise.withResolvers<void>();
      relay.close(error => error ? reject(error) : resolve());
      await promise;
    };
    let relay = await listenRelay();
    process.env.DOCKER_HOST = `unix://${relayPath}`;
    const restartSource = `${registry}/fixture/image:restart`;
    const beforeRestart = await adapter({kind:'oci',source:restartSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    await closeRelay(relay);
    await rm(relayPath,{force:true});
    relay = await listenRelay();
    const afterRestart = await adapter({kind:'oci',source:restartSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    const lockRoot = join(dir,'.local','state','airlock','oci-locks');
    const lock = join(lockRoot,createHash('sha256').update(`${process.getuid?.()}:${relayPath}:${restartSource}`).digest('hex'));
    await rm(lockRoot,{recursive:true});
    await symlink(dir,lockRoot);
    try { await expect(beforeRestart.publish(new AbortController().signal)).rejects.toThrow('Invalid lock directory'); }
    finally { await rm(lockRoot); await mkdir(lockRoot,{mode:0o700}); }
    const unsafe = join(dir,'unsafe');
    await mkdir(join(unsafe,'home'),{recursive:true});
    await chmod(unsafe,0o777);
    const unsafeAdapter = createOciAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,certDir:dir,scanner,accountHome:join(unsafe,'home')});
    const unsafeStage = await unsafeAdapter({kind:'oci',source:restartSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await expect(unsafeStage.publish(new AbortController().signal)).rejects.toThrow('Invalid lock directory'); } finally { await unsafeStage.dispose(); }
    try {
      await mkdir(lock);
      try {
        process.env.TMPDIR = join(dir,'one');
        process.env.HOME = join(dir,'one');
        await expect(beforeRestart.publish(new AbortController().signal)).rejects.toThrow('EEXIST');
        process.env.TMPDIR = join(dir,'two');
        process.env.HOME = join(dir,'two');
        await expect(afterRestart.publish(new AbortController().signal)).rejects.toThrow('EEXIST');
        if (before.TMPDIR === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = before.TMPDIR;
        process.env.HOME = dir;
      } finally { await rm(lock,{recursive:true,force:true}); }
      await beforeRestart.publish(new AbortController().signal);
      await expect(afterRestart.publish(new AbortController().signal)).rejects.toThrow('Destination tag already exists');
      expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',restartSource],env))[0].Id).toBe(sha(first.config));
    } finally {
      process.env.DOCKER_HOST = host!;
      await beforeRestart.dispose(); await afterRestart.dispose();
      await closeRelay(relay);
    }
    process.env.DOCKER_HOST = `unix://${socketAlias}`;
    const staleStage = await adapter({kind:'oci',source:concurrentSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    process.env.DOCKER_HOST = host!;
    await rm(socketAlias);
    await symlink(join(dir,'key.pem'),socketAlias);
    try { await expect(staleStage.publish(new AbortController().signal)).rejects.toThrow('Docker daemon socket changed'); }
    finally { await staleStage.dispose(); }
    const badDocker = join(dir,'docker');
    const transportFile = join(dir,'transport');
    await writeFile(badDocker, `#!/bin/sh\n[ "$1" = --host ] && { export DOCKER_HOST="$2"; shift 2; }\nif [ \"$1\" = pull ]; then printf '%s' \"$2\" > \"${transportFile}\"; fi\ncase \"$1:$2:$3\" in image:inspect:*/staged/image@*) result=$(/usr/bin/docker \"$@\") || exit $?; printf '[{\"Id\":\"${sha(first.config)}\",\"RepoDigests\":[]}]'; exit 0;; esac\nexec /usr/bin/docker \"$@\"\n`);
    await chmod(badDocker,0o700);
    const badSource = `${registry}/fixture/image:bad`;
    const badAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,docker:badDocker,certDir:dir,scanner});
    const badStage = await badAdapter({kind:'oci',source:badSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await expect(badStage.publish(new AbortController().signal)).rejects.toBeInstanceOf(IntegrityError); }
    finally { await badStage.dispose(); }
    await expect(exec(['/usr/bin/docker','image','inspect',badSource],env)).rejects.toThrow();
    const transport = await readFile(transportFile,'utf8');
    await expect(exec(['/usr/bin/docker','image','inspect',transport],env)).rejects.toThrow();
    const tamperSource = `${registry}/fixture/image:tamper`;
    const tamperScanner = async (_kind:'fs'|'image', path:string) => {
      await writeFile(join(path,'..','stage',sha(first.config).slice(7)),'modified');
      return [{severity:'confirm' as const,code:'secret-found'}];
    };
    const tamperAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,certDir:dir,scanner:tamperScanner});
    const blocked = await admit(tamperAdapter,{kind:'oci',source:tamperSource,cwd:dir,platform:'linux/amd64'},{id:'tamper',confirm:async () => true},async () => {});
    expect(blocked.status).toBe('blocked');
    await expect(exec(['/usr/bin/docker','image','inspect',tamperSource],env)).rejects.toThrow();
  } finally { server?.stop(true); for (const key of ['HOME','TMPDIR','XDG_CONFIG_HOME','XDG_RUNTIME_DIR','DOCKER_HOST','DOCKER_API_VERSION','DOCKER_CONTEXT']) { if (before[key] === undefined) delete process.env[key]; else process.env[key]=before[key]; } await rm(dir,{recursive:true,force:true}); }
}, 60000);
