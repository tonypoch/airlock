import { constants } from 'node:fs';
import { mkdir, mkdtemp, open, readdir, readlink, lstat, rm } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { basename, dirname, join, resolve } from 'node:path';
import { dlopen, FFIType, ptr } from 'bun:ffi';
import type { Adapter, Signal } from './admission';
import { IntegrityError } from './admission';
import type { Policy } from './config';
import { run } from './process';
import { trivy } from './trivy';

// The scanner and CA options are explicit seams for isolated integration fixtures.
type Options = {scan?:typeof trivy; caFile?:string};
const libc = dlopen('libc.so.6', {renameat2:{args:[FFIType.i32, FFIType.ptr, FFIType.i32, FFIType.ptr, FFIType.u32], returns:FFIType.i32}});
function publishNoReplace(from:string, to:string) {
  const a = Buffer.from(`${from}\0`), b = Buffer.from(`${to}\0`);
  if (libc.symbols.renameat2(-100, ptr(a), -100, ptr(b), 1) !== 0) throw new Error('Cannot publish Git snapshot');
}
type Entry = {path:string; type:'directory'|'file'|'symlink'; mode:number; value?:string};
async function snapshot(root:string, destination:string | undefined, signal:AbortSignal):Promise<Entry[]> {
  const entries:Entry[] = [];
  const decoder = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true});
  const buffer = Buffer.allocUnsafe(128 * 1024);
  const check = () => {if (signal.aborted) throw new Error('Cancelled');};
  async function visit(path:string, relative:string, target:string | undefined):Promise<void> {
    check();
    const dir = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      const directory = await dir.stat();
      if (relative) entries.push({path:relative,type:'directory',mode:directory.mode & 0o7777});
      if (target) await mkdir(target, {mode:0o700});
      const base = `/proc/self/fd/${dir.fd}`;
      const names = await readdir(base, {encoding:'buffer'});
      const decoded = names.map(name => decoder.decode(name)).sort();
      for (const name of decoded) {
        check();
        if (!relative && name === '.git') continue;
        const child = `${base}/${name}`, rel = relative ? `${relative}/${name}` : name;
        const stat = await lstat(child);
        if (stat.isSymbolicLink()) {
          const value = (await readlink(child, {encoding:'buffer'})).toString('base64');
          entries.push({path:rel,type:'symlink',mode:stat.mode & 0o7777,value});
        } else if (stat.isDirectory()) {
          await visit(child, rel, target && name !== '.git' ? join(target,name) : undefined);
        } else if (stat.isFile()) {
          const file = await open(child, constants.O_RDONLY | constants.O_NOFOLLOW);
          try {
            const info = await file.stat();
            if (!info.isFile()) throw new Error('Unexpected file type');
            const output = target && name !== '.git' ? await open(join(target,name), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600) : undefined;
            try {
              const hash = createHash('sha256');
              while (true) {
                check();
                const {bytesRead} = await file.read(buffer,0,buffer.length,null);
                if (!bytesRead) break;
                hash.update(buffer.subarray(0,bytesRead));
                if (output) for (let offset = 0; offset < bytesRead;) {check(); const result = await output.write(buffer,offset,bytesRead-offset); if (!result.bytesWritten) throw new Error('Copy failed'); offset += result.bytesWritten;}
              }
              entries.push({path:rel,type:'file',mode:info.mode & 0o7777,value:hash.digest('hex')});
            } finally {await output?.close();}
          } finally {await file.close();}
        } else throw new Error('Unexpected file type');
      }
    } finally {await dir.close();}
  }
  await visit(root,'',destination);
  check();
  return entries;
}
export function gitAdapter(policy:Policy, options:Options = {}):Adapter {
  return async (request, signal) => {
    if (request.kind !== 'git') throw new Error('Expected Git request');
    const url = new URL(request.source);
    if (url.protocol !== 'https:' || !url.hostname) throw new Error('HTTPS required');
    const name = basename(url.pathname).replace(/\.git$/, '');
    if (!request.destination && (!name || name === '.' || name === '..')) throw new Error('Missing destination');
    const destination = resolve(request.cwd, request.destination ?? name);
    const parent = dirname(destination);
    const quarantine = await mkdtemp(join(parent, '.prescan-git-'));
    const stage = join(quarantine, 'clone'), template = join(quarantine, 'template'), scanDir = join(quarantine, 'scan');
    const env:Record<string,string> = {HOME:quarantine, PATH:'/usr/bin:/bin', LANG:'C', GIT_CONFIG_NOSYSTEM:'1', GIT_CONFIG_GLOBAL:'/dev/null', GIT_TERMINAL_PROMPT:'0', GIT_ALLOW_PROTOCOL:'https'};
    if (options.caFile) env.GIT_SSL_CAINFO = options.caFile;
    const git = async (cwd:string, args:string[], active:AbortSignal) => {
      const result = await run(['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','http.followRedirects=false',...args], {cwd, env, signal:active, timeoutMs:60_000, maxBytes:16*1024*1024});
      if (result.code !== 0) throw new Error('Git operation failed');
      return result.stdout.trim();
    };
    try {
      await mkdir(template, {mode:0o700});
      await git(quarantine, ['clone','--no-checkout','--no-recurse-submodules',`--template=${template}`,'--',request.source,stage], signal);
      const commit = await git(stage, ['rev-parse','--verify','HEAD^{commit}'], signal);
      await git(stage, ['fsck','--strict'], signal);
      await git(stage, ['checkout','--detach','--force',commit,'--'], signal);
      const cleanUrl = new URL(request.source); cleanUrl.username = ''; cleanUrl.password = ''; cleanUrl.search = ''; cleanUrl.hash = '';
      await git(stage, ['remote','set-url','origin',cleanUrl.toString()], signal);
      const inspected = JSON.stringify(await snapshot(stage, scanDir, signal));
      return {
        artifact:{id:commit, kind:'git', source:request.source, destination},
        async inspect(active:AbortSignal):Promise<Signal[]> {
          if (active.aborted) throw new Error('Cancelled');
          const signals:Signal[] = policy.trustedGitOrigins.includes(url.origin) ? [] : [{severity:'confirm',code:'untrusted-origin'}];
          return [...signals, ...await (options.scan ?? trivy)('fs',scanDir,active)];
        },
        async publish(active:AbortSignal) {
          if (active.aborted) throw new Error('Cancelled');
          if (await git(stage,['rev-parse','--verify','HEAD^{commit}'],active) !== commit) throw new IntegrityError('Git snapshot changed');
          await git(stage,['fsck','--strict'],active);
          let current:string;
          try {current = JSON.stringify(await snapshot(stage, undefined, active));}
          catch (error) {if (active.aborted) throw error; throw new IntegrityError('Git snapshot changed');}
          if (current !== inspected) throw new IntegrityError('Git snapshot changed');
          if (active.aborted) throw new Error('Cancelled');
          publishNoReplace(stage,destination);
        },
        async dispose() {await rm(quarantine,{recursive:true,force:true});},
      };
    } catch (error) {await rm(quarantine,{recursive:true,force:true}); throw error;}
  };
}
