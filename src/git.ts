import { cp, mkdir, mkdtemp, readdir, rm } from 'node:fs/promises';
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
async function scanCopy(from:string, to:string):Promise<void> {
  await mkdir(to, {mode:0o700});
  for (const entry of await readdir(from, {withFileTypes:true})) {
    if (entry.name === '.git' || entry.isSymbolicLink()) continue;
    const source = join(from, entry.name), target = join(to, entry.name);
    if (entry.isDirectory()) await scanCopy(source, target);
    else if (entry.isFile()) await cp(source, target, {errorOnExist:true, force:false});
  }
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
      await scanCopy(stage, scanDir);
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
          const status = await git(stage,['status','--porcelain=v1','--untracked-files=all','--ignored=matching'],active);
          if (status) throw new IntegrityError('Git snapshot changed');
          if (active.aborted) throw new Error('Cancelled');
          publishNoReplace(stage,destination);
        },
        async dispose() {await rm(quarantine,{recursive:true,force:true});},
      };
    } catch (error) {await rm(quarantine,{recursive:true,force:true}); throw error;}
  };
}
