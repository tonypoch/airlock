import { test, expect } from 'bun:test';
import { chmod, mkdtemp, mkdir, writeFile, readFile, readdir, rm, symlink } from 'node:fs/promises';
import { watch } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gitAdapter } from '../src/git';
import { admit } from '../src/admission';

const policy = {trustedGitOrigins:[] as string[], trustedRegistries:[], binaries:{}, reputation:{enabled:false, privateOrigins:[]}};
async function cmd(cwd:string, ...args:string[]) { const p = Bun.spawn(args, {cwd, stdout:'pipe', stderr:'pipe', env:{...process.env, GIT_CONFIG_NOSYSTEM:'1', GIT_CONFIG_GLOBAL:'/dev/null', HOME:cwd}}); const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]); if (code) throw new Error(`${args[0]} failed: ${err}`); return out.trim(); }
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'prescan-git-test-')); const repo = join(root, 'repo'); await mkdir(repo);
  await cmd(root, 'openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout','key.pem','-out','cert.pem','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost');
  await cmd(repo,'git','init','-q'); await cmd(repo,'git','config','user.email','fixture@example.test'); await cmd(repo,'git','config','user.name','Fixture');
  await writeFile(join(repo,'README'),'scanned\n'); await writeFile(join(repo,'.gitattributes'),'README filter=marker\n'); await symlink('/etc/passwd',join(repo,'external')); await cmd(repo,'git','add','.'); await cmd(repo,'git','commit','-qm','scanned');
  const scanned = await cmd(repo,'git','rev-parse','HEAD'); await cmd(repo,'git','tag','fixture',scanned); await cmd(repo,'git','clone','--bare',repo,join(root,'remote.git')); await cmd(join(root,'remote.git'),'git','update-server-info');
  const server = Bun.serve({hostname:'127.0.0.1', port:0, tls:{key:await readFile(join(root,'key.pem')), cert:await readFile(join(root,'cert.pem'))}, fetch(req) { const path = new URL(req.url).pathname; if (!path.startsWith('/remote.git/') || path.includes('..')) return new Response('not found',{status:404}); return new Response(Bun.file(join(root,path))); }});
  const source = `https://localhost:${server.port}/remote.git`; const destination = join(root,'destination'); const request = {kind:'git' as const, source, cwd:root, destination};
  return {root,repo,scanned,server,source,destination,request, caFile:join(root,'cert.pem'), async close(){server.stop(true); await rm(root,{recursive:true,force:true});}};
}

test('publishes the inspected commit after remote HEAD changes without running filters or exposing links', async () => {
  const f = await fixture(); const marker = join(f.root,'marker'); const previousGlobal = process.env.GIT_CONFIG_GLOBAL;
  try {
    await writeFile(join(f.root,'.gitconfig'), `[filter "marker"]\n smudge = touch ${marker}\n required = true\n`); process.env.GIT_CONFIG_GLOBAL = join(f.root,'.gitconfig');
    const url = new URL(f.request.source); url.username = 'fixture-user'; url.password = 'fixture-password'; f.request.source = url.toString();
    let scanned = false;
    const adapter = gitAdapter(policy,{caFile:f.caFile, scan:async (_kind, path) => { expect(await Bun.file(join(path,'README')).text()).toBe('scanned\n'); expect(await Bun.file(join(path,'.git','config')).exists()).toBe(false); expect(await Bun.file(join(path,'external')).exists()).toBe(false); scanned = true; return [{severity:'confirm',code:'scanner-unavailable'}]; }});
    const result = await admit(adapter,f.request,{id:'x',confirm:async () => { await writeFile(join(f.repo,'README'),'changed\n'); await cmd(f.repo,'git','add','README'); await cmd(f.repo,'git','commit','-qm','changed'); await cmd(f.repo,'git','tag','-f','fixture'); await cmd(f.repo,'git','push','--force',join(f.root,'remote.git'),'HEAD','refs/tags/fixture'); await cmd(join(f.root,'remote.git'),'git','update-server-info'); return true; }},async()=>{});
    expect(result.status).toBe('published'); expect(scanned).toBe(true); expect(await cmd(f.destination,'git','rev-parse','HEAD')).toBe(f.scanned); expect(await Bun.file(join(f.destination,'README')).text()).toBe('scanned\n'); expect(await Bun.file(marker).exists()).toBe(false); expect(await Bun.file(join(f.destination,'.git','config')).text()).not.toContain('fixture-password');
  } finally {if (previousGlobal === undefined) delete process.env.GIT_CONFIG_GLOBAL; else process.env.GIT_CONFIG_GLOBAL = previousGlobal; await f.close();}
}, 30000);

test('denial and cancellation do not publish; destination races do not replace', async () => {
  const f = await fixture();
  try {
    const adapter = gitAdapter(policy,{caFile:f.caFile,scan:async () => []});
    const denied = await admit(adapter,f.request,{id:'d',confirm:async()=>false},async()=>{}); expect(denied.status).toBe('denied'); expect(await Bun.file(join(f.destination,'README')).exists()).toBe(false);
    const controller = new AbortController(); const aborted = await admit(adapter,f.request,{id:'a',signal:controller.signal,confirm:async()=>{controller.abort(); return true;}},async()=>{}); expect(aborted.status).not.toBe('published'); expect(await Bun.file(join(f.destination,'README')).exists()).toBe(false);
    const raced = await admit(adapter,f.request,{id:'r',confirm:async()=>{await mkdir(f.destination); await writeFile(join(f.destination,'keep'),'untouched'); return true;}},async()=>{}); expect(raced.status).not.toBe('published'); expect(await Bun.file(join(f.destination,'keep')).text()).toBe('untouched');
  } finally {await f.close();}
}, 30000);

test('blocks a changed staged worktree before publication', async () => {
  const f = await fixture(); let staged = '';
  try {
    const adapter = gitAdapter(policy,{caFile:f.caFile,scan:async (_kind,path) => {staged = join(path,'..','clone'); return [];}});
    const result = await admit(adapter,f.request,{id:'i',confirm:async()=>{await writeFile(join(staged,'README'),'tampered\n'); return true;}},async()=>{});
    expect(result.status).toBe('blocked'); expect(result.reasons).toEqual(['integrity-mismatch']); expect(await Bun.file(join(f.destination,'README')).exists()).toBe(false);
  } finally {await f.close();}
}, 30000);

test('rejects invalid UTF-8 paths rather than scanning a different file', async () => {
  const f = await fixture();
  try {
    await writeFile(Buffer.concat([Buffer.from(f.repo + '/'), Buffer.from([0xff])]), 'inert\n'); await writeFile(join(f.repo,'\ufffd'),'different\n');
    await cmd(f.repo,'git','add','.'); await cmd(f.repo,'git','commit','-qm','bytes');
    await cmd(f.repo,'git','push',join(f.root,'remote.git'),'HEAD'); await cmd(join(f.root,'remote.git'),'git','update-server-info');
    let inspected = false;
    const result = await admit(gitAdapter(policy,{caFile:f.caFile,scan:async()=>{inspected = true; return [];}}),f.request,{id:'bytes',confirm:async()=>true},async()=>{});
    expect(result.status).not.toBe('published'); expect(inspected).toBe(false); expect(await Bun.file(join(f.destination,'README')).exists()).toBe(false);
  } finally {await f.close();}
}, 30000);

test('blocks hidden extra files inside a gitlink and changed symlink targets', async () => {
  const f = await fixture();
  try {
    await cmd(f.repo,'git','update-index','--add','--cacheinfo',`160000,${f.scanned},module`);
    await cmd(f.repo,'git','commit','-qm','gitlink'); await cmd(f.repo,'git','push',join(f.root,'remote.git'),'HEAD'); await cmd(join(f.root,'remote.git'),'git','update-server-info');
    for (const change of ['gitlink','symlink','mode','type','root-mode']) {
      let staged = '';
      const adapter = gitAdapter(policy,{caFile:f.caFile,scan:async (_kind,path)=>{staged = join(path,'..','clone'); return [];}});
      const result = await admit(adapter,f.request,{id:change,confirm:async()=>{
        if (change === 'gitlink') await writeFile(join(staged,'module','unexpected'),'inert\n');
        else if (change === 'symlink') {await rm(join(staged,'external')); await symlink('/etc/hosts',join(staged,'external'));}
        else if (change === 'mode') await chmod(join(staged,'README'),0o755);
        else if (change === 'root-mode') await chmod(staged,0o777);
        else {await rm(join(staged,'README')); await mkdir(join(staged,'README'));}
        return true;
      }},async()=>{});
      expect(result.status).toBe('blocked'); expect(result.reasons).toEqual(['integrity-mismatch']);
    }
  } finally {await f.close();}
}, 30000);

test('aborting staging copy cleans the quarantine before the adapter settles', async () => {
  const f = await fixture();
  try {
    await writeFile(join(f.repo,'large'), Buffer.alloc(16 * 1024 * 1024, 97));
    await cmd(f.repo,'git','add','.'); await cmd(f.repo,'git','commit','-qm','large');
    await cmd(f.repo,'git','push',join(f.root,'remote.git'),'HEAD'); await cmd(join(f.root,'remote.git'),'git','update-server-info');
    const controller = new AbortController();
    const watcher = watch(f.root,{recursive:true},(_event,name)=>{if (name?.toString().endsWith('/scan/large')) controller.abort();});
    try { await expect(gitAdapter(policy,{caFile:f.caFile})(f.request,controller.signal)).rejects.toThrow(); }
    finally {watcher.close();}
    expect((await readdir(f.root)).filter(n=>n.startsWith('.prescan-git-'))).toEqual([]);
  } finally {await f.close();}
}, 30000);
