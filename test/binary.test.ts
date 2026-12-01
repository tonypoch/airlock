import { expect, test } from 'bun:test';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, rm, writeFile, readdir, rename } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { binaryAdapter } from '../src/binary';
import { admit } from '../src/admission';
import type { Policy } from '../src/config';

const source = 'https://downloads.example.test/tool?private=1';
const bytes = Buffer.from('benign fixture\n');
const hash = createHash('sha256').update(bytes).digest('hex');
const policy = ():Policy => ({trustedGitOrigins:[], trustedRegistries:[], binaries:{}, reputation:{enabled:false, privateOrigins:[]}});
async function fixture(run:(dir:string, request:{kind:'binary'; source:string; cwd:string; destination:string})=>Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), 'binary-test-'));
  try { await run(dir, {kind:'binary', source, cwd:dir, destination:join(dir,'out')}); } finally { await rm(dir,{recursive:true,force:true}); }
}
const opts = {id:'test', confirm:async () => true};
const audit = async () => {};

test('publishes the inspected bytes and sends only the hash to opted-in reputation', async () => fixture(async (_dir, request) => {
  const p = policy(); p.binaries[source] = {sha256:hash}; p.reputation.enabled = true;
  const calls:{url:string; method:string; body:unknown}[] = [];
  const fetcher:typeof fetch = async (input, init) => { const url = String(input); if (url.startsWith('https://www.virustotal.com/')) { calls.push({url,method:init?.method ?? 'GET',body:init?.body ?? null}); expect(new Headers(init?.headers).get('x-apikey')).toBe('key'); return new Response('',{status:404}); } expect(init?.redirect).toBe('error'); return new Response(bytes); };
  const result = await admit(binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'}),request,opts,audit);
  expect(result.status).toBe('published'); expect(result.reasons).toContain('unknown-hash');
  expect(calls).toEqual([{url:`https://www.virustotal.com/api/v3/files/${hash}`,method:'GET',body:null}]);
  expect(await Bun.file(request.destination).bytes()).toEqual(new Uint8Array(bytes));
}));

test('private sources never request reputation', async () => fixture(async (_dir, request) => {
  for (const privateBy of ['entry','origin']) {
    const p = policy(); p.binaries[source] = {sha256:hash, private:privateBy === 'entry'}; p.reputation = {enabled:true, privateOrigins:privateBy === 'origin' ? ['https://downloads.example.test'] : []};
    let calls = 0; const fetcher:typeof fetch = async () => { calls++; return new Response(bytes); };
    const staged = await binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'})(request,new AbortController().signal);
    expect(await staged.inspect(new AbortController().signal)).toEqual([]); expect(calls).toBe(1); await staged.dispose();
  }
}));

test('mismatched checksum and invalid mandatory signature block independently', async () => fixture(async (_dir, request) => {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519'); const pem = publicKey.export({type:'spki',format:'pem'}).toString();
  const p = policy(); p.binaries[source] = {sha256:'0'.repeat(64), publicKeyPem:pem, signatureUrl:'https://downloads.example.test/tool.sig'};
  const fetcher:typeof fetch = async input => new Response(String(input).endsWith('.sig') ? sign(null,Buffer.from('different'),privateKey) : bytes);
  const result = await admit(binaryAdapter(p,{fetch:fetcher}),request,opts,audit);
  expect(result.status).toBe('blocked'); expect(await Bun.file(request.destination).exists()).toBe(false);
  p.binaries[source].sha256 = hash;
  expect((await admit(binaryAdapter(p,{fetch:fetcher}),request,opts,audit)).status).toBe('blocked');
}));

test('signature transport failure requires confirmation rather than invalid signature', async () => fixture(async (_dir, request) => {
  const {publicKey} = generateKeyPairSync('ed25519'); const p = policy(); p.binaries[source] = {publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(),signatureUrl:'https://downloads.example.test/tool.sig'};
  const fetcher:typeof fetch = async input => {if (String(input).endsWith('.sig')) throw new Error('offline'); return new Response(bytes);};
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal);
  expect(await staged.inspect(new AbortController().signal)).toContainEqual({severity:'confirm',code:'signature-unavailable'}); await staged.dispose();
}));

test('oversized mandatory signatures block even when a single chunk exceeds metadata limits', async () => fixture(async (_dir, request) => {
  const {publicKey} = generateKeyPairSync('ed25519');
  const p = policy(); p.binaries[source] = {publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(),signatureUrl:'https://downloads.example.test/tool.sig'};
  for (const size of [65, 1024 * 1024 + 1]) {
    const fetcher:typeof fetch = async input => new Response(String(input).endsWith('.sig') ? Buffer.alloc(size) : bytes);
    const result = await admit(binaryAdapter(p,{fetch:fetcher}),request,opts,audit);
    expect(result.status).toBe('blocked');
    expect(result.reasons).toContain('integrity-mismatch');
    expect(await Bun.file(request.destination).exists()).toBe(false);
  }
}));

test('cancellation and quarantine tampering never publish', async () => fixture(async (dir, request) => {
  const p = policy(); p.binaries[source] = {sha256:hash}; const fetcher:typeof fetch = async () => new Response(bytes);
  const controller = new AbortController(); controller.abort(); await expect(binaryAdapter(p,{fetch:fetcher})(request,controller.signal)).rejects.toThrow();
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal); await staged.inspect(new AbortController().signal);
  const quarantine = (await readdir(dir)).find(name => name !== 'out')!; const files = await readdir(join(dir,quarantine)); await writeFile(join(dir,quarantine,files[0]), 'changed');
  await expect(staged.publish(new AbortController().signal)).rejects.toThrow(); await staged.dispose(); expect(await Bun.file(request.destination).exists()).toBe(false);
}));

test('valid Ed25519 signatures establish provenance; missing required signatures block', async () => fixture(async (_dir, request) => {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519'); const p = policy();
  p.binaries[source] = {publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(), signatureUrl:'https://downloads.example.test/tool.sig'};
  const fetcher:typeof fetch = async input => new Response(String(input).endsWith('.sig') ? sign(null,bytes,privateKey) : bytes);
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal);
  expect(await staged.inspect(new AbortController().signal)).toEqual([]); await staged.dispose();
  delete p.binaries[source].signatureUrl;
  expect((await admit(binaryAdapter(p,{fetch:fetcher}),request,opts,audit)).status).toBe('blocked');
}));

test('reputation is opt-in and classifies local VT responses conservatively', async () => fixture(async (_dir, request) => {
  const p = policy(); p.binaries[source] = {sha256:hash}; let count = 0;
  let reply = new Response('', {status:404});
  const fetcher:typeof fetch = async input => { if (String(input) === source) return new Response(bytes); count++; return reply; };
  const inspect = async () => { const staged = await binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'})(request,new AbortController().signal); try { return await staged.inspect(new AbortController().signal); } finally { await staged.dispose(); } };
  expect(await inspect()).toEqual([]); expect(count).toBe(0);
  p.reputation.enabled = true;
  for (const [stats, expected] of [
    [{malicious:1,suspicious:2,harmless:3}, {severity:'block',code:'malicious'}],
    [{malicious:0,suspicious:1,harmless:3}, {severity:'confirm',code:'suspicious'}],
    [{malicious:0,suspicious:0,harmless:0}, {severity:'confirm',code:'unknown-hash'}],
  ] as const) {
    reply = Response.json({data:{attributes:{last_analysis_stats:stats}}}); expect(await inspect()).toEqual([expected]);
  }
  reply = Response.json({data:{attributes:{last_analysis_stats:{malicious:0}}}}); expect(await inspect()).toEqual([{severity:'confirm',code:'reputation-unavailable'}]);
  reply = Response.json({data:{attributes:{last_analysis_stats:{malicious:0,suspicious:0,harmless:1}}}}); expect(await inspect()).toEqual([]);
}));

test('untrusted provenance requires confirmation and existing destinations are never overwritten', async () => fixture(async (_dir, request) => {
  const fetcher:typeof fetch = async () => new Response(bytes); const p = policy();
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal);
  expect(await staged.inspect(new AbortController().signal)).toEqual([{severity:'confirm',code:'untrusted-provenance'}]);
  await writeFile(request.destination,'existing'); await expect(staged.publish(new AbortController().signal)).rejects.toThrow();
  expect(await Bun.file(request.destination).text()).toBe('existing'); await staged.dispose();
}));

test('rejects redirects and enforces a streaming size limit', async () => fixture(async (dir, request) => {
  const p = policy();
  const redirect:typeof fetch = async () => new Response(null,{status:302,headers:{location:'https://elsewhere.test/'}});
  await expect(binaryAdapter(p,{fetch:redirect})(request,new AbortController().signal)).rejects.toThrow();
  const large:typeof fetch = async () => new Response(new ReadableStream({pull(controller) {controller.enqueue(new Uint8Array(1024 * 1024));}}));
  await expect(binaryAdapter(p,{fetch:large})(request,new AbortController().signal)).rejects.toThrow();
  expect(await readdir(dir)).toEqual([]);
}));

test('known checksum mismatch blocks before signature or VT and cannot publish directly', async () => fixture(async (_dir, request) => {
  const p = policy(); p.binaries[source] = {sha256:'0'.repeat(64), publicKeyPem:'invalid', signatureUrl:'https://downloads.example.test/tool.sig'}; p.reputation.enabled = true;
  const calls:string[] = []; let confirms = 0;
  const fetcher:typeof fetch = async input => { calls.push(String(input)); if (String(input) !== source) throw new Error('must not fetch'); return new Response(bytes); };
  const result = await admit(binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'}),request,{id:'x',confirm:async () => {confirms++; return true;}},audit);
  expect(result.status).toBe('blocked'); expect(calls).toEqual([source]); expect(confirms).toBe(0);
  const staged = await binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'})(request,new AbortController().signal);
  await expect(staged.publish(new AbortController().signal)).rejects.toThrow(); await staged.dispose();
}));

test('definitively missing or empty signatures block without a reputation lookup', async () => fixture(async (_dir, request) => {
  const {publicKey} = generateKeyPairSync('ed25519'); const p = policy();
  p.binaries[source] = {publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(),signatureUrl:'https://downloads.example.test/tool.sig'}; p.reputation.enabled = true;
  for (const status of [200,404,410]) {
    const calls:string[] = []; const fetcher:typeof fetch = async input => {calls.push(String(input)); return String(input) === source ? new Response(bytes) : new Response('',{status});};
    const result = await admit(binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'}),request,opts,audit);
    expect(result.status).toBe('blocked'); expect(calls).toEqual([source,'https://downloads.example.test/tool.sig']);
  }
}));

test('replacement of staged pathname never publishes replacement bytes', async () => fixture(async (dir, request) => {
  const p = policy(); p.binaries[source] = {sha256:hash}; const fetcher:typeof fetch = async () => new Response(bytes);
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal);
  expect(await staged.inspect(new AbortController().signal)).toEqual([]);
  const quarantine = (await readdir(dir))[0]; const path = join(dir,quarantine,'artifact');
  await rename(path, path + '.old'); await writeFile(path,'attacker bytes');
  const published = await staged.publish(new AbortController().signal).then(() => true, () => false);
  if (published) expect(await Bun.file(request.destination).bytes()).toEqual(new Uint8Array(bytes));
  else expect(await Bun.file(request.destination).exists()).toBe(false);
  await staged.dispose();
}));

test('destination parent replacement cannot redirect publication', async () => fixture(async (dir, request) => {
  const parent = join(dir,'target'); await Bun.write(join(parent,'placeholder'),'x');
  request.destination = join(parent,'out');
  const p = policy(); p.binaries[source] = {sha256:hash}; const fetcher:typeof fetch = async () => new Response(bytes);
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal);
  expect(await staged.inspect(new AbortController().signal)).toEqual([]);
  await rename(parent,join(dir,'moved')); await Bun.write(join(parent,'placeholder'),'y');
  await staged.publish(new AbortController().signal);
  expect(await Bun.file(join(dir,'moved','out')).bytes()).toEqual(new Uint8Array(bytes));
  expect(await Bun.file(request.destination).exists()).toBe(false); await staged.dispose();
}));

test('synchronous cancellation with rejecting fetch is observed without unhandled rejection', async () => fixture(async (_dir, request) => {
  const controller = new AbortController(); let calls = 0;
  const fetcher:typeof fetch = () => {calls++; controller.abort(); return Promise.reject(new Error('offline'));};
  await expect(binaryAdapter(policy(),{fetch:fetcher})(request,controller.signal)).rejects.toThrow();
  await Promise.resolve(); expect(calls).toBe(1);
}));

test('bodyless successful required signature responses block', async () => fixture(async (_dir, request) => {
  const {publicKey} = generateKeyPairSync('ed25519'); const p = policy();
  p.binaries[source] = {publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(),signatureUrl:'https://downloads.example.test/tool.sig'};
  for (const status of [200,204]) {
    const fetcher:typeof fetch = async input => String(input) === source ? new Response(bytes) : new Response(null,{status});
    const result = await admit(binaryAdapter(p,{fetch:fetcher}),request,opts,audit);
    expect(result.status).toBe('blocked');
  }
}));

test('inspection timeout requires approval and can publish the unchanged bytes', async () => {
  for (const kind of ['signature','reputation'] as const) await fixture(async (_dir, request) => {
    const timeout = new AbortController(); const original = AbortSignal.timeout; let calls = 0;
    AbortSignal.timeout = ms => ++calls === 2 ? timeout.signal : original(ms);
    try {
      const p = policy(); p.binaries[source] = {sha256:hash};
      if (kind === 'signature') {
        const {publicKey} = generateKeyPairSync('ed25519');
        Object.assign(p.binaries[source],{publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(),signatureUrl:'https://downloads.example.test/tool.sig'});
      } else p.reputation.enabled = true;
      const fetcher:typeof fetch = async input => { if (String(input) === source) return new Response(bytes); timeout.abort(); throw new Error('timeout'); };
      let reasons:readonly string[] = [];
      const result = await admit(binaryAdapter(p,{fetch:fetcher,vtApiKey:'key'}),request,{id:'x',confirm:async (_artifact,r) => { reasons = r; return true; }},audit);
      expect(result.status).toBe('published');
      expect(reasons).toContain(kind === 'signature' ? 'signature-unavailable' : 'reputation-unavailable');
      expect(await Bun.file(request.destination).bytes()).toEqual(new Uint8Array(bytes));
    } finally { AbortSignal.timeout = original; }
  });
});

test('a FIFO destination parent is rejected without waiting for a writer', async () => fixture(async (dir, request) => {
  const fifo = join(dir,'fifo');
  expect(Bun.spawnSync(['mkfifo',fifo]).exitCode).toBe(0);
  request.destination = join(fifo,'out');
  await expect(binaryAdapter(policy(),{fetch:async () => new Response(bytes)})(request,new AbortController().signal)).rejects.toThrow();
}));

test('cancellation during streaming leaves no staged file', async () => fixture(async (dir, request) => {
  const controller = new AbortController();
  const fetcher:typeof fetch = async () => new Response(new ReadableStream({
    pull(stream) { stream.enqueue(bytes); controller.abort(); stream.close(); },
  }));
  await expect(binaryAdapter(policy(),{fetch:fetcher})(request,controller.signal)).rejects.toThrow();
  expect(await readdir(dir)).toEqual([]);
}));

test('hard signature failure stays blocked on subsequent inspection and publication', async () => fixture(async (_dir, request) => {
  const {publicKey} = generateKeyPairSync('ed25519'); const p = policy();
  p.binaries[source] = {publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString(),signatureUrl:'https://downloads.example.test/tool.sig'};
  const fetcher:typeof fetch = async input => String(input) === source ? new Response(bytes) : new Response(null,{status:204});
  const staged = await binaryAdapter(p,{fetch:fetcher})(request,new AbortController().signal);
  try {
    expect(await staged.inspect(new AbortController().signal)).toEqual([{severity:'block',code:'integrity-mismatch'}]);
    expect(await staged.inspect(new AbortController().signal)).toEqual([{severity:'block',code:'integrity-mismatch'}]);
    await expect(staged.publish(new AbortController().signal)).rejects.toThrow();
    expect(await Bun.file(request.destination).exists()).toBe(false);
  } finally { await staged.dispose(); }
}));

test('approval identifies the downloaded bytes by SHA-256', async () => fixture(async (_dir, request) => {
  let approvedId:string | undefined;
  const result = await admit(binaryAdapter(policy(),{fetch:async () => new Response(bytes)}),request,
    {id:'x',confirm:async artifact => { approvedId = artifact.id; return true; }},audit);
  expect(result.status).toBe('published');
  expect(approvedId).toBe(`sha256:${hash}`);
  expect(result.artifact?.id).toBe(`sha256:${hash}`);
  expect(await Bun.file(request.destination).bytes()).toEqual(new Uint8Array(bytes));
}));
