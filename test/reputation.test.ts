import { expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readSealedSecret, reputationKey } from '../src/reputation';
import { binaryAdapter } from '../src/binary';
import { admit } from '../src/admission';
import { loadPolicy, type Policy } from '../src/config';

const source = 'https://downloads.example.test/tool';
const bytes = 'reputation fixture';
const hash = createHash('sha256').update(bytes).digest('hex');
const policy = ():Policy => ({trustedGitOrigins:[], trustedRegistries:[], binaries:{[source]:{sha256:hash}}, reputation:{enabled:true, privateOrigins:[], secretName:'virustotal'}});

async function fixture(run:(dir:string)=>Promise<void>) {
  const dir = await mkdtemp(join(tmpdir(), 'airlock-reputation-'));
  try { await run(dir); } finally { await rm(dir, {recursive:true, force:true}); }
}

test('reads only sealed records, rejects plaintext and corrupt ciphertext, and never creates missing databases', async () => fixture(async dir => {
  const path = join(dir, 'agent.db');
  const db = new Database(path, {create:true});
  db.run('CREATE TABLE user_secrets (id TEXT PRIMARY KEY, data TEXT NOT NULL, salt TEXT)');
  const key = randomBytes(32), nonce = randomBytes(12);
  const encrypt = createCipheriv('aes-256-gcm', key, nonce);
  const data = Buffer.concat([encrypt.update('fixture-vt-key', 'utf8'), encrypt.final(), encrypt.getAuthTag()]).toString('base64');
  const salt = nonce.toString('base64');
  db.run('INSERT INTO user_secrets VALUES (?, ?, ?)', ['sealed', data, salt]);
  db.run('INSERT INTO user_secrets VALUES (?, ?, NULL)', ['plaintext', 'must-not-be-used']);
  db.run('INSERT INTO user_secrets VALUES (?, ?, ?)', ['corrupt', 'invalid', salt]);
  db.close();
  const storeDb = new Database(path);
  const store = {encrypted:true, get(name:string) {
    const record = storeDb.query<{data:string; salt:string},[string]>('SELECT data, salt FROM user_secrets WHERE id = ?').get(name)!;
    const bytes = Buffer.from(record.data, 'base64');
    const decrypt = createDecipheriv('aes-256-gcm', key, Buffer.from(record.salt, 'base64'));
    decrypt.setAuthTag(bytes.subarray(-16));
    return Buffer.concat([decrypt.update(bytes.subarray(0, -16)), decrypt.final()]).toString('utf8');
  }};
  expect(readSealedSecret(path, 'sealed', store)).toBe('fixture-vt-key');
  for (const id of ['plaintext', 'corrupt', 'missing']) expect(readSealedSecret(path, id, store)).toBeUndefined();
  expect(readSealedSecret(path, 'sealed', {...store, encrypted:false})).toBeUndefined();
  const missing = join(dir, 'missing.db');
  expect(readSealedSecret(missing, 'sealed', store)).toBeUndefined();
  expect(await Bun.file(missing).exists()).toBe(false);
  storeDb.close();
}));

test('encrypted secret authorizes a hash-only lookup without leaking the key into results', async () => fixture(async dir => {
  const p = policy();
  let requested = '';
  const key = await reputationKey(p, source, async name => name === 'virustotal' ? 'fixture-vt-key' : undefined);
  const fetcher:typeof fetch = (async (input, init) => {
    if (String(input).startsWith('https://www.virustotal.com/')) {
      requested = String(input);
      expect(new Headers(init?.headers).get('x-apikey')).toBe('fixture-vt-key');
      expect(init?.method).toBe('GET'); expect(init?.body).toBeUndefined();
      return Response.json({data:{attributes:{last_analysis_stats:{malicious:0,suspicious:0,harmless:1}}}});
    }
    return new Response(bytes);
  }) as typeof fetch;
  const destination = join(dir, 'out');
  const result = await admit(binaryAdapter(p, {fetch:fetcher, vtApiKey:key}), {kind:'binary',source,cwd:dir,destination}, {id:'sealed',confirm:async () => false}, async () => {});
  expect(result.status).toBe('published');
  expect(requested).toBe(`https://www.virustotal.com/api/v3/files/${hash}`);
  expect(await Bun.file(destination).text()).toBe(bytes);
  expect(JSON.stringify(result)).not.toContain('fixture-vt-key');
}));

test('missing or locked secrets require confirmation and never fall back to an environment key', async () => fixture(async dir => {
  const old = process.env.AIRLOCK_VT_API_KEY;
  process.env.AIRLOCK_VT_API_KEY = 'must-not-fall-back';
  try {
    for (const unavailable of ['missing','locked']) {
      const p = policy();
      const key = await reputationKey(p, source, async () => {if (unavailable === 'locked') throw new Error('private vault error'); return undefined;});
      expect(key).toBeUndefined();
      const fetcher:typeof fetch = (async input => {if (String(input).includes('virustotal.com')) throw new Error('unexpected reputation request'); return new Response(bytes);}) as typeof fetch;
      const destination = join(dir, unavailable);
      const result = await admit(binaryAdapter(p, {fetch:fetcher,vtApiKey:key}), {kind:'binary',source,cwd:dir,destination}, {id:unavailable,confirm:async () => false}, async () => {});
      expect(result.status).toBe('denied'); expect(result.reasons).toContain('reputation-unavailable');
      expect(await Bun.file(destination).exists()).toBe(false);
      expect(JSON.stringify(result)).not.toContain('private vault error');
    }
  } finally { if (old === undefined) delete process.env.AIRLOCK_VT_API_KEY; else process.env.AIRLOCK_VT_API_KEY = old; }
}));

test('private sources and disabled reputation never access the credential vault', async () => {
  for (const mode of ['entry','origin','disabled']) {
    const p = policy();
    if (mode === 'entry') p.binaries[source].private = true;
    if (mode === 'origin') p.reputation.privateOrigins = ['https://downloads.example.test'];
    if (mode === 'disabled') p.reputation.enabled = false;
    let accessed = false;
    expect(await reputationKey(p, source, async () => {accessed = true; return 'private-key';})).toBeUndefined();
    expect(accessed).toBe(false);
  }
});

test('policy accepts canonical secret names and rejects invalid secret configuration', async () => fixture(async dir => {
  const old = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = dir;
  try {
    const path = join(dir, 'airlock', 'policy.json');
    await Bun.write(path, JSON.stringify({reputation:{enabled:true,secretName:'virustotal'}}));
    expect((await loadPolicy()).reputation.secretName).toBe('virustotal');
    for (const name of ['', null, 3, 'Bad Name', '../virustotal', 'x'.repeat(65)]) {
      await Bun.write(path, JSON.stringify({reputation:{enabled:true,secretName:name}}));
      await expect(loadPolicy()).rejects.toThrow();
    }
  } finally { if (old === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = old; }
}));

test('cancellation while the credential vault is pending cannot publish', async () => fixture(async dir => {
  const p = policy(), controller = new AbortController();
  const {promise:started, resolve:start} = Promise.withResolvers<void>();
  const destination = join(dir, 'cancelled');
  const pending = admit(binaryAdapter(p, {
    fetch:(async () => new Response(bytes)) as typeof fetch,
    vtApiKey:async () => {start(); return new Promise<string>(() => {});},
  }), {kind:'binary',source,cwd:dir,destination}, {id:'cancel-vault',signal:controller.signal,confirm:async () => true}, async () => {});
  await started;
  controller.abort();
  expect((await pending).status).not.toBe('published');
  expect(await Bun.file(destination).exists()).toBe(false);
}));
