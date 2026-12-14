import { expect, test } from 'bun:test';
import { admit, admitWithTimeouts, displayText, sanitizeSource, IntegrityError, type Adapter } from '../src/admission';
import { loadPolicy } from '../src/config';
import { run } from '../src/process';
import { audit } from '../src/audit';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const request = {kind:'binary' as const, source:'https://user:password@example.test/a?token=secret#fragment', cwd:'/tmp', destination:'/tmp/out'};
const artifact = {id:'a', kind:'binary' as const, source:request.source, destination:'/tmp/out'};

test('blocks override confirmations and disposes without publishing', async () => {
  let published = false, disposed = false, confirmed = false;
  const adapter:Adapter = async () => ({artifact, inspect:async () => [{severity:'confirm',code:'unknown-hash'}, {severity:'block',code:'integrity-mismatch'}], publish:async () => {published = true;}, dispose:async () => {disposed = true;}});
  const result = await admit(adapter, request, {id:'call', confirm:async () => {confirmed = true; return true;}}, async () => {});
  expect(result.status).toBe('blocked'); expect(published).toBe(false); expect(disposed).toBe(true); expect(confirmed).toBe(false);
});

test('confirmation is once, sanitized, and denial does not publish', async () => {
  let published = false, calls = 0, audit = '';
  const adapter:Adapter = async () => ({artifact, inspect:async () => [{severity:'confirm',code:'critical-cve'}, {severity:'confirm',code:'unknown-hash'}], publish:async () => {published = true;}, dispose:async () => {}});
  const result = await admit(adapter, request, {id:'call', confirm:async (a, reasons) => {calls++; expect(a.source).toBe('https://example.test/a'); expect(reasons).toEqual(['critical-cve','unknown-hash']); return false;}}, async e => {audit = JSON.stringify(e);});
  expect(result.status).toBe('denied'); expect(calls).toBe(1); expect(published).toBe(false); expect(audit).not.toContain('password'); expect(audit).not.toContain('secret');
});

test('cancelled late confirmation never publishes', async () => {
  const controller = new AbortController(); let published = false;
  const adapter:Adapter = async () => ({artifact, inspect:async () => [{severity:'confirm',code:'scanner-unavailable'}], publish:async () => {published = true;}, dispose:async () => {}});
  const result = await admit(adapter, request, {id:'call', signal:controller.signal, confirm:async () => {controller.abort(); return true;}}, async () => {});
  expect(result.status).not.toBe('published'); expect(published).toBe(false);
});

test('integrity failure blocks and raw errors never escape', async () => {
  const adapter:Adapter = async () => ({artifact, inspect:async () => [], publish:async () => {throw new IntegrityError('password');}, dispose:async () => {}});
  let audit = ''; const result = await admit(adapter, request, {id:'call', confirm:async () => true}, async e => {audit = JSON.stringify(e);});
  expect(result.status).toBe('blocked'); expect(JSON.stringify(result) + audit).not.toContain('password');
});

test('policy defaults and rejects malformed policy', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'airlock-config-')); const previous = process.env.XDG_CONFIG_HOME;
  try {
    process.env.XDG_CONFIG_HOME = dir;
    expect((await loadPolicy()).reputation.enabled).toBe(false);
    await Bun.write(join(dir, 'airlock', 'policy.json'), '{"trustedGitOrigins":["http://example.test"]}');
    await expect(loadPolicy()).rejects.toThrow();
    await Bun.write(join(dir, 'airlock', 'policy.json'), '{"binaries":{"https://example.test/a":{"signatureUrl":"https://user:pass@example.test/a.sig"}}}');
    await expect(loadPolicy()).rejects.toThrow();
  }
  finally { if (previous === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = previous; await rm(dir, {recursive:true,force:true}); }
});

test('inspection deadline leaves a fresh confirmation window', async () => {
  let published = false;
  const adapter:Adapter = async () => ({artifact, inspect:async signal => {await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), {once:true})); throw new Error('timed out');}, publish:async () => {published = true;}, dispose:async () => {}});
  const result = await admitWithTimeouts(adapter, request, {id:'call', confirm:async (_a, reasons, signal) => {expect(signal.aborted).toBe(false); expect(reasons).toContain('inspection-unavailable'); return true;}}, async () => {}, {phaseMs:10, confirmMs:100});
  expect(result.status).toBe('published'); expect(published).toBe(true);
});

test('hard inspection blocks survive deadline and malformed companion signals', async () => {
  for (const [expired, malformed] of [[false, true], [true, false], [true, true]]) {
    let confirmed = false, published = false;
    const adapter:Adapter = async () => ({
      artifact,
      inspect:async signal => {
        if (expired) await new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), {once:true}));
        return [{severity:'block',code:'integrity-mismatch'}, ...(malformed ? [null as never] : [])];
      },
      publish:async () => {published = true;},
      dispose:async () => {},
    });
    const result = await admitWithTimeouts(adapter, request, {id:'call', confirm:async () => {confirmed = true; return true;}}, async () => {}, {phaseMs:10, confirmMs:100});
    expect(result.status).toBe('blocked');
    expect(result.reasons).toContain('integrity-mismatch');
    expect(result.reasons).toContain('inspection-unavailable');
    expect(confirmed).toBe(false); expect(published).toBe(false);
  }
});

test('caller cancellation still prevents publication when inspection returns a block', async () => {
  const controller = new AbortController(); let published = false, confirmed = false;
  const adapter:Adapter = async () => ({artifact, inspect:async () => {controller.abort(); return [{severity:'block',code:'integrity-mismatch'}];}, publish:async () => {published = true;}, dispose:async () => {}});
  const result = await admit(adapter, request, {id:'call', signal:controller.signal, confirm:async () => {confirmed = true; return true;}}, async () => {});
  expect(result.status).toBe('error'); expect(published).toBe(false); expect(confirmed).toBe(false);
});

test('waits for interrupted inspection before disposal', async () => {
  const controller = new AbortController(); let active = false, disposedWhileActive = false;
  const adapter:Adapter = async () => ({artifact, inspect:async signal => {active = true; controller.abort(); await Bun.sleep(10); expect(signal.aborted).toBe(true); active = false; throw new Error('cancel');}, publish:async () => {}, dispose:async () => {disposedWhileActive = active;}});
  const result = await admit(adapter, request, {id:'call', signal:controller.signal, confirm:async () => true}, async () => {});
  expect(result.status).toBe('error'); expect(disposedWhileActive).toBe(false);
});

test('successful publication remains published after cancellation or disposal error', async () => {
  const controller = new AbortController();
  const adapter:Adapter = async () => ({artifact, inspect:async () => [], publish:async () => {controller.abort();}, dispose:async () => {throw new Error('private');}});
  const result = await admit(adapter, request, {id:'call', signal:controller.signal, confirm:async () => true}, async () => {});
  expect(result.status).toBe('published'); expect(result.reasons).toContain('disposal-error');
});

test('confirmation that synchronously cancels and rejects is observed', async () => {
  const controller = new AbortController();
  const adapter:Adapter = async () => ({artifact, inspect:async () => [{severity:'confirm',code:'unknown-hash'}], publish:async () => {throw new Error('published');}, dispose:async () => {}});
  const result = await admit(adapter, request, {id:'call', signal:controller.signal, confirm:() => {controller.abort(); return Promise.reject(new Error('private'));}}, async () => {});
  expect(result.status).not.toBe('published'); await Bun.sleep(0);
});

test('explicit null policy fields are rejected', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'airlock-null-')); const previous = process.env.XDG_CONFIG_HOME;
  try { process.env.XDG_CONFIG_HOME = dir;
    for (const policy of [{trustedGitOrigins:null}, {trustedRegistries:null}, {binaries:null}, {reputation:null}, {reputation:{enabled:null}}, {reputation:{privateOrigins:null}}]) {
      await Bun.write(join(dir, 'airlock', 'policy.json'), JSON.stringify(policy)); await expect(loadPolicy()).rejects.toThrow();
    }
  } finally { if (previous === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = previous; await rm(dir, {recursive:true,force:true}); }
});

test('strips all URL userinfo, query and fragment', () => {
  const clean = new URL(sanitizeSource('https://user:pass@example.test/a?token=secret#fragment'));
  expect(clean.href).toBe('https://example.test/a');
  expect(clean.username).toBe(''); expect(clean.password).toBe('');
});

test('relative configuration override cannot replace home policy', async () => {
  const home = await mkdtemp(join(tmpdir(), 'airlock-home-'));
  try {
    await Bun.write(join(home, '.config', 'airlock', 'policy.json'), JSON.stringify({trustedGitOrigins:['https://example.test']}));
    const result = await run([process.execPath, '-e', "import {loadPolicy} from './src/config.ts'; console.log(JSON.stringify(await loadPolicy()))"], {cwd:process.cwd(), env:{HOME:home, XDG_CONFIG_HOME:'relative-airlock', PATH:'/usr/bin:/bin'}, signal:new AbortController().signal, timeoutMs:5000, maxBytes:4096});
    expect(JSON.parse(result.stdout).trustedGitOrigins).toEqual(['https://example.test']);
  } finally { await rm(home, {recursive:true,force:true}); }
});

test('relative state override writes audit under home', async () => {
  const home = await mkdtemp(join(tmpdir(), 'airlock-state-'));
  try {
    const script = "import {audit} from './src/audit.ts'; await audit({callId:'1',kind:'binary',outcome:{status:'denied',reasons:['unknown-hash']}})";
    const result = await run([process.execPath, '-e', script], {cwd:process.cwd(), env:{HOME:home, XDG_STATE_HOME:'relative-airlock', PATH:'/usr/bin:/bin'}, signal:new AbortController().signal, timeoutMs:5000, maxBytes:4096});
    expect(result.code).toBe(0);
    expect(await Bun.file(join(home, '.local', 'state', 'airlock', 'audit.jsonl')).exists()).toBe(true);
  } finally { await rm(home, {recursive:true,force:true}); }
});

test('expired confirmation cannot publish even when it later resolves', async () => {
  const deferred = Promise.withResolvers<boolean>(); let published = false;
  const adapter:Adapter = async () => ({artifact, inspect:async () => [{severity:'confirm',code:'unknown-hash'}], publish:async () => {published = true;}, dispose:async () => {}});
  const result = await admitWithTimeouts(adapter, request, {id:'call', confirm:() => deferred.promise}, async () => {}, {phaseMs:100, confirmMs:10});
  deferred.resolve(true);
  expect(result.status).toBe('denied'); expect(published).toBe(false);
});

test('confirmation keeps exact destination while audit receives one reversible display escape', async () => {
  const destination = '/tmp/line\nname\\suffix\u202ehidden';
  const id = 'id\n\u2066tail';
  const home = await mkdtemp(join(tmpdir(), 'airlock-audit-')); const previous = process.env.XDG_STATE_HOME;
  try {
    process.env.XDG_STATE_HOME = home;
    const adapter:Adapter = async () => ({artifact:{...artifact,id,destination}, inspect:async () => [{severity:'confirm',code:'unknown-hash'}], publish:async () => {}, dispose:async () => {}});
    const result = await admit(adapter, {...request,destination}, {id:'call', confirm:async value => {expect(value.id).toBe(id); expect(value.destination).toBe(destination); return false;}}, audit);
    expect(result.artifact?.destination).toBe(destination);
    const record = JSON.parse(await Bun.file(join(home, 'airlock', 'audit.jsonl')).text());
    expect(record.timestamp).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
    expect(record.outcome.artifact.destination).toBe(displayText(destination));
    expect(record.outcome.artifact.id).toBe(displayText(id));
    expect(JSON.parse(`"${record.outcome.artifact.destination}"`)).toBe(destination);
    expect(JSON.parse(`"${record.outcome.artifact.id}"`)).toBe(id);
    expect(record.outcome.artifact.destination).not.toContain('\n');
    expect(record.outcome.artifact.destination).not.toContain('\u202e');
  } finally { if (previous === undefined) delete process.env.XDG_STATE_HOME; else process.env.XDG_STATE_HOME = previous; await rm(home, {recursive:true,force:true}); }
});

test('oversized identities and destinations are rejected without publishing', async () => {
  for (const [id, destination] of [['x'.repeat(513), '/tmp/out'], ['a', 'x'.repeat(4097)]]) {
    let published = false;
    const adapter:Adapter = async () => ({artifact:{...artifact,id,destination}, inspect:async () => [], publish:async () => {published = true;}, dispose:async () => {}});
    const result = await admit(adapter, request, {id:'call', confirm:async () => true}, async () => {});
    expect(result.status).toBe('error'); expect(published).toBe(false);
  }
  let staged = false;
  const adapter:Adapter = async () => {staged = true; throw new Error('must not stage');};
  expect((await admit(adapter, {...request, destination:'x'.repeat(4097)}, {id:'call', confirm:async () => true}, async () => {})).status).toBe('error');
  expect(staged).toBe(false);
});
