import { expect, test } from 'bun:test';
import { admit, IntegrityError, type Adapter } from '../src/admission';
import { loadPolicy } from '../src/config';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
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
  const dir = await mkdtemp(join(tmpdir(), 'prescan-config-')); const previous = process.env.XDG_CONFIG_HOME;
  try { process.env.XDG_CONFIG_HOME = dir; expect((await loadPolicy()).reputation.enabled).toBe(false); await Bun.write(join(dir, 'omp-prescan', 'policy.json'), '{"trustedGitOrigins":["http://example.test"]}'); await expect(loadPolicy()).rejects.toThrow(); }
  finally { if (previous === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = previous; await rm(dir, {recursive:true,force:true}); }
});
