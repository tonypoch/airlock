import { expect, test } from 'bun:test';
import airlock, { registerAirlock } from '../src/extension';
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll } from 'bun:test';

const work = mkdtempSync(join(tmpdir(), 'airlock-extension-'));
mkdirSync(join(work, 'dir'));
afterAll(() => rmSync(work, {recursive:true, force:true}));

type TestDialog = {render(width:number):string[]; handleInput(data:string):void; dispose():void};
type TestFactory = (tui:unknown, theme:unknown, keys:unknown, done:(result:boolean)=>void)=>TestDialog;
type TestOptions = {overlay:boolean; onHandle(handle:{isFocused():boolean; getBounds():{width:number; height:number}}):void};
function localDialog(key:string, observed?:string[][]) {
  return {custom:async (factory:TestFactory, options:TestOptions) => {
    let result = false;
    const dialog = factory({terminal:{rows:45}}, {}, {}, value => {result = value;});
    const lines = dialog.render(120);
    options.onHandle({isFocused:() => true, getBounds:() => ({width:120, height:lines.length})});
    observed?.push(lines);
    dialog.handleInput(key);
    dialog.dispose();
    return result;
  }};
}

test('registers a separate protected tool and a blocking Bash hook', () => {
  const handlers: Record<string, unknown> = {};
  const pi = {on: (name: string, handler: unknown) => {handlers[name] = handler;}, registerTool: (tool: {name:string}) => {handlers[tool.name] = tool;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerAirlock(pi, async () => ({status:'published', reasons:[]}));
  expect(handlers.bash).toBeUndefined();
  expect(handlers.airlock_download).toMatchObject({name:'airlock_download', approval:'exec'});
  const hook = handlers.tool_call as (event:unknown, ctx:unknown) => unknown;
  expect(hook({toolName:'bash',input:{command:'printf ok'}},{cwd:work})).toBeUndefined();
  expect(hook({toolName:'bash',input:{command:'git clone https://example.test/a'}},{cwd:work})).toMatchObject({block:true});
});

test('falls back to JSON Schema parameters when host API omits zod (Pi compatibility)', () => {
  let registered: {name:string; parameters:unknown} | undefined;
  const pi = {on: () => {}, registerTool: (tool: NonNullable<typeof registered>) => {registered = tool;}};
  registerAirlock(pi, async () => ({status:'published', reasons:[]}));
  expect(registered).toMatchObject({
    name:'airlock_download',
    parameters:{
      type:'object',
      required:['kind','source'],
      additionalProperties:false,
      properties:{kind:{type:'string'}, source:{type:'string'}, cwd:{type:'string'}, destination:{type:'string'}, platform:{type:'string'}},
    },
  });
});

test('only valid structured calls execute, with call identity and confirmation from context', async () => {
  let registered: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<unknown>} | undefined;
  const received: unknown[] = [];
  const pi = {on: () => {}, registerTool: (tool: NonNullable<typeof registered>) => {registered = tool;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerAirlock(pi, async (download, call) => { received.push([download, call.id, await call.confirm({id:'a',kind:'git',source:'safe',destination:'safe'}, ['unknown-hash'], new AbortController().signal)]); return {status:'published', reasons:['https://example.test/?secret=token'], artifact:{id:'private',kind:'git',source:'https://example.test/?secret=token',destination:'/private'}}; });
  if (!registered) throw new Error('tool not registered');
  const ctx = {cwd:work, mode:'tui', hasUI:true, ui:localDialog('a')};
  await expect(registered.execute('bad', {kind:'git',source:'http://bad'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'git',source:'https:example.test/a'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'oci',source:'alpine',destination:'x'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'git',source:'https://example.test/a',cwd:'missing'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'binary',source:'https://example.test/a',destination:'../escape'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'binary',source:'https://example.test/a',destination:'/tmp/outside-work'}, undefined, undefined, ctx)).rejects.toThrow();
  const prevConfigHome = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = work;
  try {
    await expect(registered.execute('bad', {kind:'git',source:'https://example.test/org/airlock.git'}, undefined, undefined, ctx)).rejects.toThrow();
  } finally {
    if (prevConfigHome === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = prevConfigHome;
  }
  const outsideDir = mkdtempSync(join(tmpdir(), 'airlock-outside-'));
  symlinkSync(outsideDir, join(work, 'escape-link'));
  try {
    await expect(registered.execute('bad', {kind:'binary',source:'https://example.test/a',destination:'escape-link/file'}, undefined, undefined, ctx)).rejects.toThrow();
  } finally {
    rmSync(join(work, 'escape-link'), {force:true});
    rmSync(outsideDir, {recursive:true, force:true});
  }
  expect(received).toHaveLength(0);
  const result = await registered.execute('call-1', {kind:'git',source:'https://example.test/a',cwd:'dir'}, undefined, undefined, ctx);
  expect(JSON.stringify(result)).not.toContain('secret');
  expect(result).toMatchObject({isError:false, details:{artifact:{destination:'/private'}, reasons:['invalid-signal']}});
  expect(received).toEqual([[{kind:'git',source:'https://example.test/a',cwd:join(work,'dir')}, 'call-1', true]]);
});

test('confirmation is TUI-only, defaults to denial, and displays sanitized identity', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerAirlock(pi, async (_request, call) => {
    const approved = await call.confirm({id:'id\x1b[31m',kind:'binary',source:'https://user:pass@example.test/file?token=hidden',destination:'/tmp/file'}, ['unknown-hash'], new AbortController().signal);
    return {status:approved ? 'published' : 'denied', reasons:['unknown-hash']};
  });
  if (!tool) throw new Error('tool not registered');
  const calls:string[][] = [];
  const ui = localDialog('\r', calls);
  const input = {kind:'binary',source:'https://example.test/file',destination:'target'};
  for (const mode of ['print','rpc','json']) {
    expect(await tool.execute('id', input, undefined, undefined, {cwd:work, mode, hasUI:true, ui})).toMatchObject({isError:true});
  }
  expect(calls).toHaveLength(0);
  expect(await tool.execute('id', input, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui})).toMatchObject({isError:true});
  expect(calls).toHaveLength(1);
  const title = calls[0].join('\n');
  expect(title).toContain('unknown-hash');
  expect(title).toContain('example.test/file');
  expect(title).toContain('/tmp/file');
  expect(title).not.toContain('pass');
  expect(title).not.toContain('hidden');
  expect(title).not.toContain('\x1b');
  expect(title).toContain('Press a to approve');
});

test('dialog abort and insufficient terminal space cannot approve', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  const controller = new AbortController();
  registerAirlock(pi, async (_request, call) => ({status:await call.confirm({id:'sha256:abc',kind:'binary',source:'https://example.test/a',destination:'/long/target'}, ['unknown-hash'], controller.signal) ? 'published' : 'denied', reasons:[]}));
  if (!tool) throw new Error('tool not registered');
  const input = {kind:'binary',source:'https://example.test/a',destination:'target'};
  const custom = (abort:boolean) => async (factory:TestFactory, options:TestOptions) => {
    let result = false;
    const dialog = factory({terminal:{rows:45}}, {}, {}, value => {result = value;});
    const lines = dialog.render(80);
    options.onHandle({isFocused:() => true, getBounds:() => ({width:80, height:abort ? lines.length : 1})});
    if (abort) controller.abort();
    dialog.handleInput('a');
    dialog.dispose();
    return result;
  };
  expect(await tool.execute('small', input, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui:{custom:custom(false)}})).toMatchObject({isError:true});
  expect(await tool.execute('abort', input, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui:{custom:custom(true)}})).toMatchObject({isError:true});
});

test('concurrent confirmations are serialized and disposal denies only the current artifact', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerAirlock(pi, async (_request, call) => ({status:await call.confirm({id:call.id,kind:'binary',source:'https://example.test/a',destination:call.id}, ['unknown-hash'], new AbortController().signal) ? 'published' : 'denied', reasons:[]}));
  if (!tool) throw new Error('tool not registered');
  const ready = [Promise.withResolvers<TestDialog>(), Promise.withResolvers<TestDialog>()];
  const shown:string[][] = [];
  const ui = {custom:async (factory:TestFactory, options:TestOptions) => {
    const result = Promise.withResolvers<boolean>();
    const dialog = factory({}, {}, {}, result.resolve);
    const lines = dialog.render(120);
    options.onHandle({isFocused:() => true, getBounds:() => ({width:120, height:lines.length})});
    shown.push(lines); ready[shown.length - 1].resolve(dialog);
    return result.promise;
  }};
  const input = {kind:'binary',source:'https://example.test/a',destination:'target'};
  const first = tool.execute('first', input, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui});
  const second = tool.execute('second', input, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui});
  const firstDialog = await ready[0].promise;
  expect(shown).toHaveLength(1);
  expect(shown[0].join('\n')).toContain('ID: first');
  firstDialog.dispose();
  expect(await first).toMatchObject({isError:true});
  const secondDialog = await ready[1].promise;
  expect(shown[1].join('\n')).toContain('ID: second');
  secondDialog.handleInput('a');
  expect(await second).toMatchObject({isError:false});
});

test('default factory denies unknown binaries outside TUI and publishes only after explicit approval', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  const oldFetch = globalThis.fetch, oldConfig = process.env.XDG_CONFIG_HOME, oldState = process.env.XDG_STATE_HOME;
  process.env.XDG_CONFIG_HOME = join(work, 'config'); process.env.XDG_STATE_HOME = join(work, 'state');
  globalThis.fetch = (async () => new Response('scanned bytes')) as typeof fetch;
  try {
    airlock(pi);
    if (!tool) throw new Error('tool not registered');
    let prompts = 0;
    const ui = {custom:async (factory:TestFactory, options:TestOptions) => {prompts++; return localDialog('a').custom(factory, options);}};
    const input = {kind:'binary', source:'https://example.test/unknown', destination:'denied'};
    const denied = await tool.execute('headless', input, undefined, undefined, {cwd:work, mode:'print', hasUI:true, ui});
    expect(denied).toMatchObject({isError:true});
    expect(prompts).toBe(0);
    expect(await Bun.file(join(work, 'denied')).exists()).toBe(false);
    const refused = await tool.execute('refused', {...input, destination:'refused'}, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui:localDialog('\r')});
    expect(refused).toMatchObject({isError:true});
    expect(await Bun.file(join(work, 'refused')).exists()).toBe(false);
    const allowed = await tool.execute('allowed', {...input, destination:'allowed'}, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui});
    expect(allowed).toMatchObject({isError:false});
    expect(await Bun.file(join(work, 'allowed')).text()).toBe('scanned bytes');
    expect(prompts).toBe(1);
  } finally {
    globalThis.fetch = oldFetch;
    if (oldConfig === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldConfig;
    if (oldState === undefined) delete process.env.XDG_STATE_HOME; else process.env.XDG_STATE_HOME = oldState;
  }
});

test('default factory passes the configured Airlock reputation key to the real adapter', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  const oldFetch = globalThis.fetch, oldConfig = process.env.XDG_CONFIG_HOME, oldState = process.env.XDG_STATE_HOME, oldKey = process.env.AIRLOCK_VT_API_KEY;
  const config = join(work, 'vt-config');
  mkdirSync(join(config, 'airlock'), {recursive:true});
  writeFileSync(join(config, 'airlock', 'policy.json'), JSON.stringify({reputation:{enabled:true}}));
  process.env.XDG_CONFIG_HOME = config; process.env.XDG_STATE_HOME = join(work, 'state'); process.env.AIRLOCK_VT_API_KEY = 'fixture-key';
  let suppliedKey:string | null = null;
  globalThis.fetch = (async (input, init) => {
    if (String(input).startsWith('https://www.virustotal.com/')) {
      suppliedKey = new Headers(init?.headers).get('x-apikey');
      return Response.json({data:{attributes:{last_analysis_stats:{malicious:0,suspicious:0,harmless:1}}}});
    }
    return new Response('fixture');
  }) as typeof fetch;
  try {
    airlock(pi);
    if (!tool) throw new Error('tool not registered');
    await tool.execute('vt', {kind:'binary',source:'https://example.test/fixture',destination:'vt-output'}, undefined, undefined, {cwd:work, mode:'print', hasUI:false});
    expect(suppliedKey).toBe('fixture-key');
    expect(await Bun.file(join(work, 'vt-output')).exists()).toBe(false);
  } finally {
    globalThis.fetch = oldFetch;
    if (oldConfig === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldConfig;
    if (oldState === undefined) delete process.env.XDG_STATE_HOME; else process.env.XDG_STATE_HOME = oldState;
    if (oldKey === undefined) delete process.env.AIRLOCK_VT_API_KEY; else process.env.AIRLOCK_VT_API_KEY = oldKey;
  }
});

test('named-secret failures do not use an environment key or silently publish', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  const oldFetch = globalThis.fetch, oldConfig = process.env.XDG_CONFIG_HOME, oldState = process.env.XDG_STATE_HOME, oldKey = process.env.AIRLOCK_VT_API_KEY;
  const config = join(work, 'named-vt-config');
  mkdirSync(join(config, 'airlock'), {recursive:true});
  writeFileSync(join(config, 'airlock', 'policy.json'), JSON.stringify({binaries:{'https://example.test/fixture':{sha256:new Bun.CryptoHasher('sha256').update('fixture').digest('hex')}},reputation:{enabled:true,secretName:'missing-test-secret'}}));
  process.env.XDG_CONFIG_HOME = config; process.env.XDG_STATE_HOME = join(work, 'state'); process.env.AIRLOCK_VT_API_KEY = 'must-not-fall-back';
  let reputationRequests = 0;
  globalThis.fetch = (async input => {
    if (String(input).startsWith('https://www.virustotal.com/')) {reputationRequests++; throw new Error('unexpected reputation request');}
    return new Response('fixture');
  }) as typeof fetch;
  try {
    airlock(pi);
    if (!tool) throw new Error('tool not registered');
    const result = await tool.execute('named-vt', {kind:'binary',source:'https://example.test/fixture',destination:'named-vt-output'}, undefined, undefined, {cwd:work, mode:'print', hasUI:false});
    expect(result).toMatchObject({isError:true,details:{reasons:['reputation-unavailable']}});
    expect(await Bun.file(join(work, 'named-vt-output')).exists()).toBe(false);
    expect(reputationRequests).toBe(0);
    expect(JSON.stringify(result)).not.toContain('must-not-fall-back');
  } finally {
    globalThis.fetch = oldFetch;
    if (oldConfig === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = oldConfig;
    if (oldState === undefined) delete process.env.XDG_STATE_HOME; else process.env.XDG_STATE_HOME = oldState;
    if (oldKey === undefined) delete process.env.AIRLOCK_VT_API_KEY; else process.env.AIRLOCK_VT_API_KEY = oldKey;
  }
});
