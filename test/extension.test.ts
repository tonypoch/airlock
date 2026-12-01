import { expect, test } from 'bun:test';
import prescan, { registerPrescan } from '../src/extension';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll } from 'bun:test';

const work = mkdtempSync(join(tmpdir(), 'prescan-extension-'));
mkdirSync(join(work, 'dir'));
afterAll(() => rmSync(work, {recursive:true, force:true}));

test('registers a separate protected tool and a blocking Bash hook', () => {
  const handlers: Record<string, unknown> = {};
  const pi = {on: (name: string, handler: unknown) => {handlers[name] = handler;}, registerTool: (tool: {name:string}) => {handlers[tool.name] = tool;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerPrescan(pi, async () => ({status:'published', reasons:[]}));
  expect(handlers.bash).toBeUndefined();
  expect(handlers.prescan_download).toMatchObject({name:'prescan_download', approval:'exec'});
  const hook = handlers.tool_call as (event:unknown, ctx:unknown) => unknown;
  expect(hook({toolName:'bash',input:{command:'printf ok'}},{cwd:work})).toBeUndefined();
  expect(hook({toolName:'bash',input:{command:'git clone https://example.test/a'}},{cwd:work})).toMatchObject({block:true});
});

test('only valid structured calls execute, with call identity and confirmation from context', async () => {
  let registered: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<unknown>} | undefined;
  const received: unknown[] = [];
  const pi = {on: () => {}, registerTool: (tool: NonNullable<typeof registered>) => {registered = tool;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerPrescan(pi, async (download, call) => { received.push([download, call.id, await call.confirm({id:'a',kind:'git',source:'safe',destination:'safe'}, ['unknown-hash'], new AbortController().signal)]); return {status:'published', reasons:['https://example.test/?secret=token'], artifact:{id:'private',kind:'git',source:'https://example.test/?secret=token',destination:'/private'}}; });
  if (!registered) throw new Error('tool not registered');
  const ctx = {cwd:work, mode:'tui', hasUI:true, ui:{select:async () => 'Approve'}};
  await expect(registered.execute('bad', {kind:'git',source:'http://bad'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'git',source:'https:example.test/a'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'oci',source:'alpine',destination:'x'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'git',source:'https://example.test/a',cwd:'missing'}, undefined, undefined, ctx)).rejects.toThrow();
  expect(received).toHaveLength(0);
  const result = await registered.execute('call-1', {kind:'git',source:'https://example.test/a',cwd:'dir'}, undefined, undefined, ctx);
  expect(JSON.stringify(result)).not.toContain('secret');
  expect(result).toMatchObject({isError:false, details:{artifact:{destination:'/private'}, reasons:['invalid-signal']}});
  expect(received).toEqual([[{kind:'git',source:'https://example.test/a',cwd:join(work,'dir')}, 'call-1', true]]);
});

test('confirmation is TUI-only, defaults to denial, and displays sanitized identity', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  registerPrescan(pi, async (_request, call) => {
    const approved = await call.confirm({id:'id\x1b[31m',kind:'binary',source:'https://user:pass@example.test/file?token=hidden',destination:'/tmp/file'}, ['unknown-hash'], new AbortController().signal);
    return {status:approved ? 'published' : 'denied', reasons:['unknown-hash']};
  });
  if (!tool) throw new Error('tool not registered');
  const calls:unknown[][] = [];
  const ui = {select:async (...args:unknown[]) => {calls.push(args); return 'Deny';}};
  const input = {kind:'binary',source:'https://example.test/file',destination:'target'};
  for (const mode of ['print','rpc','json']) {
    expect(await tool.execute('id', input, undefined, undefined, {cwd:work, mode, hasUI:true, ui})).toMatchObject({isError:true});
  }
  expect(calls).toHaveLength(0);
  expect(await tool.execute('id', input, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui})).toMatchObject({isError:true});
  expect(calls).toHaveLength(1);
  const [title, options, opts] = calls[0] as [string, string[], {signal:AbortSignal; timeout:number}];
  expect(title).toContain('unknown-hash');
  expect(title).toContain('example.test/file');
  expect(title).toContain('/tmp/file');
  expect(title).not.toContain('pass');
  expect(title).not.toContain('hidden');
  expect(title).not.toContain('\x1b');
  expect(options).toEqual(['Deny','Approve']);
  expect(opts.signal).toBeInstanceOf(AbortSignal);
  expect(opts.timeout).toBe(60_000);
});

test('default factory denies unknown binaries outside TUI and publishes only after explicit approval', async () => {
  let tool: {execute:(id:string, input:unknown, signal:AbortSignal|undefined, update:unknown, ctx:unknown) => Promise<any>} | undefined;
  const pi = {on: () => {}, registerTool: (value:NonNullable<typeof tool>) => {tool = value;}, zod: {object: () => ({}), string: () => ({optional: () => ({})})}};
  const oldFetch = globalThis.fetch, oldConfig = process.env.XDG_CONFIG_HOME, oldState = process.env.XDG_STATE_HOME;
  process.env.XDG_CONFIG_HOME = join(work, 'config'); process.env.XDG_STATE_HOME = join(work, 'state');
  globalThis.fetch = (async () => new Response('scanned bytes')) as typeof fetch;
  try {
    prescan(pi);
    if (!tool) throw new Error('tool not registered');
    let prompts = 0;
    const ui = {select:async (_title:string, _options:string[], opts:{signal:AbortSignal}) => {prompts++; expect(opts.signal).toBeDefined(); return 'Approve';}};
    const input = {kind:'binary', source:'https://example.test/unknown', destination:'denied'};
    const denied = await tool.execute('headless', input, undefined, undefined, {cwd:work, mode:'print', hasUI:true, ui});
    expect(denied).toMatchObject({isError:true});
    expect(prompts).toBe(0);
    expect(await Bun.file(join(work, 'denied')).exists()).toBe(false);
    const refused = await tool.execute('refused', {...input, destination:'refused'}, undefined, undefined, {cwd:work, mode:'tui', hasUI:true, ui:{select:async () => undefined}});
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
