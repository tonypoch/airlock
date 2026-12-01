import { expect, test } from 'bun:test';
import { registerPrescan } from '../src/extension';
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
  const ctx = {cwd:work, hasUI:true, ui:{confirm:async () => true}};
  await expect(registered.execute('bad', {kind:'git',source:'http://bad'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'git',source:'https:example.test/a'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'oci',source:'alpine',destination:'x'}, undefined, undefined, ctx)).rejects.toThrow();
  await expect(registered.execute('bad', {kind:'git',source:'https://example.test/a',cwd:'missing'}, undefined, undefined, ctx)).rejects.toThrow();
  expect(received).toHaveLength(0);
  const result = await registered.execute('call-1', {kind:'git',source:'https://example.test/a',cwd:'dir'}, undefined, undefined, ctx);
  expect(JSON.stringify(result)).not.toContain('secret');
  expect(JSON.stringify(result)).not.toContain('/private');
  expect(received).toEqual([[{kind:'git',source:'https://example.test/a',cwd:join(work,'dir')}, 'call-1', true]]);
});
