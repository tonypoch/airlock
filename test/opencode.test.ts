import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createOpenCodePlugin, type OpenCodeToolFactory } from '../src/hosts/opencode';

const work = mkdtempSync(join(tmpdir(), 'airlock-opencode-'));
mkdirSync(join(work, 'sub'));
afterAll(() => rmSync(work, {recursive:true, force:true}));

const fakeToolFactory:OpenCodeToolFactory = Object.assign(
  <T>(def:T) => def,
  {
    schema:{
      string:() => {
        const node = {optional:() => node, describe:() => node};
        return node;
      },
    },
  },
);

test('tool.execute.before allows native bash and unrelated tools while blocking recognized downloads', async () => {
  const plugin = await createOpenCodePlugin({directory:work}, {toolFactory:fakeToolFactory, execute:async () => ({status:'published', reasons:[]})});
  const before = plugin['tool.execute.before'];

  await expect(before({tool:'read'}, {args:{filePath:'/etc/hosts'}})).resolves.toBeUndefined();
  await expect(before({tool:'bash'}, {args:{command:'printf ok'}})).resolves.toBeUndefined();
  await expect(before({tool:'bash'}, {args:{command:'git clone https://user:secret@example.test/a.git'}})).rejects.toThrow('airlock_download');
  await expect(before({tool:'bash'}, {args:{command:'docker pull alpine | cat'}})).rejects.toThrow('Unsupported or unsafe download command');
  await expect(before({tool:'bash'}, {args:{}})).rejects.toThrow('Unsupported or unsafe download command');
});

test('airlock_download fails closed when ctx.ask is missing or rejects', async () => {
  const plugin = await createOpenCodePlugin({directory:work}, {
    toolFactory:fakeToolFactory,
    execute:async (_req, call) => {
      const approved = await call.confirm({id:'sha256:abc', kind:'binary', source:'https://user:pass@example.test/bin?token=1', destination:join(work, 'bin')}, ['unknown-hash'], new AbortController().signal);
      return {status:approved ? 'published' : 'denied', reasons:['unknown-hash']};
    },
  });
  const tool = plugin.tool.airlock_download;
  const input = {kind:'binary', source:'https://example.test/bin', destination:'bin'};

  await expect(tool.execute(input, {sessionID:'s1', messageID:'m1', agent:'a1', directory:work, abort:new AbortController().signal})).rejects.toThrow('Artifact admission: denied');

  await expect(tool.execute(input, {
    sessionID:'s1',
    messageID:'m1',
    agent:'a1',
    directory:work,
    abort:new AbortController().signal,
    ask:async () => { throw new Error('rejected'); },
  })).rejects.toThrow('Artifact admission: denied');
});

test('airlock_download uses ctx.ask with sanitized metadata and empty always list', async () => {
  const asked:Array<{permission:string; patterns:string[]; always:string[]; metadata:Record<string, unknown>}> = [];
  const plugin = await createOpenCodePlugin({directory:work}, {
    toolFactory:fakeToolFactory,
    execute:async (req, call) => {
      expect(req.cwd).toBe(join(work, 'sub'));
      const approved = await call.confirm({id:'sha256:good', kind:'binary', source:'https://user:secret@example.test/bin?key=hidden', destination:join(work, 'sub', 'bin')}, ['untrusted-provenance'], new AbortController().signal);
      return {status:approved ? 'published' : 'denied', reasons:['untrusted-provenance'], artifact:{id:'sha256:good', kind:'binary', source:req.source, destination:join(work, 'sub', 'bin')}};
    },
  });
  const tool = plugin.tool.airlock_download;
  const result = await tool.execute({kind:'binary', source:'https://example.test/bin', cwd:'sub', destination:'bin'}, {
    sessionID:'s1',
    messageID:'m1',
    agent:'a1',
    directory:work,
    abort:new AbortController().signal,
    ask:async req => { asked.push(req); },
  });

  expect(result).toContain('Artifact admission: published');
  expect(asked).toHaveLength(1);
  expect(asked[0].permission).toBe('airlock_download');
  expect(asked[0].always).toEqual([]);
  expect(asked[0].patterns).toHaveLength(1);
  expect(asked[0].patterns[0]).toContain('sha256:good');
  expect(JSON.stringify(asked[0].metadata)).not.toContain('secret');
  expect(JSON.stringify(asked[0].metadata)).not.toContain('hidden');
});

test('aborted confirmation does not publish even if ctx.ask later resolves', async () => {
  const controller = new AbortController();
  const deferred = Promise.withResolvers<void>();
  const plugin = await createOpenCodePlugin({directory:work}, {
    toolFactory:fakeToolFactory,
    execute:async (_req, call) => {
      const approved = await call.confirm({id:'sha256:late', kind:'binary', source:'https://example.test/bin', destination:join(work, 'bin')}, ['unknown-hash'], call.signal ?? controller.signal);
      return {status:approved ? 'published' : 'denied', reasons:['cancelled']};
    },
  });
  const pending = plugin.tool.airlock_download.execute({kind:'binary', source:'https://example.test/bin', destination:'bin'}, {
    sessionID:'s1',
    messageID:'m1',
    agent:'a1',
    directory:work,
    abort:controller.signal,
    ask:() => deferred.promise,
  });
  controller.abort();
  deferred.resolve();
  await expect(pending).rejects.toThrow('Artifact admission: denied');
});
