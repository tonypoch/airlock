import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createMcpSession } from '../src/hosts/mcp-server';

const work = mkdtempSync(join(tmpdir(), 'airlock-mcp-'));
mkdirSync(join(work, 'sub'));
afterAll(() => rmSync(work, {recursive:true, force:true}));

type JsonRpc = {jsonrpc:'2.0'; id?:string|number|null; method?:string; params?:any; result?:any; error?:any};

function createHarness(execute:Parameters<typeof createMcpSession>[0]['execute'], options?:{confirmTimeoutMs?:number}) {
  const sent:JsonRpc[] = [];
  const waiters:Array<(msg:JsonRpc)=>void> = [];
  const session = createMcpSession({
    execute,
    defaultCwd:() => work,
    confirmTimeoutMs:options?.confirmTimeoutMs,
    send(msg) {
      const rpc = msg as JsonRpc;
      sent.push(rpc);
      while (waiters.length) waiters.shift()!(rpc);
    },
  });
  const nextMessage = () => new Promise<JsonRpc>(resolve => { waiters.push(resolve); });
  return {session, sent, nextMessage};
}

test('initialize and tools/list expose airlock_download with strict schema', async () => {
  const {session, sent} = createHarness(async () => ({status:'published', reasons:[]}));
  await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{elicitation:{}}}});
  expect(sent[0]).toMatchObject({id:1, result:{protocolVersion:'2025-06-18', serverInfo:{name:'airlock'}, capabilities:{tools:{}}}});

  await session.handleMessage({jsonrpc:'2.0', id:2, method:'tools/list'});
  expect(sent[1].result.tools).toHaveLength(1);
  expect(sent[1].result.tools[0]).toMatchObject({
    name:'airlock_download',
    inputSchema:{type:'object', required:['kind','source'], additionalProperties:false},
  });
});

test('fails closed when client does not advertise elicitation capability', async () => {
  const {session, sent} = createHarness(async (_req, call) => {
    const approved = await call.confirm({id:'sha256:abc', kind:'binary', source:'https://user:secret@example.test/bin?token=1', destination:join(work, 'bin')}, ['unknown-hash'], new AbortController().signal);
    return {status:approved ? 'published' : 'denied', reasons:['unknown-hash']};
  });
  await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{}}});
  await session.handleMessage({jsonrpc:'2.0', id:2, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'binary', source:'https://example.test/bin', destination:'bin'}}});
  expect(sent.filter(m => m.method === 'elicitation/create')).toHaveLength(0);
  const reply = sent.find(m => m.id === 2)!;
  expect(reply.result.isError).toBe(true);
  expect(reply.result.content[0].text).toContain('Artifact admission: denied');
});

test('MCP elicitation requires explicit approve === true and rejects empty auto-approve content', async () => {
  for (const response of [
    {action:'accept', content:{}},
    {action:'accept', content:{approve:false}},
    {action:'decline', content:{approve:true}},
    {action:'cancel'},
  ]) {
    const {session, sent, nextMessage} = createHarness(async (_req, call) => {
      const approved = await call.confirm({id:'sha256:abc', kind:'binary', source:'https://user:pass@example.test/bin?k=v', destination:join(work, 'bin')}, ['unknown-hash'], new AbortController().signal);
      return {status:approved ? 'published' : 'denied', reasons:['unknown-hash']};
    });
    await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{elicitation:{}}}});
    const elicitPromise = nextMessage();
    const callPromise = session.handleMessage({jsonrpc:'2.0', id:2, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'binary', source:'https://example.test/bin', destination:'bin'}}});
    const elicit = await elicitPromise;
    expect(elicit.method).toBe('elicitation/create');
    expect(elicit.params.message).not.toContain('pass');
    expect(elicit.params.message).not.toContain('k=v');
    expect(elicit.params.requestedSchema).toMatchObject({type:'object', required:['approve'], properties:{approve:{type:'boolean', default:false}}});
    await session.handleMessage({jsonrpc:'2.0', id:elicit.id!, result:response});
    await callPromise;
    const reply = sent.find(m => m.id === 2)!;
    expect(reply.result.isError).toBe(true);
  }
});

test('MCP elicitation publishes when user explicitly accepts with approve: true', async () => {
  const {session, sent, nextMessage} = createHarness(async (_req, call) => {
    const approved = await call.confirm({id:'sha256:good', kind:'binary', source:'https://example.test/bin', destination:join(work, 'bin')}, ['untrusted-provenance'], new AbortController().signal);
    return {status:approved ? 'published' : 'denied', reasons:['untrusted-provenance']};
  });
  await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{elicitation:{}}}});
  const elicitPromise = nextMessage();
  const callPromise = session.handleMessage({jsonrpc:'2.0', id:2, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'binary', source:'https://example.test/bin', destination:'bin'}}});
  const elicit = await elicitPromise;
  await session.handleMessage({jsonrpc:'2.0', id:elicit.id!, result:{action:'accept', content:{approve:true}}});
  await callPromise;
  const reply = sent.find(m => m.id === 2)!;
  expect(reply.result.isError).toBe(false);
  expect(reply.result.content[0].text).toContain('Artifact admission: published');
});

test('resolves relative cwd via MCP roots/list when supported', async () => {
  let seenCwd = '';
  const {session, sent, nextMessage} = createHarness(async req => {
    seenCwd = req.cwd;
    return {status:'published', reasons:[]};
  });
  await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{roots:{}}}});
  const rootsPromise = nextMessage();
  const callPromise = session.handleMessage({jsonrpc:'2.0', id:2, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'git', source:'https://example.test/repo.git', cwd:'sub'}}});
  const rootsReq = await rootsPromise;
  expect(rootsReq.method).toBe('roots/list');
  await session.handleMessage({jsonrpc:'2.0', id:rootsReq.id!, result:{roots:[{uri:pathToFileURL(work).href}]}});
  await callPromise;
  expect(seenCwd).toBe(join(work, 'sub'));
  expect(sent.find(m => m.id === 2)?.result.isError).toBe(false);
});

test('notifications/cancelled aborts in-flight elicitation and denies publication', async () => {
  let approvedResult:boolean | undefined;
  const {session, nextMessage} = createHarness(async (_req, call) => {
    approvedResult = await call.confirm({id:'sha256:c', kind:'binary', source:'https://example.test/c', destination:join(work, 'c')}, ['unknown-hash'], call.signal ?? new AbortController().signal);
    return {status:approvedResult ? 'published' : 'denied', reasons:['cancelled']};
  });
  await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{elicitation:{}}}});
  const elicitPromise = nextMessage();
  const callPromise = session.handleMessage({jsonrpc:'2.0', id:42, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'binary', source:'https://example.test/c', destination:'c'}}});
  await elicitPromise;
  await session.handleMessage({jsonrpc:'2.0', method:'notifications/cancelled', params:{requestId:42}});
  await callPromise;
  expect(approvedResult).toBe(false);
});

test('stdio subprocess speaks newline-delimited MCP JSON-RPC', async () => {
  const proc = Bun.spawn([process.execPath, 'src/hosts/mcp-server.ts'], {
    stdin:'pipe',
    stdout:'pipe',
    stderr:'pipe',
  });
  proc.stdin.write(`${JSON.stringify({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{}}})}\n`);
  proc.stdin.write(`${JSON.stringify({jsonrpc:'2.0', id:2, method:'tools/list'})}\n`);
  proc.stdin.end();
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  expect(code).toBe(0);
  expect(stderr).toBe('');
  const lines = stdout.trim().split('\n').map(line => JSON.parse(line));
  expect(lines).toHaveLength(2);
  expect(lines[0]).toMatchObject({id:1, result:{serverInfo:{name:'airlock'}}});
  expect(lines[1].result.tools[0].name).toBe('airlock_download');
});

test('rejects re-initialization, duplicate active IDs, concurrency overflow, and plugin-root cwd', async () => {
  const gate = Promise.withResolvers<void>();
  const sent:JsonRpc[] = [];
  const session = createMcpSession({
    execute:async () => { await gate.promise; return {status:'published', reasons:[]}; },
    defaultCwd:() => work,
    pluginRoots:[join(work, 'sub')],
    maxConcurrentCalls:1,
    send(msg) { sent.push(msg as JsonRpc); },
  });
  await session.handleMessage({jsonrpc:'2.0', id:1, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{}}});
  await session.handleMessage({jsonrpc:'2.0', id:2, method:'initialize', params:{protocolVersion:'2025-06-18', capabilities:{elicitation:{}}}});
  expect(sent.find(m => m.id === 2)?.error?.code).toBe(-32600);

  const first = session.handleMessage({jsonrpc:'2.0', id:10, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'git', source:'https://example.test/a'}}});
  await session.handleMessage({jsonrpc:'2.0', id:10, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'git', source:'https://example.test/b'}}});
  expect(sent.find(m => m.id === 10 && m.error)?.error?.message).toBe('Duplicate request ID');

  await session.handleMessage({jsonrpc:'2.0', id:11, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'git', source:'https://example.test/c'}}});
  expect(sent.find(m => m.id === 11)?.error?.code).toBe(-32000);

  gate.resolve();
  await first;

  await session.handleMessage({jsonrpc:'2.0', id:12, method:'tools/call', params:{name:'airlock_download', arguments:{kind:'binary', source:'https://example.test/bin', cwd:join(work, 'sub'), destination:'tool'}}});
  expect(sent.find(m => m.id === 12)?.result?.isError).toBe(true);
  expect(sent.find(m => m.id === 12)?.result?.content[0].text).toBe('Invalid download request');
});
