#!/usr/bin/env bun
import { realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import pkg from '../../package.json';
import {
  TOOL_DESCRIPTION,
  TOOL_JSON_SCHEMA,
  TOOL_NAME,
  defaultExecuteDownload,
  formatConfirmationLines,
  formatOutcome,
  parseDownloadRequest,
  type Confirm,
  type DownloadInput,
  type ExecuteDownload,
} from '../runtime';

type JsonRpcId = string | number;
type JsonRpcMessage = {
  jsonrpc?:unknown;
  id?:JsonRpcId | null;
  method?:unknown;
  params?:unknown;
  result?:unknown;
  error?:unknown;
};

const MAX_CONCURRENT_CALLS = 8;
const MAX_LINE_BYTES = 256 * 1024;
const PLUGIN_ROOT = resolve(import.meta.dir, '../..');

const isRecord = (v:unknown):v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const isId = (v:unknown):v is JsonRpcId => typeof v === 'string' || typeof v === 'number';

function isSameOrInside(base:string, candidate:string):boolean {
  const rel = relative(base, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function isInsidePluginRoot(dir:string, pluginRoots:readonly string[]):boolean {
  const candidates = [resolve(dir)];
  try { candidates.push(realpathSync(dir)); } catch {}
  for (const root of pluginRoots) {
    const roots = [resolve(root)];
    try { roots.push(realpathSync(root)); } catch {}
    for (const c of candidates) {
      for (const r of roots) {
        if (isSameOrInside(r, c)) return true;
      }
    }
  }
  return false;
}

export function createMcpSession(options:{
  send:(message:unknown) => void;
  execute?:ExecuteDownload;
  defaultCwd?:() => string;
  pluginRoots?:readonly string[];
  confirmTimeoutMs?:number;
  rootsTimeoutMs?:number;
  maxConcurrentCalls?:number;
}) {
  const execute = options.execute ?? defaultExecuteDownload;
  const defaultCwd = options.defaultCwd ?? (() => process.cwd());
  const pluginRoots = options.pluginRoots ?? [
    PLUGIN_ROOT,
    ...[process.env.PLUGIN_ROOT, process.env.CLAUDE_PLUGIN_ROOT, process.env.CODEX_PLUGIN_ROOT].filter((v):v is string => typeof v === 'string' && isAbsolute(v)),
  ];
  const confirmTimeoutMs = options.confirmTimeoutMs ?? 60_000;
  const rootsTimeoutMs = options.rootsTimeoutMs ?? 5_000;
  const maxConcurrentCalls = options.maxConcurrentCalls ?? MAX_CONCURRENT_CALLS;

  let initialized = false;
  let supportsElicitation = false;
  let supportsRoots = false;
  let nextServerRequestId = 1;
  let confirmationTail:Promise<void> = Promise.resolve();

  const pendingClientResponses = new Map<JsonRpcId, {resolve:(msg:JsonRpcMessage)=>void; reject:(err:Error)=>void}>();
  const inFlightCalls = new Map<JsonRpcId, AbortController>();

  function sendResult(id:JsonRpcId, result:unknown) {
    options.send({jsonrpc:'2.0', id, result});
  }

  function sendError(id:JsonRpcId | null, code:number, message:string) {
    options.send({jsonrpc:'2.0', id, error:{code, message}});
  }

  function requestClient(method:string, params:unknown, timeoutMs:number, signal?:AbortSignal):Promise<JsonRpcMessage> {
    if (signal?.aborted) return Promise.reject(new Error('Cancelled'));
    const id = `airlock-${nextServerRequestId++}`;
    return new Promise<JsonRpcMessage>((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        pendingClientResponses.delete(id);
      };
      const onAbort = () => {
        cleanup();
        options.send({jsonrpc:'2.0', method:'notifications/cancelled', params:{requestId:id}});
        reject(new Error('Cancelled'));
      };
      const timer = setTimeout(() => {
        cleanup();
        options.send({jsonrpc:'2.0', method:'notifications/cancelled', params:{requestId:id}});
        reject(new Error('Timeout'));
      }, timeoutMs);
      signal?.addEventListener('abort', onAbort, {once:true});
      pendingClientResponses.set(id, {
        resolve(msg) { cleanup(); resolve(msg); },
        reject(err) { cleanup(); reject(err); },
      });
      options.send({jsonrpc:'2.0', id, method, params});
    });
  }

  async function resolveBaseCwd(rawCwd:unknown, signal:AbortSignal):Promise<string | undefined> {
    if (typeof rawCwd === 'string' && isAbsolute(rawCwd)) {
      return isInsidePluginRoot(rawCwd, pluginRoots) ? undefined : rawCwd;
    }
    if (supportsRoots) {
      try {
        const reply = await requestClient('roots/list', {}, rootsTimeoutMs, signal);
        const roots = isRecord(reply.result) && Array.isArray(reply.result.roots) ? reply.result.roots : [];
        for (const root of roots) {
          if (isRecord(root) && typeof root.uri === 'string' && root.uri.startsWith('file://')) {
            try {
              const path = fileURLToPath(root.uri);
              if (!isInsidePluginRoot(path, pluginRoots)) return path;
            } catch {}
          }
        }
      } catch {}
    }
    const fallback = defaultCwd();
    return isInsidePluginRoot(fallback, pluginRoots) ? undefined : fallback;
  }

  function createConfirm():Confirm {
    return async (artifact, reasons, confirmationSignal) => {
      if (confirmationSignal.aborted || !supportsElicitation) return false;
      const previous = confirmationTail;
      const slot = Promise.withResolvers<void>();
      confirmationTail = previous.then(() => slot.promise);
      const cancelled = Promise.withResolvers<void>();
      const onAbort = () => cancelled.resolve();
      confirmationSignal.addEventListener('abort', onAbort, {once:true});
      try {
        if (confirmationSignal.aborted) return false;
        await Promise.race([previous, cancelled.promise]);
        if (confirmationSignal.aborted) return false;
        const message = formatConfirmationLines(artifact, reasons).join('\n');
        const reply = await requestClient('elicitation/create', {
          message,
          requestedSchema:{
            type:'object',
            properties:{
              approve:{
                type:'boolean',
                title:'Approve artifact publication',
                description:'Explicitly confirm publishing this inspected artifact.',
                default:false,
              },
            },
            required:['approve'],
          },
        }, Math.min(confirmTimeoutMs, 60_000), confirmationSignal);
        if (confirmationSignal.aborted || reply.error !== undefined || !isRecord(reply.result)) return false;
        const action = reply.result.action;
        const content = reply.result.content;
        return action === 'accept' && isRecord(content) && content.approve === true && !confirmationSignal.aborted;
      } catch {
        return false;
      } finally {
        confirmationSignal.removeEventListener('abort', onAbort);
        slot.resolve();
      }
    };
  }

  async function handleToolCall(id:JsonRpcId, params:unknown):Promise<void> {
    if (!isRecord(params) || params.name !== TOOL_NAME) {
      sendError(id, -32602, 'Unknown tool');
      return;
    }
    if (inFlightCalls.has(id)) {
      sendError(id, -32600, 'Duplicate request ID');
      return;
    }
    if (inFlightCalls.size >= maxConcurrentCalls) {
      sendError(id, -32000, 'Too many concurrent download requests');
      return;
    }
    const args = (params.arguments ?? {}) as DownloadInput;
    const controller = new AbortController();
    inFlightCalls.set(id, controller);
    try {
      const baseCwd = await resolveBaseCwd(isRecord(args) ? args.cwd : undefined, controller.signal);
      if (!baseCwd) {
        sendResult(id, {content:[{type:'text', text:'Invalid download request'}], isError:true});
        return;
      }
      const download = parseDownloadRequest(args, baseCwd);
      if (!download || isInsidePluginRoot(download.cwd, pluginRoots)) {
        sendResult(id, {content:[{type:'text', text:'Invalid download request'}], isError:true});
        return;
      }
      const outcome = await execute(download, {id:String(id), signal:controller.signal, confirm:createConfirm()});
      const formatted = formatOutcome(outcome);
      sendResult(id, {content:[{type:'text', text:formatted.text}], isError:formatted.isError});
    } catch {
      sendResult(id, {content:[{type:'text', text:'Artifact admission: error\nReasons: admission-error'}], isError:true});
    } finally {
      inFlightCalls.delete(id);
    }
  }

  async function handleMessage(msg:unknown):Promise<void> {
    if (!isRecord(msg)) return;
    if (msg.method === undefined && isId(msg.id) && ('result' in msg || 'error' in msg)) {
      const pending = pendingClientResponses.get(msg.id);
      if (pending) pending.resolve(msg as JsonRpcMessage);
      return;
    }
    if (typeof msg.method !== 'string') {
      if (isId(msg.id)) sendError(msg.id, -32600, 'Invalid Request');
      return;
    }
    const method = msg.method;
    const id = isId(msg.id) ? msg.id : undefined;

    if (method === 'notifications/initialized') return;
    if (method === 'notifications/cancelled') {
      if (isRecord(msg.params) && isId(msg.params.requestId)) {
        inFlightCalls.get(msg.params.requestId)?.abort();
      }
      return;
    }
    if (id === undefined) return;

    if (method === 'initialize') {
      if (initialized) {
        sendError(id, -32600, 'Already initialized');
        return;
      }
      initialized = true;
      const params = isRecord(msg.params) ? msg.params : {};
      const capabilities = isRecord(params.capabilities) ? params.capabilities : {};
      supportsElicitation = capabilities.elicitation !== undefined && capabilities.elicitation !== false && capabilities.elicitation !== null;
      supportsRoots = capabilities.roots !== undefined && capabilities.roots !== false && capabilities.roots !== null;
      const protocolVersion = typeof params.protocolVersion === 'string' && params.protocolVersion ? params.protocolVersion : '2025-06-18';
      sendResult(id, {
        protocolVersion,
        capabilities:{tools:{}},
        serverInfo:{name:'airlock', version:pkg.version},
      });
      return;
    }
    if (method === 'ping') {
      sendResult(id, {});
      return;
    }
    if (method === 'tools/list') {
      sendResult(id, {
        tools:[{
          name:TOOL_NAME,
          description:TOOL_DESCRIPTION,
          inputSchema:TOOL_JSON_SCHEMA,
        }],
      });
      return;
    }
    if (method === 'tools/call') {
      await handleToolCall(id, msg.params);
      return;
    }
    sendError(id, -32601, `Method not found: ${method}`);
  }

  function dispose() {
    for (const controller of inFlightCalls.values()) controller.abort();
    inFlightCalls.clear();
    for (const pending of pendingClientResponses.values()) pending.reject(new Error('Session closed'));
    pendingClientResponses.clear();
  }

  return {handleMessage, dispose};
}

async function runStdioServer() {
  const session = createMcpSession({
    send(message) {
      process.stdout.write(`${JSON.stringify(message)}\n`);
    },
  });
  const tasks = new Set<Promise<void>>();
  const decoder = new TextDecoder();
  let buffer = '';
  let discardingOversized = false;

  const dispatchLine = (line:string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed:unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(`${JSON.stringify({jsonrpc:'2.0', id:null, error:{code:-32700, message:'Parse error'}})}\n`);
      return;
    }
    const task = session.handleMessage(parsed).catch(() => {}).finally(() => { tasks.delete(task); });
    tasks.add(task);
  };

  for await (const chunk of Bun.stdin.stream()) {
    const text = decoder.decode(chunk, {stream:true});
    if (discardingOversized) {
      const nl = text.indexOf('\n');
      if (nl === -1) continue;
      discardingOversized = false;
      buffer = text.slice(nl + 1);
    } else {
      buffer += text;
    }
    let newline:number;
    while ((newline = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newline);
      buffer = buffer.slice(newline + 1);
      if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
        process.stdout.write(`${JSON.stringify({jsonrpc:'2.0', id:null, error:{code:-32700, message:'Message too large'}})}\n`);
      } else {
        dispatchLine(line);
      }
    }
    if (Buffer.byteLength(buffer, 'utf8') > MAX_LINE_BYTES) {
      buffer = '';
      discardingOversized = true;
      process.stdout.write(`${JSON.stringify({jsonrpc:'2.0', id:null, error:{code:-32700, message:'Message too large'}})}\n`);
    }
  }
  buffer += decoder.decode();
  if (!discardingOversized && buffer.trim()) {
    if (Buffer.byteLength(buffer, 'utf8') > MAX_LINE_BYTES) {
      process.stdout.write(`${JSON.stringify({jsonrpc:'2.0', id:null, error:{code:-32700, message:'Message too large'}})}\n`);
    } else {
      dispatchLine(buffer);
    }
  }
  await Promise.allSettled(tasks);
  session.dispose();
}

if (import.meta.main) {
  await runStdioServer();
}
