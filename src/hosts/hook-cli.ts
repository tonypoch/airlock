#!/usr/bin/env bun
import { classify, type BashInput } from '../classify';
import { DOWNLOAD_BLOCK_REASON } from '../runtime';

export type HookHost = 'claude' | 'codex' | 'antigravity' | 'hermes';
export type HookResult = {exitCode:number; stdout:string; stderr:string};

const MAX_STDIN_BYTES = 1024 * 1024;
const SHELL_TOOLS = new Set(['bash', 'shell', 'shell_command', 'local_shell', 'exec_command']);
const HERMES_SHELL_TOOLS = new Set(['terminal', 'bash']);
const SHELL_BINARIES = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);

const isRecord = (v:unknown):v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const shellQuote = (value:string):string => `'${value.replace(/'/g, `'\\''`)}'`;

function deny(host:HookHost, reason:string):HookResult {
  if (host === 'antigravity') return {exitCode:0, stdout:`${JSON.stringify({decision:'deny', reason})}\n`, stderr:''};
  if (host === 'hermes') return {exitCode:2, stdout:`${JSON.stringify({action:'block', message:reason})}\n`, stderr:`${reason}\n`};
  return {exitCode:2, stdout:'', stderr:`${reason}\n`};
}

function allow(host:HookHost):HookResult {
  if (host === 'antigravity') return {exitCode:0, stdout:'{}\n', stderr:''};
  return {exitCode:0, stdout:'', stderr:''};
}

function extractCommandString(toolInput:Record<string, unknown>):string | undefined {
  const raw = toolInput.command !== undefined ? toolInput.command : toolInput.cmd;
  if (typeof raw === 'string') return raw;
  if (Array.isArray(raw) && raw.length > 0 && raw.every(item => typeof item === 'string')) {
    const argv = raw as string[];
    const base = argv[0].includes('/') ? argv[0].split('/').pop()! : argv[0];
    if (SHELL_BINARIES.has(base)) {
      for (let i = 1; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--') break;
        if (arg === '-o' || arg === '+o') { i++; continue; }
        if (/^-[a-zA-Z]*c$/.test(arg)) return i + 1 < argv.length ? argv[i + 1] : undefined;
        if (!arg.startsWith('-') && !arg.startsWith('+')) break;
      }
    }
    return argv.map(shellQuote).join(' ');
  }
  return undefined;
}

export function evaluateHook(rawInput:string, explicitHost?:HookHost):HookResult {
  let payload:unknown;
  try {
    payload = JSON.parse(rawInput);
  } catch {
    return deny(explicitHost ?? 'claude', 'Invalid PreToolUse hook payload');
  }
  if (!isRecord(payload)) return deny(explicitHost ?? 'claude', 'Invalid PreToolUse hook payload');

  const host:HookHost = explicitHost ?? (isRecord(payload.toolCall) || typeof payload.hookEventName === 'string' ? 'antigravity' : 'claude');

  if (host === 'antigravity') {
    const toolCall = payload.toolCall;
    if (!isRecord(toolCall) || typeof toolCall.name !== 'string') return deny(host, 'Invalid PreToolUse hook payload');
    if (toolCall.name !== 'run_command') return allow(host);
    const args = toolCall.args;
    const cwd = payload.cwd;
    if (!isRecord(args) || typeof args.CommandLine !== 'string' || typeof cwd !== 'string') {
      return deny(host, 'Unsupported or unsafe download command');
    }
    const result = classify({
      command:args.CommandLine,
      ...(args.IsDaemon === true ? {async:true} : {}),
    }, cwd);
    if (result.tag === 'native') return allow(host);
    return deny(host, result.tag === 'download' ? DOWNLOAD_BLOCK_REASON : result.reason);
  }

  if (host === 'hermes') {
    const toolName = payload.tool_name;
    if (typeof toolName !== 'string') return deny(host, 'Invalid PreToolUse hook payload');
    if (!HERMES_SHELL_TOOLS.has(toolName.toLowerCase())) return allow(host);
    const toolArgs = isRecord(payload.args) ? payload.args : (isRecord(payload.tool_input) ? payload.tool_input : undefined);
    const cwd = payload.cwd;
    if (!toolArgs || typeof cwd !== 'string') return deny(host, 'Unsupported or unsafe download command');
    const command = extractCommandString(toolArgs);
    if (command === undefined) return deny(host, 'Unsupported or unsafe download command');
    const innerCwd = typeof toolArgs.workdir === 'string' ? toolArgs.workdir : (typeof toolArgs.cwd === 'string' ? toolArgs.cwd : undefined);
    const bashInput:BashInput = {
      command,
      ...(innerCwd !== undefined ? {cwd:innerCwd} : {}),
      ...(typeof toolArgs.timeout === 'number' ? {timeout:toolArgs.timeout} : {}),
      ...(toolArgs.background === true ? {async:true} : {}),
      ...(toolArgs.pty === true ? {pty:true} : {}),
    };
    const result = classify(bashInput, cwd);
    if (result.tag === 'native') return allow(host);
    return deny(host, result.tag === 'download' ? DOWNLOAD_BLOCK_REASON : result.reason);
  }

  const toolName = payload.tool_name;
  if (typeof toolName !== 'string') return deny(host, 'Invalid PreToolUse hook payload');
  if (!SHELL_TOOLS.has(toolName.toLowerCase())) return allow(host);
  const toolInput = payload.tool_input;
  const cwd = payload.cwd;
  if (!isRecord(toolInput) || typeof cwd !== 'string') {
    return deny(host, 'Unsupported or unsafe download command');
  }
  const command = extractCommandString(toolInput);
  if (command === undefined) return deny(host, 'Unsupported or unsafe download command');
  const innerCwd = typeof toolInput.workdir === 'string' ? toolInput.workdir : (typeof toolInput.cwd === 'string' ? toolInput.cwd : undefined);
  const bashInput:BashInput = {
    command,
    ...(innerCwd !== undefined ? {cwd:innerCwd} : {}),
    ...(typeof toolInput.timeout === 'number' ? {timeout:toolInput.timeout} : {}),
    ...(toolInput.run_in_background === true ? {async:true} : {}),
  };
  const result = classify(bashInput, cwd);
  if (result.tag === 'native') return allow(host);
  return deny(host, result.tag === 'download' ? DOWNLOAD_BLOCK_REASON : result.reason);
}

function parseHostArg(argv:string[]):HookHost | undefined {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--host' && i + 1 < argv.length) {
      const value = argv[i + 1];
      if (value === 'claude' || value === 'codex' || value === 'antigravity' || value === 'hermes') return value;
    } else if (arg.startsWith('--host=')) {
      const value = arg.slice('--host='.length);
      if (value === 'claude' || value === 'codex' || value === 'antigravity' || value === 'hermes') return value;
    }
  }
  return undefined;
}

export async function readBoundedStdin(stream:ReadableStream<Uint8Array>, maxBytes:number = MAX_STDIN_BYTES):Promise<string | undefined> {
  const reader = stream.getReader();
  const chunks:Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) return undefined;
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

if (import.meta.main) {
  const host = parseHostArg(process.argv.slice(2));
  const raw = await readBoundedStdin(Bun.stdin.stream());
  const result = raw === undefined ? deny(host ?? 'claude', 'Hook input too large') : evaluateHook(raw, host);
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  process.exit(result.exitCode);
}
