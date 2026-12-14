#!/usr/bin/env bun
import { realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import {
  defaultExecuteDownload,
  formatOutcome,
  parseDownloadRequest,
  safeText,
  type DownloadInput,
  type ExecuteDownload,
} from '../runtime';
import { readBoundedStdin } from './hook-cli';

const MAX_EXEC_STDIN_BYTES = 256 * 1024;
const PLUGIN_ROOT = resolve(import.meta.dir, '../..');
const isRecord = (v:unknown):v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function isSameOrInside(base:string, candidate:string):boolean {
  const rel = relative(base, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function isInsidePluginRoot(dir:string, pluginRoot:string = PLUGIN_ROOT):boolean {
  const candidates = [resolve(dir)];
  try { candidates.push(realpathSync(dir)); } catch {}
  const roots = [resolve(pluginRoot)];
  try { roots.push(realpathSync(pluginRoot)); } catch {}
  return candidates.some(c => roots.some(r => isSameOrInside(r, c)));
}

export async function runExecRequest(
  rawInput:string,
  options?:{execute?:ExecuteDownload; pluginRoot?:string},
):Promise<{exitCode:number; stdout:string}> {
  const execute = options?.execute ?? defaultExecuteDownload;
  const pluginRoot = options?.pluginRoot ?? PLUGIN_ROOT;

  let payload:unknown;
  try {
    payload = JSON.parse(rawInput);
  } catch {
    return {exitCode:1, stdout:`${JSON.stringify({isError:true, text:'Invalid download request', details:{status:'error', reasons:['admission-error']}})}\n`};
  }
  if (!isRecord(payload) || typeof payload.sessionCwd !== 'string' || !isAbsolute(payload.sessionCwd)) {
    return {exitCode:1, stdout:`${JSON.stringify({isError:true, text:'Invalid download request', details:{status:'error', reasons:['admission-error']}})}\n`};
  }

  const input:DownloadInput = {};
  for (const key of ['kind', 'source', 'cwd', 'destination', 'platform'] as const) {
    if (payload[key] !== undefined) input[key] = payload[key];
  }
  const download = parseDownloadRequest(input, payload.sessionCwd);
  if (!download || isInsidePluginRoot(download.cwd, pluginRoot)) {
    return {exitCode:1, stdout:`${JSON.stringify({isError:true, text:'Invalid download request', details:{status:'error', reasons:['admission-error']}})}\n`};
  }

  const callId = typeof payload.callId === 'string' && payload.callId ? safeText(payload.callId) : 'hermes-call';
  const outcome = await execute(download, {id:callId, confirm:async () => false});
  const formatted = formatOutcome(outcome);
  return {exitCode:formatted.isError ? 1 : 0, stdout:`${JSON.stringify(formatted)}\n`};
}

if (import.meta.main) {
  const raw = await readBoundedStdin(Bun.stdin.stream(), MAX_EXEC_STDIN_BYTES);
  const result = raw === undefined
    ? {exitCode:1, stdout:`${JSON.stringify({isError:true, text:'Request too large', details:{status:'error', reasons:['admission-error']}})}\n`}
    : await runExecRequest(raw);
  process.stdout.write(result.stdout);
  process.exit(result.exitCode);
}
