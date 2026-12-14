import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { https, oci, platform, workingDirectory, type Download } from './classify';
import { admit, displayText, safeCode, sanitizeSource, type Adapter } from './admission';
import { loadPolicy } from './config';
import { audit } from './audit';
import { gitAdapter } from './git';
import { binaryAdapter } from './binary';
import { ociAdapter } from './oci';
import { reputationKey } from './reputation';

export type Artifact = {id:string; source:string; destination:string; kind:Download['kind']};
export type Confirm = (artifact:Artifact, reasons:readonly string[], signal:AbortSignal) => Promise<boolean>;
export type Outcome = {status:'published'|'denied'|'blocked'|'error'; reasons:readonly string[]; artifact?:Artifact};
export type ExecuteDownload = (request:Download, call:{id:string; signal?:AbortSignal; confirm:Confirm}) => Promise<Outcome>;
export type DownloadInput = {kind?:unknown; source?:unknown; cwd?:unknown; destination?:unknown; platform?:unknown};

export const DOWNLOAD_BLOCK_REASON = 'Download blocked; call airlock_download with structured arguments.';
export const TOOL_NAME = 'airlock_download';
export const TOOL_LABEL = 'Airlock download';
export const TOOL_DESCRIPTION = 'Inspect and admit a Git, OCI, or binary artifact before publication.';
export const TOOL_JSON_SCHEMA = {
  type:'object',
  properties:{
    kind:{type:'string', enum:['git','oci','binary'], description:'Artifact kind: git, oci, or binary.'},
    source:{type:'string', description:'HTTPS URL for git/binary or OCI image reference.'},
    cwd:{type:'string', description:'Optional working directory relative to the session.'},
    destination:{type:'string', description:'Destination path (required for binary, optional for git, omitted for oci).'},
    platform:{type:'string', description:'Optional OCI platform (os/arch[/variant]).'},
  },
  required:['kind','source'],
  additionalProperties:false,
} as const;

export const safeText = (value:string):string => value.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 512);

export function displayArtifact(artifact:Artifact):Artifact {
  return {
    id:displayText(artifact.id),
    kind:artifact.kind,
    source:displayText(sanitizeSource(artifact.source)),
    destination:displayText(artifact.destination),
  };
}

function isSameOrInside(base:string, candidate:string):boolean {
  const rel = relative(base, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function protectedRoots():string[] {
  const home = homedir();
  const configHome = process.env.XDG_CONFIG_HOME && isAbsolute(process.env.XDG_CONFIG_HOME) ? process.env.XDG_CONFIG_HOME : join(home, '.config');
  const stateHome = process.env.XDG_STATE_HOME && isAbsolute(process.env.XDG_STATE_HOME) ? process.env.XDG_STATE_HOME : join(home, '.local', 'state');
  const rawRoots = [
    join(configHome, 'airlock'),
    join(home, '.config', 'airlock'),
    join(stateHome, 'airlock'),
    join(home, '.local', 'state', 'airlock'),
    join(home, '.cache', 'airlock'),
    join(home, '.config', 'containers'),
  ];
  const resolved:string[] = [];
  for (const root of rawRoots) {
    resolved.push(resolve(root));
    try { resolved.push(realpathSync(root)); } catch {}
  }
  return [...new Set(resolved)];
}

function isProtectedPath(candidate:string):boolean {
  const normalized = resolve(candidate);
  return protectedRoots().some(root => isSameOrInside(root, normalized));
}

function isContainedDestination(cwd:string, destination:string):boolean {
  const target = resolve(cwd, destination);
  const rel = relative(cwd, target);
  if (!rel || rel === '.' || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return false;
  if (isProtectedPath(target)) return false;
  let realBase:string;
  try { realBase = realpathSync(cwd); } catch { return false; }
  if (isProtectedPath(realBase)) return false;
  let probe = dirname(target);
  while (true) {
    try {
      const realProbe = realpathSync(probe);
      return isSameOrInside(realBase, realProbe) && !isProtectedPath(realProbe);
    } catch {
      const parent = dirname(probe);
      if (parent === probe) return false;
      probe = parent;
    }
  }
}

export function parseDownloadRequest(input:DownloadInput, sessionCwd:string): Download | undefined {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(k => !['kind','source','cwd','destination','platform'].includes(k))) return;
  const cwd = workingDirectory(input.cwd, sessionCwd);
  if (!cwd || typeof input.source !== 'string' || (input.destination !== undefined && (typeof input.destination !== 'string' || !input.destination || input.destination.startsWith('-') || input.destination.includes('\0') || !isContainedDestination(cwd, input.destination)))) return;
  if (input.kind === 'git' && input.platform === undefined && https(input.source)) {
    if (input.destination === undefined) {
      let derived:string;
      try { derived = basename(new URL(input.source).pathname).replace(/\.git$/, ''); } catch { return; }
      if (!derived || derived === '.' || derived === '..' || !isContainedDestination(cwd, derived)) return;
    }
    return {kind:'git', source:input.source, cwd, ...(input.destination !== undefined ? {destination:input.destination as string} : {})};
  }
  if (input.kind === 'binary' && input.platform === undefined && typeof input.destination === 'string' && https(input.source)) return {kind:'binary', source:input.source, cwd, destination:input.destination};
  if (input.kind === 'oci' && input.destination === undefined && oci(input.source) && (input.platform === undefined || (typeof input.platform === 'string' && platform(input.platform)))) return {kind:'oci', source:input.source, cwd, ...(input.platform !== undefined ? {platform:input.platform as string} : {})};
}

export function formatConfirmationLines(artifact:Artifact, reasons:readonly string[]):string[] {
  const safe = displayArtifact(artifact);
  return [
    'Approve artifact?',
    `ID: ${safe.id}`,
    `Kind: ${safe.kind}`,
    `Source: ${safe.source}`,
    `Destination: ${safe.destination}`,
    `Reasons: ${reasons.map(safeCode).join(', ')}`,
  ].map(line => line.replace(/[^\x20-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`));
}

export function formatOutcome(outcome:Outcome):{
  text:string;
  details:{status:Outcome['status']; reasons:string[]; artifact?:Artifact};
  isError:boolean;
} {
  const status = outcome.status === 'published' || outcome.status === 'denied' || outcome.status === 'blocked' ? outcome.status : 'error';
  const artifact = outcome.artifact ? displayArtifact(outcome.artifact) : undefined;
  const reasons = outcome.reasons.map(safeCode);
  const text = [
    `Artifact admission: ${status}`,
    ...(artifact ? [`ID: ${artifact.id}`, `Kind: ${artifact.kind}`, `Source: ${artifact.source}`, `Destination: ${artifact.destination}`] : []),
    `Reasons: ${reasons.join(', ') || 'none'}`,
  ].join('\n');
  return {text, details:{status, reasons, ...(artifact ? {artifact} : {})}, isError:status !== 'published'};
}

export const defaultExecuteDownload:ExecuteDownload = async (download, call) => {
  try {
    const policy = await loadPolicy();
    const adapters:Record<Download['kind'], Adapter> = {
      git:gitAdapter(policy),
      binary:binaryAdapter(policy, {fetch:globalThis.fetch, vtApiKey:() => reputationKey(policy, download.source)}),
      oci:ociAdapter(policy),
    };
    return await admit(adapters[download.kind], download, call, audit);
  } catch {
    const outcome:Outcome = {status:'error', reasons:['admission-error']};
    try { await audit({callId:safeText(call.id), kind:download.kind, outcome}); } catch {}
    return outcome;
  }
};
