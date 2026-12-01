import type { Download } from './classify';
import type { Artifact, Confirm, Outcome } from './extension';
export type { Artifact, Confirm, Outcome } from './extension';

export type Signal = {severity:'block'|'confirm'; code:string};
export type Staged = {artifact:Artifact; inspect(signal:AbortSignal):Promise<Signal[]>; publish(signal:AbortSignal):Promise<void>; dispose():Promise<void>};
export type Adapter = (request:Download, signal:AbortSignal) => Promise<Staged>;
export type Audit = (entry:{callId:string; kind:Download['kind']; outcome:Outcome}) => Promise<void>;
export class IntegrityError extends Error {}

const safeText = (value:string) => value.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 512);
export function sanitizeSource(source:string):string {
  try { const u = new URL(source); u.username = ''; u.password = ''; u.search = ''; u.hash = ''; return safeText(u.toString()); }
  catch { return safeText(source.split(/[?#]/, 1)[0].replace(/\/\/[^/]*@/g, '//')); }
}
const safeArtifact = (a:Artifact):Artifact => ({id:safeText(a.id), source:sanitizeSource(a.source), destination:safeText(a.destination), kind:a.kind});
const localCodes:Record<string, true> = Object.fromEntries(['critical-cve', 'secret-found', 'scanner-unavailable', 'unknown-hash', 'untrusted-origin', 'untrusted-provenance', 'reputation-unavailable', 'malicious', 'suspicious', 'signature-unavailable', 'integrity-mismatch', 'inspection-unavailable', 'invalid-signal', 'cancelled', 'admission-error', 'publication-error', 'disposal-error'].map(code => [code, true]));
export const safeCode = (s:unknown):string => typeof s === 'string' && Object.hasOwn(localCodes, s) ? s : 'invalid-signal';

export async function admit(adapter:Adapter, request:Download, call:{id:string; signal?:AbortSignal; confirm:Confirm}, audit:Audit):Promise<Outcome> {
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (call.signal?.aborted) abort(); else call.signal?.addEventListener('abort', abort, {once:true});
  const timer = setTimeout(abort, 60_000);
  const signal = controller.signal;
  let staged:Staged | undefined;
  let outcome:Outcome = {status:'error', reasons:['admission-error']};
  const bounded = <T>(promise:Promise<T>):Promise<T> => new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new Error('aborted')); return; }
    const onAbort = () => reject(new Error('aborted'));
    signal.addEventListener('abort', onAbort, {once:true});
    promise.then(value => {signal.removeEventListener('abort', onAbort); resolve(value);}, error => {signal.removeEventListener('abort', onAbort); reject(error);});
  });
  try {
    if (signal.aborted) throw new Error('aborted');
    const staging = adapter(request, signal);
    staging.then(value => {if (signal.aborted && value !== staged) void value.dispose().catch(() => {});}, () => {});
    staged = await bounded(staging);
    const artifact = safeArtifact(staged.artifact);
    let signals:Signal[];
    try { signals = await bounded(staged.inspect(signal)); if (!Array.isArray(signals) || signals.some(s => !s || !['block','confirm'].includes(s.severity) || typeof s.code !== 'string')) throw new Error('invalid'); }
    catch { if (signal.aborted) throw new Error('aborted'); signals = [{severity:'confirm',code:'inspection-unavailable'}]; }
    const reasons = [...new Set(signals.map(s => safeCode(s.code)))];
    if (signals.some(s => s.severity === 'block')) outcome = {status:'blocked', reasons, artifact};
    else if (signals.length && !(await bounded(call.confirm(artifact, reasons, signal)))) outcome = {status:'denied', reasons, artifact};
    else {
      if (signal.aborted) throw new Error('aborted');
      try { await bounded(staged.publish(signal)); outcome = {status:'published', reasons, artifact}; }
      catch (error) { outcome = {status:error instanceof IntegrityError ? 'blocked' : 'error', reasons:[error instanceof IntegrityError ? 'integrity-mismatch' : 'publication-error'], artifact}; }
    }
  } catch { outcome = {status:'error', reasons:[signal.aborted ? 'cancelled' : 'admission-error']}; }
  finally {
    clearTimeout(timer); call.signal?.removeEventListener('abort', abort); controller.abort();
    if (staged) { try { await staged.dispose(); } catch { if (outcome.status === 'published') outcome = {status:'error', reasons:['disposal-error']}; } }
  }
  try { await audit({callId:safeText(call.id), kind:request.kind, outcome}); } catch { /* Audit failure cannot expose untrusted errors. */ }
  return outcome;
}
