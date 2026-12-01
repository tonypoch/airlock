import type { Download } from './classify';
import type { Artifact, Confirm, Outcome } from './extension';
export type { Artifact, Confirm, Outcome } from './extension';

export type Signal = {severity:'block'|'confirm'; code:string};
export type Staged = {artifact:Artifact; inspect(signal:AbortSignal):Promise<Signal[]>; publish(signal:AbortSignal):Promise<void>; dispose():Promise<void>};
export type Adapter = (request:Download, signal:AbortSignal) => Promise<Staged>;
// Audit entries contain display-escaped artifact fields and call IDs, not raw Artifact values.
export type Audit = (entry:{callId:string; kind:Download['kind']; outcome:Outcome}) => Promise<void>;
export class IntegrityError extends Error {}

const safeText = (value:string) => value.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 512);
// JSON string contents are reversible and unambiguous when rendered without quotes.
export function displayText(value:string):string {
  return JSON.stringify(value).slice(1, -1).replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, char =>
    char.split('').map(unit => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''));
}
export function sanitizeSource(source:string):string {
  try { const u = new URL(source); u.username = ''; u.password = ''; u.search = ''; u.hash = ''; return safeText(u.toString()); }
  catch { return safeText(source.split(/[?#]/, 1)[0].replace(/\/\/[^/]*@/g, '//')); }
}
const safeArtifact = (a:Artifact):Artifact => ({id:a.id, source:sanitizeSource(a.source), destination:a.destination, kind:a.kind});
const localCodes:Record<string, true> = Object.fromEntries(['critical-cve', 'secret-found', 'scanner-unavailable', 'unknown-hash', 'untrusted-origin', 'untrusted-provenance', 'reputation-unavailable', 'malicious', 'suspicious', 'signature-unavailable', 'integrity-mismatch', 'inspection-unavailable', 'invalid-signal', 'cancelled', 'admission-error', 'publication-error', 'disposal-error'].map(code => [code, true]));
export const safeCode = (s:unknown):string => typeof s === 'string' && Object.hasOwn(localCodes, s) ? s : 'invalid-signal';

export async function admit(adapter:Adapter, request:Download, call:{id:string; signal?:AbortSignal; confirm:Confirm}, audit:Audit):Promise<Outcome> {
  return admitWithTimeouts(adapter, request, call, audit, {phaseMs:60_000, confirmMs:60_000});
}

// Separate timing injection keeps phase-deadline tests independent of real 60-second waits.
export async function admitWithTimeouts(adapter:Adapter, request:Download, call:{id:string; signal?:AbortSignal; confirm:Confirm}, audit:Audit, timeouts:{phaseMs:number; confirmMs:number}):Promise<Outcome> {
  let staged:Staged | undefined;
  let outcome:Outcome = {status:'error', reasons:['admission-error']};
  const cancelled = () => call.signal?.aborted === true;
  const phase = async <T>(action:(signal:AbortSignal) => Promise<T>):Promise<{value:T; expired:boolean}> => {
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), timeouts.phaseMs);
    const signal = call.signal ? AbortSignal.any([call.signal, deadline.signal]) : deadline.signal;
    try { const value = await action(signal); return {value, expired:deadline.signal.aborted}; }
    finally { clearTimeout(timer); }
  };
  try {
    if (cancelled() || typeof call.id !== 'string' || call.id.length > 512 || ('destination' in request && request.destination !== undefined && request.destination.length > 4096)) throw new Error('invalid request');
    const stage = await phase(signal => adapter(request, signal));
    staged = stage.value;
    if (cancelled() || stage.expired) throw new Error('cancelled');
    if (typeof staged.artifact.id !== 'string' || staged.artifact.id.length > 512 || typeof staged.artifact.destination !== 'string' || staged.artifact.destination.length > 4096) throw new Error('invalid artifact');
    const artifact = safeArtifact(staged.artifact);
    let signals:Signal[];
    try {
      const inspection = await phase(signal => staged!.inspect(signal));
      if (cancelled()) throw new Error('cancelled');
      const results:unknown = inspection.value;
      if (!Array.isArray(results)) throw new Error('invalid');
      signals = results.filter((s):s is Signal => !!s && typeof s === 'object' && (s.severity === 'block' || s.severity === 'confirm') && typeof s.code === 'string');
      if (inspection.expired || signals.length !== results.length) signals.push({severity:'confirm',code:'inspection-unavailable'});
    } catch { if (cancelled()) throw new Error('cancelled'); signals = [{severity:'confirm',code:'inspection-unavailable'}]; }
    const reasons = [...new Set(signals.map(s => safeCode(s.code)))];
    if (signals.some(s => s.severity === 'block')) outcome = {status:'blocked', reasons, artifact};
    else {
      let approved = signals.length === 0;
      if (!approved && !cancelled()) {
        const deadline = new AbortController();
        const timer = setTimeout(() => deadline.abort(), Math.min(timeouts.confirmMs, 60_000));
        const signal = call.signal ? AbortSignal.any([call.signal, deadline.signal]) : deadline.signal;
        const aborted = Promise.withResolvers<boolean>();
        const onAbort = () => aborted.resolve(false);
        signal.addEventListener('abort', onAbort, {once:true});
        if (signal.aborted) onAbort();
        try {
          const confirmation = Promise.resolve().then(() => signal.aborted ? false : call.confirm(artifact, reasons, signal));
          approved = await Promise.race([confirmation, aborted.promise]) && !signal.aborted;
        } finally { clearTimeout(timer); signal.removeEventListener('abort', onAbort); deadline.abort(); }
      }
      if (cancelled()) throw new Error('cancelled');
      if (!approved) outcome = {status:'denied', reasons, artifact};
      else {
        try {
          if (cancelled()) throw new Error('cancelled');
          await phase(signal => staged!.publish(signal));
          outcome = {status:'published', reasons, artifact};
        } catch (error) { outcome = {status:error instanceof IntegrityError ? 'blocked' : 'error', reasons:[error instanceof IntegrityError ? 'integrity-mismatch' : cancelled() ? 'cancelled' : 'publication-error'], artifact}; }
      }
    }
  } catch { outcome = {status:'error', reasons:[cancelled() ? 'cancelled' : 'admission-error']}; }
  finally {
    if (staged) { try { await staged.dispose(); } catch { outcome = {...outcome, reasons:[...outcome.reasons, 'disposal-error']}; } }
  }
  const loggedArtifact = outcome.artifact && {...outcome.artifact, id:displayText(outcome.artifact.id), source:displayText(outcome.artifact.source), destination:displayText(outcome.artifact.destination)};
  const loggedOutcome = {...outcome, ...(loggedArtifact ? {artifact:loggedArtifact} : {})};
  try { await audit({callId:typeof call.id === 'string' && call.id.length <= 512 ? displayText(call.id) : 'invalid-call-id', kind:request.kind, outcome:loggedOutcome}); } catch {}
  return outcome;
}
