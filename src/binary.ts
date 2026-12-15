import { createHash, createPublicKey, verify } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { mkdtemp, open, readFile, rm, type FileHandle } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { dlopen, FFIType, ptr } from 'bun:ffi';
import { IntegrityError, type Adapter, type Signal } from './admission';
import type { Policy } from './config';

export type Fetcher = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const MAX_BINARY = 100 * 1024 * 1024;
const MAX_METADATA = 1024 * 1024;
const TIMEOUT = 60_000;

function httpsUrl(value:string):URL {
  const url = new URL(value);
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) throw new Error('Invalid HTTPS URL');
  return url;
}
function bounded<T>(operation:()=>Promise<T>, signal:AbortSignal):Promise<T> {
  if (signal.aborted) return Promise.reject(new Error('Cancelled'));
  const {promise:result, resolve, reject} = Promise.withResolvers<T>();
  const abort = () => reject(new Error('Cancelled'));
  signal.addEventListener('abort', abort, {once:true});
  Promise.resolve().then(() => { if (signal.aborted) throw new Error('Cancelled'); return operation(); }).then(value => {signal.removeEventListener('abort', abort); resolve(value);}, error => {signal.removeEventListener('abort', abort); reject(error);});
  return result;
}
async function response(fetcher:Fetcher, url:string, signal:AbortSignal, headers?:HeadersInit):Promise<Response> {
  httpsUrl(url);
  const result = await bounded(() => fetcher(url, {method:'GET', redirect:'error', signal, ...(headers ? {headers} : {})}), signal);
  if (result.redirected || (result.status >= 300 && result.status < 400)) throw new Error('Redirect rejected');
  return result;
}
async function consume(response:Response, limit:number, signal:AbortSignal, accept:(chunk:Uint8Array)=>Promise<void>, tooLarge:()=>Error = () => new Error('Download too large')):Promise<void> {
  if (!response.ok || !response.body) throw new Error('Download unavailable');
  const reader = response.body.getReader(); let total = 0;
  try {
    while (true) {
      const {done, value} = await bounded(() => reader.read(), signal);
      if (done) break;
      total += value.byteLength;
      if (total > limit) throw tooLarge();
      await bounded(() => accept(value), signal);
    }
  } finally { void reader.cancel().catch(() => {}); reader.releaseLock(); }
}
class InvalidSignature extends Error {}
async function signatureBytes(fetcher:Fetcher, url:string, signal:AbortSignal):Promise<Uint8Array> {
  const result = await response(fetcher,url,signal);
  if (result.status === 404 || result.status === 410 || (result.ok && !result.body)) throw new InvalidSignature();
  const chunks:Uint8Array[] = []; let size = 0;
  await consume(result, 64, signal, async chunk => {size += chunk.byteLength; chunks.push(chunk);}, () => new InvalidSignature());
  if (size !== 64) throw new InvalidSignature();
  return Buffer.concat(chunks);
}
async function digest(path:string, signal:AbortSignal):Promise<string> {
  if (signal.aborted) throw new Error('Cancelled');
  const hash = createHash('sha256'); const stream = createReadStream(path);
  const abort = () => stream.destroy(new Error('Cancelled'));
  signal.addEventListener('abort', abort, {once:true});
  try { for await (const chunk of stream) hash.update(chunk as Buffer); return hash.digest('hex'); }
  finally {signal.removeEventListener('abort', abort); stream.destroy();}
}
const sig = (severity:Signal['severity'], code:string):Signal => ({severity,code});

export function binaryAdapter(policy:Policy, services:{fetch:Fetcher; vtApiKey?:string | (()=>Promise<string | undefined>)}):Adapter {
  return async (request, outerSignal) => {
    if (request.kind !== 'binary') throw new Error('Invalid binary request');
    const url = httpsUrl(request.source);
    const destination = resolve(request.cwd, request.destination);
    const signal = AbortSignal.any([outerSignal, AbortSignal.timeout(TIMEOUT)]);
    if (signal.aborted) throw new Error('Cancelled');
    if (process.platform !== 'linux') throw new Error('Binary quarantine requires Linux');
    const parent = await open(dirname(destination), constants.O_RDONLY | constants.O_DIRECTORY);
    let directory:string | undefined;
    let file:FileHandle | undefined;
    try {
      if (signal.aborted) throw new Error('Cancelled');
      directory = await mkdtemp(join(`/proc/self/fd/${parent.fd}`, '.airlock-'));
      if (signal.aborted) throw new Error('Cancelled');
      file = await open(join(directory, 'artifact'), 'wx+', 0o600);
      if (signal.aborted) throw new Error('Cancelled');
      const stagedFile = file;
      const path = `/proc/self/fd/${file.fd}`;
      const hash = createHash('sha256');
      const download = await response(services.fetch,request.source,signal);
      if (signal.aborted) throw new Error('Cancelled');
      await consume(download, MAX_BINARY, signal, async chunk => {
        hash.update(chunk);
        let offset = 0;
        while (offset < chunk.byteLength) {
          if (signal.aborted) throw new Error('Cancelled');
          const result = await stagedFile.write(chunk, offset, chunk.byteLength - offset);
          if (signal.aborted) throw new Error('Cancelled');
          if (!result.bytesWritten) throw new Error('Write failed');
          offset += result.bytesWritten;
        }
      });
      if (signal.aborted) throw new Error('Cancelled');
      const sha256 = hash.digest('hex');
      const entry = Object.hasOwn(policy.binaries, request.source) ? policy.binaries[request.source] : undefined;
      let blocked = !!entry?.sha256 && entry.sha256 !== sha256;
      let inspected = false;
      return {
        artifact:{id:`sha256:${sha256}`, kind:'binary', source:request.source, destination},
        async inspect(outer:AbortSignal):Promise<Signal[]> {
          const signal = AbortSignal.any([outer, AbortSignal.timeout(TIMEOUT)]);
          if (signal.aborted) throw new Error('Cancelled');
          const signals:Signal[] = [];
          if (!entry || (!entry.sha256 && !entry.publicKeyPem)) signals.push(sig('confirm','untrusted-provenance'));
          if (blocked) return [sig('block','integrity-mismatch')];
          if (entry?.publicKeyPem || entry?.signatureUrl) {
            if (!entry.publicKeyPem || !entry.signatureUrl) { blocked = true; return [sig('block','integrity-mismatch')]; }
            else {
              let signature:Uint8Array | undefined;
              try { signature = await signatureBytes(services.fetch, entry.signatureUrl, signal); }
              catch (error) { if (error instanceof InvalidSignature) { blocked = true; return [sig('block','integrity-mismatch')]; } signals.push(sig('confirm','signature-unavailable')); }
              if (signature) {
                try {
                  const key = createPublicKey(entry.publicKeyPem);
                  if (key.asymmetricKeyType !== 'ed25519' || !verify(null, await readFile(path), key, signature)) { blocked = true; return [sig('block','integrity-mismatch')]; }
                } catch { blocked = true; return [sig('block','integrity-mismatch')]; }
              }
            }
          }
          if (policy.reputation.enabled && !entry?.private && !policy.reputation.privateOrigins.includes(url.origin)) {
            try {
              const vtApiKey = typeof services.vtApiKey === 'function' ? await bounded(services.vtApiKey, signal) : services.vtApiKey;
              if (!vtApiKey) signals.push(sig('confirm','reputation-unavailable'));
              else {
                const result = await response(services.fetch, `https://www.virustotal.com/api/v3/files/${sha256}`, signal, {'x-apikey':vtApiKey});
                if (result.status === 404) signals.push(sig('confirm','unknown-hash'));
                else {
                  const chunks:Uint8Array[] = []; await consume(result,MAX_METADATA,signal,async chunk => {chunks.push(chunk);});
                  const stats = JSON.parse(Buffer.concat(chunks).toString('utf8'))?.data?.attributes?.last_analysis_stats;
                  if (!stats || !['malicious','suspicious','harmless'].every(k => Number.isSafeInteger(stats[k]) && stats[k] >= 0)) throw new Error('Invalid reputation');
                  if (stats.malicious > 0) signals.push(sig('block','malicious'));
                  else if (stats.suspicious > 0) signals.push(sig('confirm','suspicious'));
                  else if (!stats.harmless) signals.push(sig('confirm','unknown-hash'));
                }
              }
            } catch { signals.push(sig('confirm','reputation-unavailable')); }
          }
          if (signals.some(item => item.severity === 'block')) blocked = true;
          inspected = true;
          return signals;
        },
        async publish(signal:AbortSignal):Promise<void> {
          if (blocked || !inspected) throw new IntegrityError('Inspection did not authorize publication');
          if (await digest(path, signal) !== sha256) throw new IntegrityError('Quarantine changed');
          if (signal.aborted) throw new Error('Cancelled');
          const libc = dlopen('libc.so.6', {linkat:{args:[FFIType.i32, FFIType.ptr, FFIType.i32, FFIType.ptr, FFIType.i32], returns:FFIType.i32}});
          try {
            const from = Buffer.from(path + '\0'), to = Buffer.from(basename(destination) + '\0');
            if (libc.symbols.linkat(-100, ptr(from), parent.fd, ptr(to), 0x400) !== 0) throw new Error('Publication failed');
          } finally { libc.close(); }
        },
        async dispose():Promise<void> {
          try { await stagedFile.close(); await rm(directory!,{recursive:true,force:true}); }
          finally { await parent.close(); }
        },
      };
    } catch (error) {
      try { await file?.close(); if (directory) await rm(directory,{recursive:true,force:true}); }
      finally { await parent.close(); }
      throw error;
    }
  };
}
