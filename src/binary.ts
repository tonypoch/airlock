import { createHash, createPublicKey, randomUUID, verify } from 'node:crypto';
import { createReadStream, linkSync } from 'node:fs';
import { mkdtemp, open, readFile, rm } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { IntegrityError, type Adapter, type Signal } from './admission';
import type { Policy } from './config';

const MAX_BINARY = 100 * 1024 * 1024;
const MAX_METADATA = 1024 * 1024;
const TIMEOUT = 60_000;

function httpsUrl(value:string):URL {
  const url = new URL(value);
  if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) throw new Error('Invalid HTTPS URL');
  return url;
}
function bounded<T>(promise:Promise<T>, signal:AbortSignal):Promise<T> {
  if (signal.aborted) return Promise.reject(new Error('Cancelled'));
  const {promise:result, resolve, reject} = Promise.withResolvers<T>();
  const abort = () => reject(new Error('Cancelled'));
  signal.addEventListener('abort', abort, {once:true});
  promise.then(value => {signal.removeEventListener('abort', abort); resolve(value);}, error => {signal.removeEventListener('abort', abort); reject(error);});
  return result;
}
async function response(fetcher:typeof fetch, url:string, signal:AbortSignal, headers?:HeadersInit):Promise<Response> {
  httpsUrl(url);
  const result = await bounded(fetcher(url, {method:'GET', redirect:'error', signal, ...(headers ? {headers} : {})}), signal);
  if (result.redirected || (result.status >= 300 && result.status < 400)) throw new Error('Redirect rejected');
  return result;
}
async function consume(response:Response, limit:number, signal:AbortSignal, accept:(chunk:Uint8Array)=>Promise<void>):Promise<void> {
  if (!response.ok || !response.body) throw new Error('Download unavailable');
  const reader = response.body.getReader(); let total = 0;
  try {
    while (true) {
      const {done, value} = await bounded(reader.read(), signal);
      if (done) break;
      total += value.byteLength;
      if (total > limit) throw new Error('Download too large');
      await bounded(accept(value), signal);
    }
  } finally { void reader.cancel().catch(() => {}); reader.releaseLock(); }
}
async function metadata(fetcher:typeof fetch, url:string, signal:AbortSignal, headers?:HeadersInit):Promise<Uint8Array> {
  const chunks:Uint8Array[] = [];
  await consume(await response(fetcher,url,signal,headers), MAX_METADATA, signal, async chunk => {chunks.push(chunk);});
  return Buffer.concat(chunks);
}
async function digest(path:string, signal:AbortSignal):Promise<string> {
  const hash = createHash('sha256'); const stream = createReadStream(path);
  const abort = () => stream.destroy(new Error('Cancelled'));
  if (signal.aborted) throw new Error('Cancelled');
  signal.addEventListener('abort', abort, {once:true});
  try { for await (const chunk of stream) hash.update(chunk as Buffer); return hash.digest('hex'); }
  finally {signal.removeEventListener('abort', abort); stream.destroy();}
}
const sig = (severity:Signal['severity'], code:string):Signal => ({severity,code});

export function binaryAdapter(policy:Policy, services:{fetch:typeof fetch; vtApiKey?:string}):Adapter {
  return async (request, outerSignal) => {
    if (request.kind !== 'binary') throw new Error('Invalid binary request');
    const url = httpsUrl(request.source);
    const destination = resolve(request.cwd, request.destination);
    const signal = AbortSignal.any([outerSignal, AbortSignal.timeout(TIMEOUT)]);
    if (signal.aborted) throw new Error('Cancelled');
    const directory = await mkdtemp(join(dirname(destination), '.prescan-'));
    const path = join(directory, 'artifact');
    try {
      const file = await open(path, 'wx', 0o600);
      const hash = createHash('sha256');
      try {
        await consume(await response(services.fetch,request.source,signal), MAX_BINARY, signal, async chunk => {
          hash.update(chunk);
          let offset = 0;
          while (offset < chunk.byteLength) { const result = await file.write(chunk, offset, chunk.byteLength - offset); if (!result.bytesWritten) throw new Error('Write failed'); offset += result.bytesWritten; }
        });
      } finally { await file.close(); }
      const sha256 = hash.digest('hex');
      const entry = Object.hasOwn(policy.binaries, request.source) ? policy.binaries[request.source] : undefined;
      return {
        artifact:{id:randomUUID(), kind:'binary', source:request.source, destination},
        async inspect(outer:AbortSignal):Promise<Signal[]> {
          const signal = AbortSignal.any([outer, AbortSignal.timeout(TIMEOUT)]);
          if (signal.aborted) throw new Error('Cancelled');
          const signals:Signal[] = [];
          if (!entry || (!entry.sha256 && !entry.publicKeyPem)) signals.push(sig('confirm','untrusted-provenance'));
          if (entry?.sha256 && entry.sha256 !== sha256) signals.push(sig('block','integrity-mismatch'));
          if (entry?.publicKeyPem || entry?.signatureUrl) {
            if (!entry.publicKeyPem || !entry.signatureUrl) signals.push(sig('block','integrity-mismatch'));
            else {
              let signature:Uint8Array | undefined;
              try { signature = await metadata(services.fetch, entry.signatureUrl, signal); }
              catch { if (signal.aborted) throw new Error('Cancelled'); signals.push(sig('confirm','signature-unavailable')); }
              if (signature) {
                try {
                  const key = createPublicKey(entry.publicKeyPem);
                  if (key.asymmetricKeyType !== 'ed25519' || !verify(null, await readFile(path), key, signature)) signals.push(sig('block','integrity-mismatch'));
                } catch { signals.push(sig('block','integrity-mismatch')); }
              }
            }
          }
          if (policy.reputation.enabled && !entry?.private && !policy.reputation.privateOrigins.includes(url.origin)) {
            if (!services.vtApiKey) signals.push(sig('confirm','reputation-unavailable'));
            else {
              try {
                const result = await response(services.fetch, `https://www.virustotal.com/api/v3/files/${sha256}`, signal, {'x-apikey':services.vtApiKey});
                if (result.status === 404) signals.push(sig('confirm','unknown-hash'));
                else {
                  const chunks:Uint8Array[] = []; await consume(result,MAX_METADATA,signal,async chunk => {chunks.push(chunk);});
                  const stats = JSON.parse(Buffer.concat(chunks).toString('utf8'))?.data?.attributes?.last_analysis_stats;
                  if (!stats || !['malicious','suspicious','harmless'].every(k => Number.isSafeInteger(stats[k]) && stats[k] >= 0)) throw new Error('Invalid reputation');
                  if (stats.malicious > 0) signals.push(sig('block','malicious'));
                  else if (stats.suspicious > 0) signals.push(sig('confirm','suspicious'));
                  else if (!stats.harmless) signals.push(sig('confirm','unknown-hash'));
                }
              } catch { if (signal.aborted) throw new Error('Cancelled'); signals.push(sig('confirm','reputation-unavailable')); }
            }
          }
          return signals;
        },
        async publish(signal:AbortSignal):Promise<void> {
          if (await digest(path, signal) !== sha256) throw new IntegrityError('Quarantine changed');
          if (signal.aborted) throw new Error('Cancelled');
          linkSync(path, destination);
        },
        async dispose():Promise<void> { await rm(directory,{recursive:true,force:true}); },
      };
    } catch (error) { await rm(directory,{recursive:true,force:true}); throw error; }
  };
}
