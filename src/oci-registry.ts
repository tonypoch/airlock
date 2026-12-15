import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { Readable } from 'node:stream';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { IntegrityError } from './admission';

const validDigest = (value:unknown):value is string => typeof value === 'string' && /^sha256:[a-f0-9]{64}$/.test(value);
const hash = (value:Buffer) => `sha256:${createHash('sha256').update(value).digest('hex')}`;

export async function startStagedRegistry(stageDir:string, ref:{digest:string; mediaType:string}, signal:AbortSignal):Promise<{address:string; close():void}> {
  if (signal.aborted || !validDigest(ref.digest)) throw new IntegrityError('Invalid manifest digest');
  const manifest = await readFile(join(stageDir, 'manifest.json'));
  if (hash(manifest) !== ref.digest) throw new IntegrityError('Manifest mismatch');
  let parsed:any;
  try { parsed = JSON.parse(manifest.toString()); } catch { throw new IntegrityError('Invalid manifest'); }
  if (parsed.schemaVersion !== 2 || !['application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'].includes(ref.mediaType) || parsed.mediaType !== ref.mediaType || !parsed.config || !Array.isArray(parsed.layers)) throw new IntegrityError('Invalid manifest');
  const blobs = new Map<string, number>();
  const snapshot = await mkdtemp(join(tmpdir(),'airlock-registry-'));
  try {
    for (const descriptor of [parsed.config, ...parsed.layers]) {
      if (!validDigest(descriptor?.digest) || !Number.isSafeInteger(descriptor.size) || descriptor.size < 0 || descriptor.urls !== undefined) throw new IntegrityError('Invalid descriptor');
      if (blobs.has(descriptor.digest)) { if (blobs.get(descriptor.digest) !== descriptor.size) throw new IntegrityError('Descriptor mismatch'); continue; }
      const path = join(snapshot,descriptor.digest.slice(7));
      await copyFile(join(stageDir,descriptor.digest.slice(7)),path);
      const hasher = createHash('sha256'); let size = 0;
      for await (const chunk of createReadStream(path)) { size += chunk.length; if (size > descriptor.size) throw new IntegrityError('Blob mismatch'); hasher.update(chunk); }
      if (size !== descriptor.size || `sha256:${hasher.digest('hex')}` !== descriptor.digest) throw new IntegrityError('Blob mismatch');
      blobs.set(descriptor.digest, descriptor.size);
    }
  } catch (e) { await rm(snapshot,{recursive:true,force:true}); throw e; }
  let active = 0;
  const server = Bun.serve({hostname:'127.0.0.1', port:0, async fetch(request) {
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response(null, {status:405});
    const path = new URL(request.url).pathname;
    if (path === '/v2/' || path === '/v2') return new Response(null, {status:200, headers:{'Docker-Distribution-Api-Version':'registry/2.0'}});
    if (path === `/v2/staged/image/manifests/${ref.digest}`) return new Response(request.method === 'HEAD' ? null : manifest, {headers:{'Content-Type':ref.mediaType, 'Content-Length':String(manifest.length), 'Docker-Content-Digest':ref.digest}});
    const prefix = '/v2/staged/image/blobs/';
    const digest = path.startsWith(prefix) ? path.slice(prefix.length) : '';
    if (!validDigest(digest) || !blobs.has(digest)) return new Response(null, {status:404});
    const size = blobs.get(digest)!;
    const headers = {'Content-Type':'application/octet-stream', 'Content-Length':String(size), 'Docker-Content-Digest':digest};
    if (request.method === 'HEAD') return new Response(null,{headers});
    if (active >= 8) return new Response(null,{status:503});
    active++;
    const stream = createReadStream(join(snapshot,digest.slice(7)));
    stream.once('close',() => { active--; });
    stream.on('error',() => {});
    return new Response(Readable.toWeb(stream) as unknown as ReadableStream<Uint8Array>,{headers});
  }});
  const close = () => { signal.removeEventListener('abort', close); server.stop(true); void rm(snapshot,{recursive:true,force:true}); };
  signal.addEventListener('abort', close, {once:true});
  if (signal.aborted) { close(); throw new Error('Aborted'); }
  return {address:`127.0.0.1:${server.port}`, close};
}
