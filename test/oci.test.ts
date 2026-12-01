import { expect, test } from 'bun:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { startStagedRegistry } from '../src/oci-registry';
import { ociAdapter, ociDestinationKey } from '../src/oci';

test('rejects a digest-only reference without touching the daemon', async () => {
  const adapter = ociAdapter({trustedGitOrigins:[], trustedRegistries:[], binaries:{}, reputation:{enabled:false, privateOrigins:[]}});
  await expect(adapter({kind:'oci', source:`example.test/image@sha256:${'1'.repeat(64)}`, cwd:'/tmp'}, new AbortController().signal)).rejects.toThrow();
});

test('Docker Hub aliases use the same publication lock identity', () => {
  expect(ociDestinationKey('alpine')).toBe('docker.io/library/alpine:latest');
  expect(ociDestinationKey('docker.io/library/alpine:latest')).toBe('docker.io/library/alpine:latest');
  expect(ociDestinationKey('index.docker.io/alpine:latest')).toBe('docker.io/library/alpine:latest');
  expect(ociDestinationKey(`index.docker.io/library/alpine:latest@sha256:${'a'.repeat(64)}`)).toBe('docker.io/library/alpine:latest');
});

const digest = (data:Buffer|string) => `sha256:${createHash('sha256').update(data).digest('hex')}`;

test('registry serves only validated staged manifests and blobs by digest', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'oci-test-'));
  const blob = Buffer.from('local fixture');
  const blobDigest = digest(blob);
  const manifest = Buffer.from(JSON.stringify({schemaVersion:2, mediaType:'application/vnd.docker.distribution.manifest.v2+json', config:{digest:blobDigest, size:blob.length}, layers:[]}));
  const manifestDigest = digest(manifest);
  await writeFile(join(dir, 'manifest.json'), manifest);
  await writeFile(join(dir, blobDigest.slice(7)), blob);
  const controller = new AbortController();
  try {
    const registry = await startStagedRegistry(dir, {digest:manifestDigest, mediaType:'application/vnd.docker.distribution.manifest.v2+json'}, controller.signal);
    try {
      const base = `http://${registry.address}/v2/staged/image`;
      const response = await fetch(`${base}/manifests/${manifestDigest}`);
      expect(response.status).toBe(200);
      expect(response.headers.get('docker-content-digest')).toBe(manifestDigest);
      expect(Buffer.from(await response.arrayBuffer())).toEqual(manifest);
      expect(await (await fetch(`${base}/blobs/${blobDigest}`)).text()).toBe('local fixture');
      expect((await fetch(`${base}/blobs/sha256:${'0'.repeat(64)}`)).status).toBe(404);
      expect((await fetch(`${base}/manifests/latest`)).status).toBe(404);
      const head = await fetch(`${base}/blobs/${blobDigest}`, {method:'HEAD'});
      expect(head.status).toBe(200);
      expect(head.headers.get('content-length')).toBe(String(blob.length));
      expect((await head.arrayBuffer()).byteLength).toBe(0);
      await writeFile(join(dir, blobDigest.slice(7)), 'tampered');
      expect(await (await fetch(`${base}/blobs/${blobDigest}`)).text()).toBe('local fixture');
    } finally { registry.close(); }
  } finally { controller.abort(); await rm(dir, {recursive:true, force:true}); }
});

test('registry rejects a changed staged blob before exposing it', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'oci-test-'));
  const expected = Buffer.from('original');
  const blobDigest = digest(expected);
  const manifest = Buffer.from(JSON.stringify({schemaVersion:2, mediaType:'application/vnd.oci.image.manifest.v1+json', config:{digest:blobDigest, size:expected.length}, layers:[]}));
  await writeFile(join(dir, 'manifest.json'), manifest);
  await writeFile(join(dir, blobDigest.slice(7)), 'tampered');
  try {
    await expect(startStagedRegistry(dir, {digest:digest(manifest), mediaType:'application/vnd.oci.image.manifest.v1+json'}, new AbortController().signal)).rejects.toThrow();
  } finally { await rm(dir, {recursive:true, force:true}); }
});

test('registry rejects unsupported manifest types', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'oci-test-'));
  const blob = Buffer.from('config');
  const descriptor = {digest:digest(blob), size:blob.length};
  const manifest = Buffer.from(JSON.stringify({schemaVersion:1, mediaType:'text/plain', config:descriptor, layers:[]}));
  await writeFile(join(dir, 'manifest.json'), manifest);
  await writeFile(join(dir, descriptor.digest.slice(7)), blob);
  try {
    await expect(startStagedRegistry(dir, {digest:digest(manifest), mediaType:'text/plain'}, new AbortController().signal)).rejects.toThrow();
  } finally { await rm(dir, {recursive:true, force:true}); }
});

test('registry rejects foreign layer URLs', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'oci-test-'));
  const blob = Buffer.from('config');
  const descriptor = {digest:digest(blob), size:blob.length};
  const manifest = Buffer.from(JSON.stringify({schemaVersion:2, mediaType:'application/vnd.oci.image.manifest.v1+json', config:descriptor, layers:[{...descriptor,urls:['https://example.invalid/layer']}]}));
  await writeFile(join(dir,'manifest.json'),manifest);
  await writeFile(join(dir,descriptor.digest.slice(7)),blob);
  try { await expect(startStagedRegistry(dir,{digest:digest(manifest),mediaType:'application/vnd.oci.image.manifest.v1+json'},new AbortController().signal)).rejects.toThrow(); }
  finally { await rm(dir,{recursive:true,force:true}); }
});
