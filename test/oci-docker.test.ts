import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { ociAdapter } from '../src/oci';
import { interpretTrivy } from '../src/trivy';
import { admit, IntegrityError } from '../src/admission';

const host = process.env.PRESCAN_TEST_DOCKER_HOST;
const sha = (data:Uint8Array) => `sha256:${createHash('sha256').update(data).digest('hex')}`;
const deps = resolve('.superpowers/sdd/2026-11-30-prescan-hook/deps');
function tar(name:string, content:Buffer) {
  const h = Buffer.alloc(512); h.write(name,0); h.write('0000644\0',100); h.write('0000000\0',108); h.write('0000000\0',116); h.write(content.length.toString(8).padStart(11,'0')+'\0',124); h.write('00000000000\0',136); h.fill(32,148,156); h[156]=48; h.write('ustar\0',257); h.write('00',263); h.write([...h].reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148);
  return Buffer.concat([h,content,Buffer.alloc((512-content.length%512)%512),Buffer.alloc(1024)]);
}
function image(architecture:string, value:string) {
  const layer = tar('root/.env',Buffer.from(value)); const compressed = gzipSync(layer);
  const config = Buffer.from(JSON.stringify({architecture,os:'linux',rootfs:{type:'layers',diff_ids:[sha(layer)]},config:{},history:[{created_by:'fixture'}]}));
  const desc = (b:Buffer, mediaType:string) => ({mediaType,size:b.length,digest:sha(b)});
  const manifest = Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.docker.distribution.manifest.v2+json',config:desc(config,'application/vnd.docker.container.image.v1+json'),layers:[desc(compressed,'application/vnd.docker.image.rootfs.diff.tar.gzip')]}));
  return {config,compressed,manifest,descriptor:{...desc(manifest,'application/vnd.docker.distribution.manifest.v2+json'),platform:{os:'linux',architecture}}};
}
async function exec(argv:string[], env:Record<string,string>) {
  const proc = Bun.spawn(argv,{env,stdout:'pipe',stderr:'pipe'}); const [out,err,code] = await Promise.all([new Response(proc.stdout).text(),new Response(proc.stderr).text(),proc.exited]);
  if (code) throw new Error(`${argv[0]} failed: ${err}`); return out;
}

test.skipIf(!host)('TLS multi-platform image is scanned before digest-pinned publication to an isolated daemon', async () => {
  if (!host!.startsWith('unix:///')) throw new Error('test daemon must be an explicit Unix socket');
  const dir = await mkdtemp(join(tmpdir(),'oci-docker-test-'));
  const env = {HOME:dir,PATH:'/usr/bin:/bin',LANG:'C',DOCKER_HOST:host!,DOCKER_API_VERSION:'1.56'};
  const before = {...process.env}; let server:ReturnType<typeof Bun.serve> | undefined;
  try {
    await mkdir(join(dir,'.config','containers','registries.conf.d'),{recursive:true});
    await mkdir(join(dir,'xdg','containers'),{recursive:true});
    await writeFile(join(dir,'xdg','containers','policy.json'), JSON.stringify({default:[{type:'reject'}]}));
    process.env.HOME = dir; process.env.XDG_CONFIG_HOME = join(dir,'xdg');
    await exec(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(dir,'key.pem'),'-out',join(dir,'ca.crt'),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost'],env);
    const first = image('amd64',await readFile(join(dir,'key.pem'),'utf8'));
    const second = image('arm64','fixture arm64\n');
    const index = Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.docker.distribution.manifest.list.v2+json',manifests:[first.descriptor,second.descriptor]}));
    const blobs = new Map<string,Buffer>(); for (const i of [first,second]) for (const b of [i.config,i.compressed]) blobs.set(sha(b),b);
    const foreign = Buffer.from(JSON.stringify({...JSON.parse(first.manifest.toString()),layers:[{...JSON.parse(first.manifest.toString()).layers[0],urls:['https://example.invalid/layer']}]}));
    let tag = index;
    server = Bun.serve({hostname:'127.0.0.1',port:0,tls:{key:await readFile(join(dir,'key.pem')),cert:await readFile(join(dir,'ca.crt'))},fetch(req) {
      const p = new URL(req.url).pathname;
      if (p === '/v2/' || p === '/v2') return new Response(null,{headers:{'Docker-Distribution-Api-Version':'registry/2.0'}});
      if (p.startsWith('/v2/fixture/image/manifests/')) { const key = p.split('/').pop(); const body = key === 'latest' ? tag : key === 'bad' || key === 'tamper' || key === 'containerd' ? index : key === 'foreign' ? foreign : key === sha(index) ? index : key === sha(first.manifest) ? first.manifest : key === sha(second.manifest) ? second.manifest : undefined; if (!body) return new Response(null,{status:404}); const media = JSON.parse(body.toString()).mediaType; return new Response(req.method === 'HEAD' ? null : body,{headers:{'Content-Type':media,'Content-Length':String(body.length),'Docker-Content-Digest':sha(body)}}); }
      if (p.startsWith('/v2/fixture/image/blobs/')) { const b=blobs.get(p.split('/').pop()!); return b ? new Response(req.method === 'HEAD' ? null : b,{headers:{'Content-Length':String(b.length),'Docker-Content-Digest':sha(b)}}) : new Response(null,{status:404}); }
      return new Response(null,{status:404});
    }});
    const registry = `127.0.0.1:${server.port}`;
    process.env.DOCKER_HOST = host!; process.env.DOCKER_API_VERSION = '1.56'; delete process.env.DOCKER_CONTEXT;
    const source = `${registry}/fixture/image:latest`;
    let sawFinding = false;
    const scanner = async (_kind:'fs'|'image', path:string) => {
      const report = await exec([join(deps,'usr/bin/trivy'),'--config=','--cache-dir',join(deps,'trivy-cache'),'image','--input',path,'--scanners','secret','--offline-scan','--skip-db-update','--skip-java-db-update','--format','json','--secret-config='],{HOME:dir,PATH:'/usr/bin:/bin',LANG:'C'});
      const signals = interpretTrivy(report); sawFinding = signals.some(s=>s.code === 'secret-found'); return signals;
    };
    const wrapper = join(dir,'skopeo');
    await writeFile(wrapper, `#!/bin/sh\n\"${join(deps,'usr/bin/skopeo')}\" --debug \"$@\" 2>>\"${join(dir,'skopeo.log')}\"\n`);
    await chmod(wrapper,0o700);
    const adapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,certDir:dir,scanner});
    await expect(adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    await writeFile(join(dir,'xdg','containers','policy.json'), JSON.stringify({default:[{type:'insecureAcceptAnything'}]}));
    const mirror = join(dir,'.config','containers','registries.conf.d','mirror.conf');
    await writeFile(mirror,'[[registry]]\nprefix = "127.0.0.1"\nlocation = "127.0.0.1:1"\n');
    await expect(adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal)).rejects.toThrow();
    await rm(mirror);
    const foreignStage = await adapter({kind:'oci',source:`${registry}/fixture/image:foreign`,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { expect((await foreignStage.inspect()).some(s => s.code === 'integrity-mismatch')).toBe(true); } finally { await foreignStage.dispose(); }
    let staged;
    try { staged = await adapter({kind:'oci',source:`${source}@${sha(index)}`,cwd:dir,platform:'linux/amd64'},new AbortController().signal); }
    catch (e) { throw new Error(`${e}: ${await readFile(join(dir,'skopeo.log'),'utf8')}`); }
    expect(await readFile(join(dir,'skopeo.log'),'utf8')).not.toContain('Loading registries configuration \"/etc/containers/registries.conf');
    await expect(exec(['/usr/bin/docker','image','inspect',sha(first.config)],env)).rejects.toThrow();
    const outcome = await admit(async () => staged, {kind:'oci',source,cwd:dir,platform:'linux/amd64'}, {id:'fixture',confirm:async (_artifact,reasons) => {
      expect(sawFinding).toBe(true); expect(reasons).toContain('secret-found');
      await expect(exec(['/usr/bin/docker','image','inspect',sha(first.config)],env)).rejects.toThrow();
      tag = second.manifest; return true;
    }}, async () => {});
    expect(outcome.status).toBe('published');
    const result = JSON.parse(await exec(['/usr/bin/docker','image','inspect',source],env));
    expect(result[0].Id).toBe(sha(first.config));
    expect((result[0].RepoDigests ?? []).some((d:string) => d.includes('/staged/image@'))).toBe(false);
    tag = index;
    const existing = await adapter({kind:'oci',source,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await expect(existing.publish(new AbortController().signal)).rejects.toThrow(); } finally { await existing.dispose(); }
    expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',source],env))[0].Id).toBe(sha(first.config));
    const containerdDocker = join(dir,'containerd-docker');
    await writeFile(containerdDocker, `#!/bin/sh\n[ "$1" = --host ] && { export DOCKER_HOST="$2"; shift 2; }\ncase "$1:$2:$3" in image:inspect:*/staged/image@*) /usr/bin/docker "$@" | "${process.execPath}" -e 'let s="";process.stdin.on("data",x=>s+=x).on("end",()=>{const v=JSON.parse(s);v[0].Id="${sha(first.manifest)}";process.stdout.write(JSON.stringify(v))})'; exit $?;; esac\nexec /usr/bin/docker "$@"\n`);
    await chmod(containerdDocker,0o700);
    const containerdSource = `${registry}/fixture/image:containerd`;
    const containerdAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,docker:containerdDocker,certDir:dir,scanner});
    const containerdStage = await containerdAdapter({kind:'oci',source:containerdSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await containerdStage.publish(new AbortController().signal); } finally { await containerdStage.dispose(); }
    expect(JSON.parse(await exec(['/usr/bin/docker','image','inspect',containerdSource],env))[0].Id).toBe(sha(first.config));
    const badDocker = join(dir,'docker');
    const transportFile = join(dir,'transport');
    await writeFile(badDocker, `#!/bin/sh\n[ "$1" = --host ] && { export DOCKER_HOST="$2"; shift 2; }\nif [ \"$1\" = pull ]; then printf '%s' \"$2\" > \"${transportFile}\"; fi\ncase \"$1:$2:$3\" in image:inspect:*/staged/image@*) result=$(/usr/bin/docker \"$@\") || exit $?; printf '[{\"Id\":\"${sha(first.config)}\",\"RepoDigests\":[]}]'; exit 0;; esac\nexec /usr/bin/docker \"$@\"\n`);
    await chmod(badDocker,0o700);
    const badSource = `${registry}/fixture/image:bad`;
    const badAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,docker:badDocker,certDir:dir,scanner});
    const badStage = await badAdapter({kind:'oci',source:badSource,cwd:dir,platform:'linux/amd64'},new AbortController().signal);
    try { await expect(badStage.publish(new AbortController().signal)).rejects.toBeInstanceOf(IntegrityError); }
    finally { await badStage.dispose(); }
    await expect(exec(['/usr/bin/docker','image','inspect',badSource],env)).rejects.toThrow();
    const transport = await readFile(transportFile,'utf8');
    await expect(exec(['/usr/bin/docker','image','inspect',transport],env)).rejects.toThrow();
    const tamperSource = `${registry}/fixture/image:tamper`;
    const tamperScanner = async (_kind:'fs'|'image', path:string) => {
      await writeFile(join(path,'..','stage',sha(first.config).slice(7)),'modified');
      return [{severity:'confirm' as const,code:'secret-found'}];
    };
    const tamperAdapter = ociAdapter({trustedGitOrigins:[],trustedRegistries:[registry],binaries:{},reputation:{enabled:false,privateOrigins:[]}},{skopeo:wrapper,certDir:dir,scanner:tamperScanner});
    const blocked = await admit(tamperAdapter,{kind:'oci',source:tamperSource,cwd:dir,platform:'linux/amd64'},{id:'tamper',confirm:async () => true},async () => {});
    expect(blocked.status).toBe('blocked');
    await expect(exec(['/usr/bin/docker','image','inspect',tamperSource],env)).rejects.toThrow();
  } finally { server?.stop(true); for (const key of ['HOME','XDG_CONFIG_HOME','DOCKER_HOST','DOCKER_API_VERSION','DOCKER_CONTEXT']) { if (before[key] === undefined) delete process.env[key]; else process.env[key]=before[key]; } await rm(dir,{recursive:true,force:true}); }
}, 60000);
