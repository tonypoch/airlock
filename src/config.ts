import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';

export type Policy = {trustedGitOrigins:string[]; trustedRegistries:string[]; binaries:Record<string,{sha256?:string; publicKeyPem?:string; signatureUrl?:string; private?:boolean}>; reputation:{enabled:boolean; privateOrigins:string[]; secretName?:string}};
const object = (v:unknown):v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
function origin(v:unknown):v is string {
  if (typeof v !== 'string') return false;
  try { const u = new URL(v); return u.protocol === 'https:' && u.origin === v && !u.username && !u.password; } catch { return false; }
}
function registry(v:unknown):v is string {
  if (typeof v !== 'string') return false;
  try { const u = new URL(`https://${v}`); return u.host === v && u.pathname === '/' && !u.username && !u.password && !u.search && !u.hash; } catch { return false; }
}
function signatureUrl(v:unknown):v is string {
  if (typeof v !== 'string') return false;
  try { const u = new URL(v); return u.protocol === 'https:' && !!u.hostname && !u.username && !u.password; } catch { return false; }
}
export async function loadPolicy():Promise<Policy> {
  const configHome = process.env.XDG_CONFIG_HOME;
  const path = join(configHome && isAbsolute(configHome) ? configHome : join(homedir(), '.config'), 'airlock', 'policy.json');
  let raw:string;
  try { raw = await readFile(path, 'utf8'); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return {trustedGitOrigins:[], trustedRegistries:[], binaries:{}, reputation:{enabled:false, privateOrigins:[]}}; throw new Error('Invalid airlock policy'); }
  try {
    const p:unknown = JSON.parse(raw);
    if (!object(p) || Object.keys(p).some(k => !['trustedGitOrigins','trustedRegistries','binaries','reputation'].includes(k))) throw 0;
    const git = p.trustedGitOrigins === undefined ? [] : p.trustedGitOrigins, registries = p.trustedRegistries === undefined ? [] : p.trustedRegistries, binaries = p.binaries === undefined ? {} : p.binaries, reputation = p.reputation === undefined ? {} : p.reputation;
    if (!Array.isArray(git) || !git.every(origin) || !Array.isArray(registries) || !registries.every(registry) || !object(binaries) || !object(reputation) || Object.keys(reputation).some(k => !['enabled','privateOrigins','secretName'].includes(k))) throw 0;
    const enabled = reputation.enabled === undefined ? false : reputation.enabled, privateOrigins = reputation.privateOrigins === undefined ? [] : reputation.privateOrigins, secretName = reputation.secretName;
    if (typeof enabled !== 'boolean' || !Array.isArray(privateOrigins) || !privateOrigins.every(origin) || (secretName !== undefined && (typeof secretName !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(secretName)))) throw 0;
    for (const [key, value] of Object.entries(binaries)) {
      if (!key || !object(value) || Object.keys(value).some(k => !['sha256','publicKeyPem','signatureUrl','private'].includes(k)) || (value.sha256 !== undefined && (typeof value.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(value.sha256))) || (value.publicKeyPem !== undefined && (typeof value.publicKeyPem !== 'string' || !value.publicKeyPem)) || (value.signatureUrl !== undefined && !signatureUrl(value.signatureUrl)) || (value.private !== undefined && typeof value.private !== 'boolean')) throw 0;
    }
    return {trustedGitOrigins:git, trustedRegistries:registries, binaries:binaries as Policy['binaries'], reputation:{enabled, privateOrigins, ...(secretName !== undefined ? {secretName} : {})}};
  } catch { throw new Error('Invalid airlock policy'); }
}
