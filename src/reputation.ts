import { Database } from 'bun:sqlite';
import type { Policy } from './config';

type SecretStore = {readonly encrypted:boolean; get(name:string):string | undefined};

// UserSecretStore.get also accepts legacy plaintext rows. Hold a short writer
// lock across the sealed-row check and synchronous get, so rotation cannot swap
// in a plaintext row between them. The vault is unlocked before taking the lock.
export function readSealedSecret(path:string, name:string, store:SecretStore | undefined):string | undefined {
  if (!store?.encrypted) return;
  let db:Database | undefined;
  try {
    db = new Database(path, {readwrite:true, create:false});
    db.exec('BEGIN IMMEDIATE');
    const record = db.query<{sealed:number}, [string]>('SELECT salt IS NOT NULL AND length(salt) > 0 AS sealed FROM user_secrets WHERE id = ?').get(name);
    if (record?.sealed !== 1) return;
    return store.get(name) || undefined;
  } catch {
    return undefined;
  } finally {
    db?.close(); // Closing rolls back the read-only transaction and releases its lock.
  }
}

async function readEncryptedSecret(name:string):Promise<string | undefined> {
  // Host-only modules are supplied by OMP, not installed in standalone Bun
  // consumers. Load this optional host boundary only for named-secret requests.
  const [{getAgentDbPath, getAgentDir}, {UserSecretStore}] = await Promise.all([
    import('@oh-my-pi/pi-utils'),
    import('@oh-my-pi/pi-coding-agent/secrets'),
  ]);
  const agentDir = getAgentDir();
  const store = await UserSecretStore.open(agentDir);
  try { return readSealedSecret(getAgentDbPath(agentDir), name, store); }
  finally { store.close(); }
}

export async function reputationKey(policy:Policy, source:string, readSecret:(name:string)=>Promise<string | undefined> = readEncryptedSecret):Promise<string | undefined> {
  if (!policy.reputation.enabled || policy.binaries[source]?.private || policy.reputation.privateOrigins.includes(new URL(source).origin)) return;
  if (policy.reputation.secretName === undefined) return process.env.AIRLOCK_VT_API_KEY || undefined;
  try {
    return await readSecret(policy.reputation.secretName);
  } catch {
    return undefined;
  }
}
