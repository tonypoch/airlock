import { mkdir, open, chmod, lstat } from 'node:fs/promises';
import { constants } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { safeCode, sanitizeSource, type Audit } from './admission';

export const audit:Audit = async entry => {
  const stateHome = process.env.XDG_STATE_HOME;
  const root = stateHome && isAbsolute(stateHome) ? stateHome : join(homedir(), '.local', 'state');
  const directory = join(root, 'omp-prescan');
  await mkdir(directory, {recursive:true, mode:0o700});
  const info = await lstat(directory);
  if (!info.isDirectory() || info.isSymbolicLink() || (process.getuid && info.uid !== process.getuid())) throw new Error('Invalid audit directory');
  await chmod(directory, 0o700);
  const file = await open(join(directory, 'audit.jsonl'), constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600);
  try {
    await file.chmod(0o600);
    const outcome = {status:entry.outcome.status, reasons:entry.outcome.reasons.map(safeCode), ...(entry.outcome.artifact ? {artifact:{...entry.outcome.artifact, source:sanitizeSource(entry.outcome.artifact.source)}} : {})};
    await file.writeFile(`${JSON.stringify({callId:entry.callId, kind:entry.kind, outcome})}\n`);
  } finally { await file.close(); }
};
