import { spawn } from 'node:child_process';

export async function run(argv:readonly [string,...string[]], options:{cwd:string; env:Record<string,string>; signal:AbortSignal; timeoutMs:number; maxBytes:number}):Promise<{code:number; stdout:string}> {
  if (options.signal.aborted) throw new Error('Process cancelled');
  const child = spawn(argv[0], argv.slice(1), {cwd:options.cwd, env:options.env, detached:true, stdio:['ignore','pipe','pipe']});
  let stopped = false, size = 0;
  const chunks:Buffer[] = [];
  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (child.pid !== undefined) { try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} } }
    child.stdout.destroy();
    child.stderr.destroy();
  };
  options.signal.addEventListener('abort', stop, {once:true});
  const timer = setTimeout(stop, options.timeoutMs);
  const exited = new Promise<number>((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', code => resolve(code ?? -1));
  });
  const collect = async (stream:NodeJS.ReadableStream, keep:boolean) => {
    for await (const chunk of stream) {
      const bytes = chunk as Buffer;
      size += bytes.length;
      if (size > options.maxBytes) { stop(); break; }
      if (keep) chunks.push(bytes);
    }
  };
  try {
    if (options.signal.aborted) stop();
    const results = await Promise.allSettled([exited, collect(child.stdout, true), collect(child.stderr, false)]);
    if (stopped || options.signal.aborted || results.some(result => result.status === 'rejected')) throw new Error('Process unavailable');
    return {code:(results[0] as PromiseFulfilledResult<number>).value, stdout:Buffer.concat(chunks).toString('utf8')};
  } finally { clearTimeout(timer); options.signal.removeEventListener('abort', stop); }
}
