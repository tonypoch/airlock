export async function run(argv:readonly [string,...string[]], options:{cwd:string; env:Record<string,string>; signal:AbortSignal; timeoutMs:number; maxBytes:number}):Promise<{code:number; stdout:string}> {
  if (options.signal.aborted) throw new Error('Process cancelled');
  const child = Bun.spawn([...argv], {cwd:options.cwd, env:options.env, stdin:'ignore', stdout:'pipe', stderr:'pipe'});
  let stopped = false, size = 0;
  const stop = () => { stopped = true; try { child.kill('SIGKILL'); } catch {} };
  options.signal.addEventListener('abort', stop, {once:true});
  const timer = setTimeout(stop, options.timeoutMs);
  const collect = async (stream:ReadableStream<Uint8Array>, keep:boolean) => {
    const reader = stream.getReader(); const chunks:Uint8Array[] = [];
    try { while (true) { const {done, value} = await reader.read(); if (done) break; size += value.byteLength; if (size > options.maxBytes) {stop(); continue;} if (keep) chunks.push(value); } } finally { reader.releaseLock(); }
    return keep ? Buffer.concat(chunks).toString('utf8') : '';
  };
  try {
    const [stdout, , code] = await Promise.all([collect(child.stdout, true), collect(child.stderr, false), child.exited]);
    if (stopped || options.signal.aborted) throw new Error('Process unavailable');
    return {code, stdout};
  } finally { clearTimeout(timer); options.signal.removeEventListener('abort', stop); if (child.exitCode === null) {stop(); await child.exited;} }
}
