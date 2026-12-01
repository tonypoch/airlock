import { homedir } from 'node:os';
import { run } from './process';
import type { Signal } from './admission';

const unavailable = ():Signal[] => [{severity:'confirm',code:'scanner-unavailable'}];
export function interpretTrivy(json:string):Signal[] {
  try {
    const report = JSON.parse(json);
    if (!report || typeof report !== 'object' || Array.isArray(report) || report.SchemaVersion !== 2 || !['filesystem','container_image'].includes(report.ArtifactType) || (report.Results !== undefined && report.Results !== null && !Array.isArray(report.Results))) return unavailable();
    let critical = false, secret = false;
    for (const result of report.Results ?? []) {
      if (!result || typeof result !== 'object' || Array.isArray(result) || typeof result.Target !== 'string' || (result.Vulnerabilities != null && !Array.isArray(result.Vulnerabilities)) || (result.Secrets != null && !Array.isArray(result.Secrets))) return unavailable();
      for (const vuln of result.Vulnerabilities ?? []) { if (!vuln || typeof vuln !== 'object' || typeof vuln.Severity !== 'string' || typeof vuln.VulnerabilityID !== 'string') return unavailable(); if (vuln.Severity === 'CRITICAL') critical = true; }
      for (const finding of result.Secrets ?? []) { if (!finding || typeof finding !== 'object' || typeof finding.RuleID !== 'string') return unavailable(); secret = true; }
    }
    return [...(critical ? [{severity:'confirm' as const,code:'critical-cve'}] : []), ...(secret ? [{severity:'confirm' as const,code:'secret-found'}] : [])];
  } catch { return unavailable(); }
}
export async function trivy(kind:'fs'|'image', path:string, signal:AbortSignal):Promise<Signal[]> {
  try {
    const args = kind === 'fs' ? ['fs', '--scanners', 'vuln,secret', '--', path] : ['image', '--input', path, '--scanners', 'vuln,secret'];
    const result = await run(['/usr/bin/trivy', '--config=', '--cache-dir', `${homedir()}/.cache/omp-prescan/trivy`, ...args.slice(0,1), '--ignorefile=', '--secret-config=', '--offline-scan', '--skip-db-update', '--skip-java-db-update', '--format', 'json', ...args.slice(1)], {cwd:homedir(), env:{HOME:homedir(), PATH:'/usr/bin:/bin', LANG:'C'}, signal, timeoutMs:60_000, maxBytes:16*1024*1024});
    return result.code === 0 ? interpretTrivy(result.stdout) : unavailable();
  } catch { return unavailable(); }
}
