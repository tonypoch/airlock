import { expect, test } from 'bun:test';
import { interpretTrivy } from '../src/trivy';
import { run } from '../src/process';

test('critical vulnerabilities and secrets require confirmation without disclosing contents', () => {
  expect(interpretTrivy(JSON.stringify({SchemaVersion:2, ArtifactType:'filesystem', Results:[{Target:'x', Class:'lang-pkgs', Type:'npm', Vulnerabilities:[{VulnerabilityID:'CVE-1', Severity:'CRITICAL'}], Secrets:[{RuleID:'token', Match:'sensitive'}]}]}))).toEqual([{severity:'confirm',code:'critical-cve'}, {severity:'confirm',code:'secret-found'}]);
});
test('accepts valid empty scanner report but fails closed on malformed reports', () => {
  expect(interpretTrivy('{"SchemaVersion":2,"ArtifactType":"filesystem","Results":null}')).toEqual([]);
  expect(interpretTrivy('{"SchemaVersion":2,"ArtifactType":"filesystem"}')).toEqual([]);
  for (const input of ['{}', 'null', 'not json', '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{}]}']) expect(interpretTrivy(input)).toEqual([{severity:'confirm',code:'scanner-unavailable'}]);
});

test('timeout stops a child process group with inherited pipes', async () => {
  const start = Date.now();
  await expect(run(['/bin/sh', '-c', '(sleep 30) & wait'], {cwd:'/tmp', env:{PATH:'/usr/bin:/bin'}, signal:new AbortController().signal, timeoutMs:40, maxBytes:1024})).rejects.toThrow();
  expect(Date.now() - start).toBeLessThan(2000);
});

test('output overflow stops the process', async () => {
  await expect(run(['/bin/sh', '-c', 'while :; do printf 1234567890; done'], {cwd:'/tmp', env:{PATH:'/usr/bin:/bin'}, signal:new AbortController().signal, timeoutMs:1000, maxBytes:32})).rejects.toThrow();
});

test('caller cancellation kills process group and closes inherited pipes', async () => {
  const controller = new AbortController();
  // This integration check exercises the OS process-group and pipe behavior.
  const timer = setTimeout(() => controller.abort(), 40);
  try {
    await expect(run(['/bin/sh', '-c', '(sleep 30) & wait'], {cwd:'/tmp', env:{PATH:'/usr/bin:/bin'}, signal:controller.signal, timeoutMs:2000, maxBytes:1024})).rejects.toThrow();
  } finally { clearTimeout(timer); }
});
