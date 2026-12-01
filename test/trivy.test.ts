import { expect, test } from 'bun:test';
import { interpretTrivy } from '../src/trivy';

test('critical vulnerabilities and secrets require confirmation without disclosing contents', () => {
  expect(interpretTrivy(JSON.stringify({SchemaVersion:2, ArtifactType:'filesystem', Results:[{Target:'x', Class:'lang-pkgs', Type:'npm', Vulnerabilities:[{VulnerabilityID:'CVE-1', Severity:'CRITICAL'}], Secrets:[{RuleID:'token', Match:'sensitive'}]}]}))).toEqual([{severity:'confirm',code:'critical-cve'}, {severity:'confirm',code:'secret-found'}]);
});
test('accepts valid empty scanner report but fails closed on malformed reports', () => {
  expect(interpretTrivy('{"SchemaVersion":2,"ArtifactType":"filesystem","Results":null}')).toEqual([]);
  expect(interpretTrivy('{"SchemaVersion":2,"ArtifactType":"filesystem"}')).toEqual([]);
  for (const input of ['{}', 'null', 'not json', '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{}]}']) expect(interpretTrivy(input)).toEqual([{severity:'confirm',code:'scanner-unavailable'}]);
});
