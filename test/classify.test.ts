import { expect, test } from 'bun:test';
import { classify } from '../src/classify';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll } from 'bun:test';

const work = mkdtempSync(join(tmpdir(), 'airlock-classify-'));
afterAll(() => rmSync(work, {recursive:true, force:true}));
test('recognizes supported literal downloads', () => {
  expect(classify({command: 'git clone https://example.test/a.git "with space"'}, work)).toEqual({tag:'download', request:{kind:'git', source:'https://example.test/a.git', cwd:work, destination:'with space'}});
  expect(classify({command: 'docker pull --platform linux/arm64 alpine:latest'}, work)).toEqual({tag:'download', request:{kind:'oci', source:'alpine:latest', cwd:work, platform:'linux/arm64'}});
  expect(classify({command: 'curl --output x https://example.test/a'}, work)).toEqual({tag:'download', request:{kind:'binary', source:'https://example.test/a', cwd:work, destination:'x'}});
  expect(classify({command: 'wget --output-document x https://example.test/a'}, work).tag).toBe('download');
});
test('rejects unsafe recognized shell syntax', () => {
  for (const command of ['docker pull alpine | cat', 'echo $(git clone https://example.test/a)', 'git clone "$URL"', 'git clone --depth 1 https://example.test/a', 'git clone https://example.test/a > x', 'git clone https://example.test/a &', 'if true; then docker pull alpine; fi']) {
    expect(classify({command}, work).tag).toBe('reject');
  }
  expect(classify({command:'docker pull alpine', pty:true}, work).tag).toBe('reject');
});
test('ignores unrelated commands, comments and quoted arguments', () => {
  for (const command of ['echo "git clone"', 'printf x # docker pull alpine', 'git status', 'curl --version']) expect(classify({command}, work)).toEqual({tag:'native'});
});

test('rejects global-option download calls without matching option values or unrelated commands', () => {
  for (const command of ['git -C /tmp clone https://example.test/a', 'git --git-dir=/tmp clone https://example.test/a', 'git -c x=y clone https://example.test/a', 'git --no-advice clone https://example.test/a', 'docker --context local pull alpine', 'docker -H tcp://example.test pull alpine', 'docker --debug=false pull alpine', 'docker --tlsverify=true pull alpine', 'docker --version=false pull alpine', 'docker -v=false pull alpine', 'docker --help=false pull alpine']) expect(classify({command}, work).tag).toBe('reject');
  for (const command of ['git -c clone status', 'git -C clone status', 'docker --context pull ps', 'docker --host pull ps', 'echo \"git -C /tmp clone\"']) expect(classify({command}, work).tag).toBe('native');
});

test('accepts only explicit HTTPS bytes and valid Docker references', () => {
  for (const source of ['https:example.test/a', 'https:/example.test/a', ' https://example.test/a', 'https:\\\\example.test/a', 'https://example.test/line\\nbreak', 'https://example.test/a%2', 'https://example.test/a?x=%gg', 'https://example.test/a#%']) expect(classify({command:`git clone '${source}'`}, work).tag).toBe('reject');
  for (const source of ['team/my--image:latest', 'registry.example:5000/team/image:tag', 'xn--host.example/team/image:latest', 'my--host.example/team/image:latest', `team/image:tag@sha256:${'a'.repeat(64)}`, `${'a'.repeat(250)}:${'b'.repeat(100)}`, `registry.example/${'a'.repeat(255)}:tag`]) expect(classify({command:`docker pull ${source}`}, work).tag).toBe('download');
  for (const source of ['team/repo:5000/image', 'team/image@sha256:abc', `alpine@sha256:${'a'.repeat(64)}`, 'team/Image', 'team/image:tag:extra', `${'a'.repeat(256)}:tag`]) expect(classify({command:`docker pull ${source}`}, work).tag).toBe('reject');
});

test('leaves proven metadata-only operations native without permitting data sinks', () => {
  for (const command of ['curl -q --head https://example.test/a', 'curl --disable -I http://example.test/a', 'wget --no-config --max-redirect=0 --spider https://example.test/a', 'wget --no-config --spider --max-redirect=0 http://example.test/a']) expect(classify({command}, work).tag).toBe('native');
  for (const command of ['curl --head https://example.test/a', 'wget --spider https://example.test/a', 'wget --no-config --spider https://example.test/a', 'curl --head -q https://example.test/a', 'curl -q --head -o file https://example.test/a', 'wget --no-config --spider -O file https://example.test/a', 'curl -q --head https://example.test/a > file', 'curl -q --head https://example.test/a https://example.test/b', 'curl -q --head https://example.test/%zz', 'curl -q --head \"https://example.test/{one,two}\"', 'curl -q --head \"https://example.test/[1-9]\"']) expect(classify({command}, work).tag).toBe('reject');
});

test('rejects nonexistent or non-directory working directories only for recognized downloads', () => {
  expect(classify({command:'git clone https://example.test/a', cwd:'missing'}, work).tag).toBe('reject');
  expect(classify({command:'git clone https://example.test/a', cwd:__filename}, work).tag).toBe('reject');
  expect(classify({command:'echo ok', cwd:'missing'}, work).tag).toBe('native');
});

test('rejects path-qualified downloaders, docker image pull, and shell wrapper bypasses', () => {
  for (const command of [
    '/usr/bin/git clone https://example.test/a',
    '/usr/bin/curl -o x https://example.test/a',
    '/bin/wget -O x https://example.test/a',
    '/usr/bin/docker pull alpine:latest',
    './curl -q --head https://example.test/a',
    'docker image pull alpine:latest',
    'docker -H unix:///var/run/docker.sock image pull alpine:latest',
    'env FOO=1 git clone https://example.test/a',
    'command curl -o x https://example.test/a',
    'exec wget -O x https://example.test/a',
    'nohup docker pull alpine:latest',
    'timeout 30 curl https://example.test/a',
    'sudo git clone https://example.test/a',
    'nice -n 5 env FOO=1 /usr/bin/curl https://example.test/a',
    'env -S "curl -o x https://example.test/a"',
    'env --split-string="git clone https://example.test/a"',
    'env -S"$DYNAMIC"',
    'env FOO="$BAR" curl -o x https://example.test/a',
  ]) {
    expect(classify({command}, work).tag).toBe('reject');
  }
  for (const command of [
    '/usr/bin/git status',
    '/usr/bin/curl --version',
    'docker image ls',
    'command -v git',
    'command -V curl',
    'env FOO=1 git status',
    'env FOO="$BAR" printf ok',
    'env -S "printf ok"',
    'timeout 10 printf ok',
    'sudo docker ps',
  ]) {
    expect(classify({command}, work).tag).toBe('native');
  }
});
