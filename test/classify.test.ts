import { expect, test } from 'bun:test';
import { classify } from '../src/classify';

const work = '/work';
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
