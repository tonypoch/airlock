import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateHook, readBoundedStdin } from '../src/hosts/hook-cli';

const work = mkdtempSync(join(tmpdir(), 'airlock-hook-cli-'));
afterAll(() => rmSync(work, {recursive:true, force:true}));

test('Claude/Codex PreToolUse allows native Bash and non-Bash tools', () => {
  expect(evaluateHook(JSON.stringify({hook_event_name:'PreToolUse', tool_name:'Read', tool_input:{file_path:'/etc/hosts'}, cwd:work}), 'claude')).toEqual({exitCode:0, stdout:'', stderr:''});
  expect(evaluateHook(JSON.stringify({hook_event_name:'PreToolUse', tool_name:'Bash', tool_input:{command:'printf ok'}, cwd:work}), 'claude')).toEqual({exitCode:0, stdout:'', stderr:''});
  expect(evaluateHook(JSON.stringify({hook_event_name:'PreToolUse', tool_name:'Bash', tool_input:{command:'git status'}, cwd:work}), 'codex')).toEqual({exitCode:0, stdout:'', stderr:''});
});

test('Claude/Codex PreToolUse blocks recognized and unsafe downloads with exit code 2 without echoing URLs', () => {
  const download = evaluateHook(JSON.stringify({
    hook_event_name:'PreToolUse',
    tool_name:'Bash',
    tool_input:{command:'git clone https://user:secret@example.test/repo.git'},
    cwd:work,
  }), 'claude');
  expect(download.exitCode).toBe(2);
  expect(download.stdout).toBe('');
  expect(download.stderr).toContain('airlock_download');
  expect(download.stderr).not.toContain('secret');
  expect(download.stderr).not.toContain('example.test');

  const unsafe = evaluateHook(JSON.stringify({
    hook_event_name:'PreToolUse',
    tool_name:'Bash',
    tool_input:{command:'docker pull alpine | cat'},
    cwd:work,
  }), 'codex');
  expect(unsafe.exitCode).toBe(2);
  expect(unsafe.stderr).toContain('Unsupported or unsafe download command');
});

test('Claude/Codex PreToolUse fails closed on malformed JSON or missing command', () => {
  expect(evaluateHook('{not json', 'claude').exitCode).toBe(2);
  expect(evaluateHook(JSON.stringify({tool_name:'Bash', tool_input:{}, cwd:work}), 'codex').exitCode).toBe(2);
  expect(evaluateHook(JSON.stringify({tool_name:'Bash', tool_input:{command:'git clone https://example.test/a'}}), 'claude').exitCode).toBe(2);
});

test('Antigravity PreToolUse allows native run_command and other tools with exit 0 and empty JSON', () => {
  const other = evaluateHook(JSON.stringify({hookEventName:'PreToolUse', cwd:work, toolCall:{id:'1', name:'read_file', args:{Path:'/tmp/x'}}}), 'antigravity');
  expect(other).toEqual({exitCode:0, stdout:'{}\n', stderr:''});

  const native = evaluateHook(JSON.stringify({hookEventName:'PreToolUse', cwd:work, toolCall:{id:'2', name:'run_command', args:{CommandLine:'ls -la'}}}), 'antigravity');
  expect(native).toEqual({exitCode:0, stdout:'{}\n', stderr:''});
});

test('Antigravity PreToolUse blocks downloads and malformed input with exit 0 and strict deny protojson', () => {
  const download = evaluateHook(JSON.stringify({
    hookEventName:'PreToolUse',
    cwd:work,
    toolCall:{id:'3', name:'run_command', args:{CommandLine:'curl -o tool https://user:secret@example.test/tool'}},
  }), 'antigravity');
  expect(download.exitCode).toBe(0);
  expect(download.stderr).toBe('');
  const parsed = JSON.parse(download.stdout);
  expect(parsed).toEqual({decision:'deny', reason:'Download blocked; call airlock_download with structured arguments.'});
  expect(download.stdout).not.toContain('secret');

  const malformed = evaluateHook('not-json', 'antigravity');
  expect(malformed.exitCode).toBe(0);
  expect(JSON.parse(malformed.stdout)).toMatchObject({decision:'deny'});
});

test('auto-detects Antigravity vs Claude/Codex payload when --host is omitted and works as a subprocess', async () => {
  const proc = Bun.spawn([process.execPath, 'src/hosts/hook-cli.ts'], {
    stdin:'pipe',
    stdout:'pipe',
    stderr:'pipe',
  });
  proc.stdin.write(JSON.stringify({
    hookEventName:'PreToolUse',
    cwd:work,
    toolCall:{id:'4', name:'run_command', args:{CommandLine:'docker pull alpine:latest'}},
  }));
  proc.stdin.end();
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  expect(code).toBe(0);
  expect(stderr).toBe('');
  expect(JSON.parse(stdout)).toEqual({decision:'deny', reason:'Download blocked; call airlock_download with structured arguments.'});
});

test('Codex shell/exec_command variants and argv commands are intercepted and oversized stdin fails closed', async () => {
  expect(evaluateHook(JSON.stringify({
    tool_name:'exec_command',
    tool_input:{cmd:'curl -o tool https://example.test/tool'},
    cwd:work,
  }), 'codex').exitCode).toBe(2);

  expect(evaluateHook(JSON.stringify({
    tool_name:'shell',
    tool_input:{command:['bash', '-lc', 'git clone https://example.test/repo.git']},
    cwd:work,
  }), 'codex').exitCode).toBe(2);

  expect(evaluateHook(JSON.stringify({
    tool_name:'shell',
    tool_input:{command:['bash', '-l', '-c', 'git clone https://example.test/repo.git']},
    cwd:work,
  }), 'codex').exitCode).toBe(2);

  expect(evaluateHook(JSON.stringify({
    tool_name:'shell',
    tool_input:{command:['sh', '-ec', 'curl -o out https://example.test/bin']},
    cwd:work,
  }), 'codex').exitCode).toBe(2);

  expect(evaluateHook(JSON.stringify({
    tool_name:'shell',
    tool_input:{command:['bash', '-o', 'pipefail', '-c', 'docker pull alpine:latest']},
    cwd:work,
  }), 'codex').exitCode).toBe(2);

  expect(evaluateHook(JSON.stringify({
    tool_name:'shell',
    tool_input:{command:['/usr/bin/curl', '-o', 'out', 'https://example.test/bin']},
    cwd:work,
  }), 'codex').exitCode).toBe(2);

  expect(evaluateHook(JSON.stringify({
    tool_name:'shell',
    tool_input:{command:['git', 'status']},
    cwd:work,
  }), 'codex').exitCode).toBe(0);

  const oversized = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(2048));
      controller.close();
    },
  });
  expect(await readBoundedStdin(oversized, 1024)).toBeUndefined();
});
