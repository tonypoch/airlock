import { afterAll, expect, test } from 'bun:test';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { evaluateHook } from '../src/hosts/hook-cli';
import { runExecRequest } from '../src/hosts/exec-cli';

const work = mkdtempSync(join(tmpdir(), 'airlock-hermes-'));
mkdirSync(join(work, 'sub'));
afterAll(() => rmSync(work, {recursive:true, force:true}));

test('Hermes hook mode allows unrelated tools and native terminal commands', () => {
  expect(evaluateHook(JSON.stringify({tool_name:'read_file', args:{path:'/etc/hosts'}, cwd:work}), 'hermes')).toEqual({exitCode:0, stdout:'', stderr:''});
  expect(evaluateHook(JSON.stringify({tool_name:'terminal', args:{command:'printf ok'}, cwd:work}), 'hermes')).toEqual({exitCode:0, stdout:'', stderr:''});
  expect(evaluateHook(JSON.stringify({tool_name:'terminal', args:{command:'git status', workdir:'sub'}, cwd:work}), 'hermes')).toEqual({exitCode:0, stdout:'', stderr:''});
});

test('Hermes hook mode blocks downloads and malformed payloads with action=block and exit code 2', () => {
  const blocked = evaluateHook(JSON.stringify({
    tool_name:'terminal',
    args:{command:'git clone https://user:secret@example.test/repo.git'},
    cwd:work,
  }), 'hermes');
  expect(blocked.exitCode).toBe(2);
  expect(JSON.parse(blocked.stdout)).toEqual({action:'block', message:'Download blocked; call airlock_download with structured arguments.'});
  expect(blocked.stdout).not.toContain('secret');

  const bypass = evaluateHook(JSON.stringify({
    tool_name:'terminal',
    args:{command:'/usr/bin/curl -o x https://example.test/bin'},
    cwd:work,
  }), 'hermes');
  expect(bypass.exitCode).toBe(2);
  expect(JSON.parse(bypass.stdout)).toMatchObject({action:'block'});

  const malformed = evaluateHook('{bad', 'hermes');
  expect(malformed.exitCode).toBe(2);
  expect(JSON.parse(malformed.stdout)).toMatchObject({action:'block'});
});

test('exec-cli enforces fail-closed confirmation, destination containment, and plugin-root guard', async () => {
  const denied = await runExecRequest(JSON.stringify({
    kind:'binary',
    source:'https://example.test/bin',
    destination:'tool',
    sessionCwd:work,
    callId:'hermes-1',
  }), {
    execute:async (_req, call) => {
      const approved = await call.confirm({id:'sha256:abc', kind:'binary', source:'https://example.test/bin', destination:join(work, 'tool')}, ['untrusted-provenance'], new AbortController().signal);
      return {status:approved ? 'published' : 'denied', reasons:['untrusted-provenance']};
    },
  });
  expect(denied.exitCode).toBe(1);
  expect(JSON.parse(denied.stdout)).toMatchObject({isError:true, details:{status:'denied', reasons:['untrusted-provenance']}});

  const published = await runExecRequest(JSON.stringify({
    kind:'git',
    source:'https://example.test/repo.git',
    cwd:'sub',
    destination:'repo',
    sessionCwd:work,
  }), {
    execute:async req => {
      expect(req.cwd).toBe(join(work, 'sub'));
      return {status:'published', reasons:[]};
    },
  });
  expect(published.exitCode).toBe(0);
  expect(JSON.parse(published.stdout)).toMatchObject({isError:false, details:{status:'published'}});

  const traversal = await runExecRequest(JSON.stringify({
    kind:'binary',
    source:'https://example.test/bin',
    destination:'../escape',
    sessionCwd:work,
  }));
  expect(traversal.exitCode).toBe(1);

  const pluginRootWrite = await runExecRequest(JSON.stringify({
    kind:'binary',
    source:'https://example.test/bin',
    destination:'tool',
    sessionCwd:resolve('.'),
  }));
  expect(pluginRootWrite.exitCode).toBe(1);
});

test('Python .hermes-plugin registers pre_tool_call hook and airlock_download tool end-to-end', async () => {
  const script = `
import importlib.util, json, os, sys

spec = importlib.util.spec_from_file_location("airlock_hermes", os.path.abspath(".hermes-plugin/__init__.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

hooks = {}
tools = {}
class Ctx:
    def register_hook(self, name, handler):
        hooks[name] = handler
    def register_tool(self, *, name, toolset, schema, handler, description=""):
        tools[name] = {"toolset": toolset, "schema": schema, "handler": handler, "description": description}

mod.register(Ctx())
assert "pre_tool_call" in hooks
assert "airlock_download" in tools

work = sys.argv[1]
allow_other = hooks["pre_tool_call"](tool_name="read_file", args={"path": "/etc/hosts"}, cwd=work)
allow_native = hooks["pre_tool_call"](tool_name="terminal", args={"command": "printf ok"}, cwd=work)
block_clone = hooks["pre_tool_call"](tool_name="terminal", args={"command": "git clone https://user:secret@example.test/repo.git"}, cwd=work)
bad_tool = json.loads(tools["airlock_download"]["handler"]({"kind": "binary", "source": "https://example.test/bin", "destination": "../escape"}, session_cwd=work))

print(json.dumps({
    "allow_other": allow_other,
    "allow_native": allow_native,
    "block_clone": block_clone,
    "bad_tool": bad_tool,
}))
`;
  const proc = Bun.spawn(['python3', '-c', script, work], {
    stdout:'pipe',
    stderr:'pipe',
  });
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  expect(stderr).toBe('');
  expect(code).toBe(0);
  const result = JSON.parse(stdout);
  expect(result.allow_other).toBeNull();
  expect(result.allow_native).toBeNull();
  expect(result.block_clone).toEqual({
    action:'block',
    message:'Download blocked; call airlock_download with structured arguments.',
  });
  expect(JSON.stringify(result.block_clone)).not.toContain('secret');
  expect(result.bad_tool).toMatchObject({isError:true, text:'Invalid download request'});
});
