import { isAbsolute, resolve } from 'node:path';
import { statSync } from 'node:fs';
import type Parser from 'tree-sitter';

export type BashInput = { command: string; cwd?: string; timeout?: number; pty?: boolean; async?: boolean; notify?: string; name?: string; ready?: unknown };
export type Download = {kind:'git'; source:string; cwd:string; destination?:string} | {kind:'oci'; source:string; cwd:string; platform?:string} | {kind:'binary'; source:string; cwd:string; destination:string};
export type Selection = {tag:'native'} | {tag:'reject'; reason:string} | {tag:'download'; request:Download};

let parser: Parser | undefined;
try {
  const treeModule = require('tree-sitter');
  const bashModule = require('tree-sitter-bash');
  const TreeSitter = (treeModule.default ?? treeModule) as typeof Parser;
  parser = new TreeSitter();
  parser.setLanguage(bashModule.default ?? bashModule);
} catch { /* Fail closed in classify when the parser cannot load. */ }

const reject = (): Selection => ({tag:'reject', reason:'Unsupported or unsafe download command'});
export function workingDirectory(cwd: unknown, sessionCwd: string): string | undefined {
  if (!isAbsolute(sessionCwd) || sessionCwd.includes('\0') || (cwd !== undefined && (typeof cwd !== 'string' || !cwd || cwd.includes('\0')))) return;
  const path = resolve(sessionCwd, (cwd as string | undefined) ?? '.');
  try { return statSync(path).isDirectory() ? path : undefined; } catch { return; }
}
function webUrl(source: string, allowHttp: boolean): boolean {
  if (!/^https?:\/\/[^/?#]+/i.test(source) || /[\s\\\x00-\x1f\x7f]/.test(source) || /%(?![0-9a-f]{2})/i.test(source)) return false;
  try { const url = new URL(source); return (url.protocol === 'https:' || (allowHttp && url.protocol === 'http:')) && !!url.hostname; } catch { return false; }
}
export function https(source: string): boolean {
  return webUrl(source, false);
}
export function oci(source: string): boolean {
  const pieces = source.split('@');
  if (pieces.length > 2 || (pieces[1] !== undefined && !/^sha256:[a-f0-9]{64}$/.test(pieces[1]))) return false;
  const parts = pieces[0].split('/');
  if (parts.length > 1 && (parts[0] === 'localhost' || /[.:]/.test(parts[0]) || parts[0].startsWith('['))) {
    const registry = parts.shift()!;
    if (!/^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)(?::[0-9]+)?$/.test(registry)) return false;
  }
  const last = parts.pop();
  if (!last) return false;
  const match = /^([^:]+)(?::([A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?$/.exec(last);
  if (!match || (pieces[1] !== undefined && !match[2])) return false;
  parts.push(match[1]);
  return parts.join('/').length <= 255 && parts.every(part => /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/.test(part));
}
export function platform(value: string): boolean { return /^[a-z0-9]+\/[a-z0-9_]+(?:\/[a-z0-9_]+)?$/.test(value); }

function literal(node: Parser.SyntaxNode): string | undefined {
  if (node.type === 'command_name' || node.type === 'concatenation') {
    const parts = node.namedChildren.map(literal);
    return parts.every(part => part !== undefined) ? parts.join('') : undefined;
  }
  if (node.type === 'raw_string') return node.text.slice(1, -1);
  if (node.type === 'string') {
    if (node.namedChildren.some(child => child.type !== 'string_content')) return;
    return node.text.slice(1,-1).replace(/\\([\\"$`\n])/g, (_, c: string) => c === '\n' ? '' : c);
  }
  if (node.type === 'word' || node.type === 'number') {
    if (/[?*\[\]{}~]/.test(node.text)) return;
    return node.text.replace(/\\(.)/gs, '$1');
  }
  return;
}

const baseName = (exe: string | undefined): string | undefined => exe === undefined ? undefined : (exe.includes('/') ? exe.split('/').pop() : exe);
const wrappers = new Set(['command', 'env', 'exec', 'nohup', 'nice', 'timeout', 'sudo']);
function unwrapCommand(executable: string | undefined, args: (string | undefined)[], rawArgs: Parser.SyntaxNode[]): { executable: string | undefined; args: (string | undefined)[]; wrapped: boolean; splitStrings: string[]; splitReject: boolean } {
  let current = executable;
  let currentArgs = args;
  let currentNodes: (Parser.SyntaxNode | undefined)[] = rawArgs;
  let wrapped = false;
  const splitStrings: string[] = [];
  let splitReject = false;
  for (let depth = 0; depth < 8 && current; depth++) {
    const base = baseName(current);
    if (!base || !wrappers.has(base)) break;
    let i = 0;
    if (base === 'command') {
      while (i < currentArgs.length && currentArgs[i]?.startsWith('-') && currentArgs[i] !== '--') {
        if (currentArgs[i] === '-v' || currentArgs[i] === '-V') return {executable:current, args:currentArgs, wrapped, splitStrings, splitReject};
        i++;
      }
      if (currentArgs[i] === '--') i++;
    } else if (base === 'env') {
      while (i < currentArgs.length) {
        const a = currentArgs[i];
        const rawText = currentNodes[i]?.text ?? '';
        if (a === undefined) {
          if (/^(?:-S|--split-string(?:=|$))/.test(rawText)) {
            splitReject = true;
            return {executable:undefined, args:[], wrapped:true, splitStrings, splitReject};
          }
          if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(rawText)) { i++; continue; }
          return {executable:undefined, args:[], wrapped:true, splitStrings, splitReject};
        }
        if (a === '--') { i++; break; }
        if (a === '-S' || a === '--split-string') {
          const next = currentArgs[i + 1];
          if (next === undefined) splitReject = true;
          else splitStrings.push(next);
          i += 2;
          continue;
        }
        if (a.startsWith('--split-string=')) {
          splitStrings.push(a.slice('--split-string='.length));
          i++;
          continue;
        }
        if (/^-S.+/.test(a)) {
          splitStrings.push(a.slice(2));
          i++;
          continue;
        }
        if (a === '-u' || a === '--unset' || a === '-C' || a === '--chdir') { i += 2; continue; }
        if (a.startsWith('-')) { i++; continue; }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) { i++; continue; }
        break;
      }
    } else if (base === 'exec') {
      while (i < currentArgs.length) {
        const a = currentArgs[i];
        if (a === '--') { i++; break; }
        if (a === '-a') { i += 2; continue; }
        if (a?.startsWith('-')) { i++; continue; }
        break;
      }
    } else if (base === 'nohup') {
      if (currentArgs[i] === '--') i++;
    } else if (base === 'nice') {
      while (i < currentArgs.length) {
        const a = currentArgs[i];
        if (a === '--') { i++; break; }
        if (a === '-n' || a === '--adjustment') { i += 2; continue; }
        if (a?.startsWith('-')) { i++; continue; }
        break;
      }
    } else if (base === 'timeout') {
      while (i < currentArgs.length) {
        const a = currentArgs[i];
        if (a === '--') { i++; break; }
        if (a === '-k' || a === '--kill-after' || a === '-s' || a === '--signal') { i += 2; continue; }
        if (a?.startsWith('-')) { i++; continue; }
        break;
      }
      if (i < currentArgs.length) i++;
    } else if (base === 'sudo') {
      while (i < currentArgs.length) {
        const a = currentArgs[i];
        if (a === '--') { i++; break; }
        if (a === '-u' || a === '-g' || a === '-C' || a === '-D' || a === '-h' || a === '-p' || a === '-R' || a === '-r' || a === '-t' || a === '-T' || a === '-U') { i += 2; continue; }
        if (a?.startsWith('-')) { i++; continue; }
        if (a && /^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) { i++; continue; }
        break;
      }
    }
    if (i >= currentArgs.length) break;
    current = currentArgs[i];
    currentArgs = currentArgs.slice(i + 1);
    currentNodes = currentNodes.slice(i + 1);
    wrapped = true;
  }
  return {executable:current, args:currentArgs, wrapped, splitStrings, splitReject};
}

const gitValueOptions = ['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--exec-path'];
const dockerValueOptions = ['-H', '--host', '-c', '--context', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey'];
const gitFlagOptions = ['--bare', '--no-pager', '--paginate', '-p', '-P', '--no-advice', '--no-replace-objects', '--no-optional-locks', '--no-lazy-fetch', '--literal-pathspecs', '--glob-pathspecs', '--noglob-pathspecs', '--icase-pathspecs'];
const dockerFlagOptions = ['-D', '--debug', '--tls', '--tlsverify', '--disable-content-trust', '--version', '-v', '--help'];
function subcommand(executable: string | undefined, args: (string | undefined)[]): { name: string; next: string | undefined } | undefined {
  const values = executable === 'git' ? gitValueOptions : dockerValueOptions;
  const flags = executable === 'git' ? gitFlagOptions : dockerFlagOptions;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === undefined) return;
    if (values.includes(arg)) { i++; continue; }
    if (flags.includes(arg)) continue;
    const equal = arg.indexOf('=');
    if (equal > 0 && values.includes(arg.slice(0, equal))) continue;
    if (executable === 'docker' && equal > 0 && flags.includes(arg.slice(0, equal))) continue;
    if (executable === 'git' && /^-[Cc].+/.test(arg)) continue;
    if (executable === 'docker' && /^-[Hcl].+/.test(arg)) continue;
    return {name:arg, next:args[i + 1]};
  }
}

export function classify(input: BashInput, sessionCwd: string, depth: number = 0): Selection {
  if (depth > 4) return reject();
  if (!parser) return {tag:'reject', reason:'Bash parser unavailable'};
  let root: Parser.SyntaxNode;
  try { root = parser.parse(input.command).rootNode; } catch { return {tag:'reject', reason:'Bash parser unavailable'}; }
  if (root.hasError) return {tag:'reject', reason:'Bash command could not be parsed'};
  const commands: Parser.SyntaxNode[] = [];
  const visit = (node: Parser.SyntaxNode) => { if (node.type === 'command') commands.push(node); for (const child of node.namedChildren) visit(child); };
  visit(root);
  for (const command of commands) {
    const name = command.childForFieldName('name');
    const args = command.childrenForFieldName('argument');
    const rawExecutable = name ? literal(name) : undefined;
    const rawValues = args.map(literal);
    const unwrapped = unwrapCommand(rawExecutable, rawValues, args);
    if (unwrapped.splitReject) return reject();
    for (const splitCmd of unwrapped.splitStrings) {
      if (classify({command:splitCmd}, sessionCwd, depth + 1).tag !== 'native') return reject();
    }
    const pathQualified = !!unwrapped.executable && unwrapped.executable.includes('/');
    const executable = baseName(unwrapped.executable);
    const values = unwrapped.args;
    const first = values[0];
    const sub = executable === 'git' || executable === 'docker' ? subcommand(executable, values) : undefined;
    const recognized = (executable === 'git' && sub?.name === 'clone')
      || (executable === 'docker' && (sub?.name === 'pull' || (sub?.name === 'image' && sub.next === 'pull')))
      || ((executable === 'curl' || executable === 'wget') && first !== '--version' && first !== '--help');
    if (!recognized) continue;
    if (unwrapped.wrapped || pathQualified) return reject();
    const standalone = commands.length === 1 && command.parent?.type === 'program' && root.namedChildren.filter(n => n.type !== 'comment').length === 1 && !root.children.some(n => n.type === '&' || n.type === ';') && !command.namedChildren.some(n => n.type === 'variable_assignment' || n.type.includes('redirect'));
    if (standalone && executable === 'curl' && values.length === 3 && (first === '-q' || first === '--disable') && (values[1] === '--head' || values[1] === '-I') && values[2] !== undefined && !/[\[\]{}]/.test(values[2]) && webUrl(values[2], true)) continue;
    if (standalone && executable === 'wget' && values.length === 4 && first === '--no-config' && ((values[1] === '--spider' && values[2] === '--max-redirect=0') || (values[1] === '--max-redirect=0' && values[2] === '--spider')) && values[3] !== undefined && webUrl(values[3], true)) continue;
    if (!standalone || input.pty || input.async || input.notify || input.name || input.ready) return reject();
    const cwd = workingDirectory(input.cwd, sessionCwd);
    if (!cwd || values.some(v => v === undefined)) return reject();
    const a = values as string[];
    if (executable === 'git' && (a.length === 2 || a.length === 3) && https(a[1]) && (a.length === 2 || (!!a[2] && !a[2].startsWith('-')))) return {tag:'download', request:{kind:'git', source:a[1], cwd, ...(a[2] ? {destination:a[2]} : {})}};
    if (executable === 'docker') {
      const p = a.length === 4 && a[1] === '--platform' ? a[2] : undefined;
      const source = p ? a[3] : a[1];
      if ((a.length === 2 || (p && platform(p))) && source && oci(source)) return {tag:'download', request:{kind:'oci', source, cwd, ...(p ? {platform:p} : {})}};
    }
    if ((executable === 'curl' || executable === 'wget') && a.length === 3 && (executable === 'curl' ? a[0] === '-o' || a[0] === '--output' : a[0] === '-O' || a[0] === '--output-document') && !!a[1] && !a[1].startsWith('-') && https(a[2])) return {tag:'download', request:{kind:'binary', source:a[2], cwd, destination:a[1]}};
    return reject();
  }
  return {tag:'native'};
}
