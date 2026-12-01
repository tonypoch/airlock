import { isAbsolute, resolve } from 'node:path';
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
  return resolve(sessionCwd, (cwd as string | undefined) ?? '.');
}
export function https(source: string): boolean {
  try { const url = new URL(source); return url.protocol === 'https:' && !!url.hostname; } catch { return false; }
}
export function oci(source: string): boolean {
  return /^(?=.{1,255}$)(?:[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?\/)*(?:[a-z0-9]+(?:[._-][a-z0-9]+)*)(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[a-f0-9]{64})?$/.test(source);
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

export function classify(input: BashInput, sessionCwd: string): Selection {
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
    const executable = name && literal(name);
    const first = args[0] && literal(args[0]);
    const recognized = (executable === 'git' && first === 'clone') || (executable === 'docker' && first === 'pull') || ((executable === 'curl' || executable === 'wget') && first !== '--version' && first !== '--help');
    if (!recognized) continue;
    if (commands.length !== 1 || command.parent?.type !== 'program' || root.namedChildren.filter(n => n.type !== 'comment').length !== 1 || root.children.some(n => n.type === '&' || n.type === ';') || input.pty || input.async || input.notify || input.name || input.ready || command.namedChildren.some(n => n.type === 'variable_assignment' || n.type.includes('redirect'))) return reject();
    const cwd = workingDirectory(input.cwd, sessionCwd);
    const values = args.map(literal);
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
