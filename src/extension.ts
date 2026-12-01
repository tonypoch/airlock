import { classify, https, oci, platform, workingDirectory, type BashInput, type Download } from './classify';
import { admit, displayText, safeCode, sanitizeSource, type Adapter } from './admission';
import { loadPolicy } from './config';
import { audit } from './audit';
import { gitAdapter } from './git';
import { binaryAdapter } from './binary';
import { ociAdapter } from './oci';

export type Artifact = {id:string; source:string; destination:string; kind:Download['kind']};
export type Confirm = (artifact:Artifact, reasons:readonly string[], signal:AbortSignal) => Promise<boolean>;
export type Outcome = {status:'published'|'denied'|'blocked'|'error'; reasons:readonly string[]; artifact?:Artifact};
export type ExecuteDownload = (request:Download, call:{id:string; signal?:AbortSignal; confirm:Confirm}) => Promise<Outcome>;

type Dialog = {render(width:number):string[]; handleInput(data:string):void; invalidate():void; dispose():void};
type Context = {cwd:string; mode?:string; hasUI?:boolean; ui?: {custom<T>(factory:(tui:{terminal?:{rows:number}}, theme:unknown, keybindings:unknown, done:(result:T)=>void)=>Dialog, options?:unknown):Promise<T>}};
type Input = {kind?:unknown; source?:unknown; cwd?:unknown; destination?:unknown; platform?:unknown};
type StringSchema = {optional():unknown};
type Builder = {object(properties:Record<string, unknown>):unknown; string():StringSchema};
type API = {zod:Builder; on(event:'tool_call', handler:(event:{toolName:string; input:unknown}, context:Context) => unknown):void; registerTool(tool:{name:string; label:string; description:string; parameters:unknown; approval:'exec'; execute(id:string, input:Input, signal:AbortSignal | undefined, update:unknown, ctx:Context):Promise<unknown>}):void};

function request(input:Input, sessionCwd:string): Download | undefined {
  if (!input || typeof input !== 'object' || Object.keys(input).some(k => !['kind','source','cwd','destination','platform'].includes(k))) return;
  const cwd = workingDirectory(input.cwd, sessionCwd);
  if (!cwd || typeof input.source !== 'string' || (input.destination !== undefined && (typeof input.destination !== 'string' || !input.destination || input.destination.startsWith('-') || input.destination.includes('\0')))) return;
  if (input.kind === 'git' && input.platform === undefined && https(input.source)) return {kind:'git', source:input.source, cwd, ...(input.destination !== undefined ? {destination:input.destination as string} : {})};
  if (input.kind === 'binary' && input.platform === undefined && typeof input.destination === 'string' && https(input.source)) return {kind:'binary', source:input.source, cwd, destination:input.destination};
  if (input.kind === 'oci' && input.destination === undefined && oci(input.source) && (input.platform === undefined || (typeof input.platform === 'string' && platform(input.platform)))) return {kind:'oci', source:input.source, cwd, ...(input.platform !== undefined ? {platform:input.platform as string} : {})};
}

const safeText = (value:string) => value.replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '').slice(0, 512);
function displayArtifact(artifact:Artifact):Artifact {
  return {id:displayText(artifact.id), kind:artifact.kind, source:displayText(sanitizeSource(artifact.source)), destination:displayText(artifact.destination)};
}

export default function prescan(pi:API):void {
  registerPrescan(pi, async (download, call) => {
    try {
      const policy = await loadPolicy();
      const adapters:Record<Download['kind'], Adapter> = {
        git:gitAdapter(policy),
        binary:binaryAdapter(policy, {fetch:globalThis.fetch, vtApiKey:process.env.OMP_PRESCAN_VT_API_KEY}),
        oci:ociAdapter(policy),
      };
      return await admit(adapters[download.kind], download, call, audit);
    } catch {
      const outcome:Outcome = {status:'error', reasons:['admission-error']};
      try { await audit({callId:safeText(call.id), kind:download.kind, outcome}); } catch {}
      return outcome;
    }
  });
}

export function registerPrescan(pi:API, execute:ExecuteDownload):void {
  pi.on('tool_call', (event, ctx) => {
    if (event.toolName !== 'bash') return;
    const result = classify(event.input as BashInput, ctx.cwd);
    if (result.tag === 'native') return;
    return {block:true, reason:result.tag === 'download' ? 'Download blocked; call prescan_download with structured arguments.' : result.reason};
  });
  const t = pi.zod;
  pi.registerTool({name:'prescan_download', label:'Prescan download', description:'Inspect and admit a Git, OCI, or binary artifact before publication.', approval:'exec',
    parameters:t.object({kind:t.string(), source:t.string(), cwd:t.string().optional(), destination:t.string().optional(), platform:t.string().optional()}),
    async execute(id, input, signal, _update, ctx) {
      const download = request(input, ctx.cwd);
      if (!download) throw new Error('Invalid download request');
      const confirm:Confirm = async (artifact, reasons, confirmationSignal) => {
        if (confirmationSignal.aborted || ctx.mode !== 'tui' || !ctx.hasUI || !ctx.ui) return false;
        const safe = displayArtifact(artifact);
        const lines = ['Approve artifact?', `ID: ${safe.id}`, `Kind: ${safe.kind}`, `Source: ${safe.source}`, `Destination: ${safe.destination}`, `Reasons: ${reasons.map(safeCode).join(', ')}`, 'Press a to approve; Enter or Escape denies.'].map(line => line.replace(/[^\x20-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`));
        try {
          return await ctx.ui.custom<boolean>((tui, _theme, _keys, done) => {
            let visible = false;
            const abort = () => {clearTimeout(timer); confirmationSignal.removeEventListener('abort', abort); done(false);};
            const timer = setTimeout(abort, 60_000);
            confirmationSignal.addEventListener('abort', abort, {once:true});
            if (confirmationSignal.aborted) abort();
            return {
              render(width) {
                const columns = Math.max(1, width - 1);
                const wrapped = lines.flatMap(line => {
                  const chunks:string[] = [];
                  for (let i = 0; i < line.length; i += columns) chunks.push(line.slice(i, i + columns));
                  return chunks.length ? chunks : [''];
                });
                const rows = tui.terminal?.rows ?? process.stdout.rows;
                visible = Number.isFinite(rows) && wrapped.length <= rows - 10;
                return visible ? wrapped : ['Artifact details do not fit the terminal; approval unavailable. Press Enter to deny.'].flatMap(line => {
                  const chunks:string[] = [];
                  for (let i = 0; i < line.length; i += columns) chunks.push(line.slice(i, i + columns));
                  return chunks;
                });
              },
              handleInput(data) {
                if (data === 'a' && visible) done(!confirmationSignal.aborted);
                else if (data === '\r' || data === '\n' || data === '\x1b' || data === '\x03') done(false);
              },
              invalidate() {},
              dispose() { clearTimeout(timer); confirmationSignal.removeEventListener('abort', abort); },
            };
          }, {blocked:{kind:'permission', message:'Approve artifact?'}}) === true && !confirmationSignal.aborted;
        } catch { return false; }
      };
      const outcome = await execute(download, {id, signal, confirm});
      const status = outcome.status === 'published' || outcome.status === 'denied' || outcome.status === 'blocked' ? outcome.status : 'error';
      const artifact = outcome.artifact ? displayArtifact(outcome.artifact) : undefined;
      const reasons = outcome.reasons.map(safeCode);
      const text = [`Artifact admission: ${status}`, ...(artifact ? [`ID: ${artifact.id}`, `Kind: ${artifact.kind}`, `Source: ${artifact.source}`, `Destination: ${artifact.destination}`] : []), `Reasons: ${reasons.join(', ') || 'none'}`].join('\n');
      return {content:[{type:'text', text}], details:{status, reasons, ...(artifact ? {artifact} : {})}, isError:status !== 'published'};
    },
  });
}
