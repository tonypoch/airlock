import { classify, type BashInput } from './classify';
import {
  DOWNLOAD_BLOCK_REASON,
  TOOL_DESCRIPTION,
  TOOL_JSON_SCHEMA,
  TOOL_LABEL,
  TOOL_NAME,
  defaultExecuteDownload,
  formatConfirmationLines,
  formatOutcome,
  parseDownloadRequest,
  type Artifact,
  type Confirm,
  type DownloadInput,
  type ExecuteDownload,
  type Outcome,
} from './runtime';

export type { Artifact, Confirm, ExecuteDownload, Outcome } from './runtime';

type Dialog = {render(width:number):string[]; handleInput(data:string):void; invalidate():void; dispose():void};
type OverlayHandle = {isFocused?():boolean; getBounds?():{width:number; height:number}|undefined};
type Context = {cwd:string; mode?:string; hasUI?:boolean; ui?: {custom<T>(factory:(tui:{terminal?:{rows:number}}, theme:unknown, keybindings:unknown, done:(result:T)=>void)=>Dialog, options?:unknown):Promise<T>}};
type StringSchema = {optional():unknown};
type Builder = {object(properties:Record<string, unknown>):unknown; string():StringSchema};
type API = {zod?:Builder; on(event:'tool_call', handler:(event:{toolName:string; input:unknown}, context:Context) => unknown):void; registerTool(tool:{name:string; label:string; description:string; parameters:unknown; approval:'exec'; execute(id:string, input:DownloadInput, signal:AbortSignal | undefined, update:unknown, ctx:Context):Promise<unknown>}):void};

export default function airlock(pi:API):void {
  registerAirlock(pi, defaultExecuteDownload);
}

export function registerAirlock(pi:API, execute:ExecuteDownload):void {
  let confirmationTail:Promise<void> = Promise.resolve();
  pi.on('tool_call', (event, ctx) => {
    if (event.toolName !== 'bash') return;
    const result = classify(event.input as BashInput, ctx.cwd);
    if (result.tag === 'native') return;
    return {block:true, reason:result.tag === 'download' ? DOWNLOAD_BLOCK_REASON : result.reason};
  });
  const t = pi.zod;
  const parameters = t
    ? t.object({kind:t.string(), source:t.string(), cwd:t.string().optional(), destination:t.string().optional(), platform:t.string().optional()})
    : TOOL_JSON_SCHEMA;
  pi.registerTool({
    name:TOOL_NAME,
    label:TOOL_LABEL,
    description:TOOL_DESCRIPTION,
    approval:'exec',
    parameters,
    async execute(id, input, signal, _update, ctx) {
      const download = parseDownloadRequest(input, ctx.cwd);
      if (!download) throw new Error('Invalid download request');
      const confirm:Confirm = async (artifact, reasons, confirmationSignal) => {
        if (confirmationSignal.aborted || ctx.mode !== 'tui' || !ctx.hasUI || !ctx.ui) return false;
        const previous = confirmationTail;
        const slot = Promise.withResolvers<void>();
        confirmationTail = previous.then(() => slot.promise);
        const cancelled = Promise.withResolvers<void>();
        const onAbort = () => cancelled.resolve();
        confirmationSignal.addEventListener('abort', onAbort, {once:true});
        try {
          if (confirmationSignal.aborted) return false;
          await Promise.race([previous, cancelled.promise]);
          if (confirmationSignal.aborted) return false;
          const lines = [...formatConfirmationLines(artifact, reasons), 'Press a to approve; Enter or Escape denies.'];
          let handle:OverlayHandle | undefined;
          return await ctx.ui.custom<boolean>((_tui, _theme, _keys, done) => {
            let requiredHeight = Infinity, requiredWidth = Infinity, renderedRows = 0, renderedColumns = 0, settled = false;
            const finish = (approved:boolean) => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              confirmationSignal.removeEventListener('abort', abort);
              done(approved);
            };
            const abort = () => finish(false);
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
                requiredHeight = wrapped.length;
                requiredWidth = width;
                renderedRows = process.stdout.rows;
                renderedColumns = process.stdout.columns;
                return wrapped;
              },
              handleInput(data) {
                const bounds = handle?.getBounds?.() ?? (handle && renderedColumns === requiredWidth && process.stdout.columns === renderedColumns && process.stdout.rows === renderedRows && renderedRows > 0 ? {width:renderedColumns, height:renderedRows} : undefined);
                if (data === 'a' && (handle?.isFocused?.() ?? !!handle) && bounds && bounds.width >= requiredWidth && bounds.height >= requiredHeight) finish(!confirmationSignal.aborted);
                else if (data === '\r' || data === '\n' || data === '\x1b' || data === '\x03') finish(false);
              },
              invalidate() { requiredHeight = Infinity; requiredWidth = Infinity; },
              dispose() { finish(false); },
            };
          }, {overlay:true, overlayOptions:{width:'100%', maxHeight:'100%', anchor:'top-left', margin:0}, onHandle:(value:OverlayHandle) => {handle = value;}, blocked:{kind:'permission', message:'Approve artifact?'}}) === true && !confirmationSignal.aborted;
        } catch { return false; }
        finally {confirmationSignal.removeEventListener('abort', onAbort); slot.resolve();}
      };
      const outcome = await execute(download, {id, signal, confirm});
      const formatted = formatOutcome(outcome);
      return {content:[{type:'text', text:formatted.text}], details:formatted.details, isError:formatted.isError};
    },
  });
}
