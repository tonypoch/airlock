import { classify, type BashInput } from '../classify';
import { safeCode } from '../admission';
import {
  DOWNLOAD_BLOCK_REASON,
  TOOL_DESCRIPTION,
  TOOL_NAME,
  defaultExecuteDownload,
  displayArtifact,
  formatConfirmationLines,
  formatOutcome,
  parseDownloadRequest,
  type Confirm,
  type DownloadInput,
  type ExecuteDownload,
} from '../runtime';

type StringSchema = {optional():StringSchema; describe(description:string):StringSchema};
export type OpenCodeToolFactory = (<T>(definition:T) => T) & {
  schema:{string():StringSchema};
};

type AskInput = {
  permission:string;
  patterns:string[];
  always:string[];
  metadata:Record<string, unknown>;
};

export type OpenCodeToolContext = {
  sessionID:string;
  messageID:string;
  agent:string;
  callID?:string;
  directory?:string;
  worktree?:string;
  abort?:AbortSignal;
  ask?(input:AskInput):Promise<void>;
};

export type OpenCodePluginInput = {
  directory?:string;
  worktree?:string;
};

async function loadHostToolFactory():Promise<OpenCodeToolFactory> {
  // Host-only module supplied by OpenCode's plugin runtime, not bundled as a
  // standalone dependency.
  const mod = await import('@opencode-ai/plugin');
  return mod.tool as OpenCodeToolFactory;
}

export async function createOpenCodePlugin(
  pluginInput:OpenCodePluginInput,
  options?:{execute?:ExecuteDownload; toolFactory?:OpenCodeToolFactory; confirmTimeoutMs?:number},
) {
  const execute = options?.execute ?? defaultExecuteDownload;
  const tool = options?.toolFactory ?? await loadHostToolFactory();
  const confirmTimeoutMs = options?.confirmTimeoutMs ?? 60_000;
  const baseDirectory = pluginInput.worktree ?? pluginInput.directory ?? process.cwd();
  let confirmationTail:Promise<void> = Promise.resolve();

  const airlockTool = tool({
    description:TOOL_DESCRIPTION,
    args:{
      kind:tool.schema.string().describe('Artifact kind: git, oci, or binary.'),
      source:tool.schema.string().describe('HTTPS URL for git/binary or OCI image reference.'),
      cwd:tool.schema.string().optional().describe('Optional working directory relative to the session.'),
      destination:tool.schema.string().optional().describe('Destination path (required for binary, optional for git, omitted for oci).'),
      platform:tool.schema.string().optional().describe('Optional OCI platform (os/arch[/variant]).'),
    },
    async execute(args:DownloadInput, ctx:OpenCodeToolContext):Promise<string> {
      const sessionCwd = ctx.worktree ?? ctx.directory ?? baseDirectory;
      const download = parseDownloadRequest(args, sessionCwd);
      if (!download) throw new Error('Invalid download request');

      const confirm:Confirm = async (artifact, reasons, confirmationSignal) => {
        if (confirmationSignal.aborted || typeof ctx.ask !== 'function') return false;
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
          const safe = displayArtifact(artifact);
          const safeReasons = reasons.map(safeCode);
          const message = formatConfirmationLines(artifact, reasons).join('\n');
          const pattern = `${safe.kind}:${safe.id}:${safe.destination}`;
          const timeout = Promise.withResolvers<boolean>();
          const timer = setTimeout(() => timeout.resolve(false), Math.min(confirmTimeoutMs, 60_000));
          const aborted = Promise.withResolvers<boolean>();
          const onInnerAbort = () => aborted.resolve(false);
          confirmationSignal.addEventListener('abort', onInnerAbort, {once:true});
          if (confirmationSignal.aborted) onInnerAbort();
          try {
            const prompt = Promise.resolve()
              .then(() => ctx.ask!({
                permission:TOOL_NAME,
                patterns:[pattern],
                always:[],
                metadata:{
                  id:safe.id,
                  kind:safe.kind,
                  source:safe.source,
                  destination:safe.destination,
                  reasons:safeReasons,
                  message,
                },
              }))
              .then(() => true, () => false);
            return (await Promise.race([prompt, timeout.promise, aborted.promise])) === true && !confirmationSignal.aborted;
          } finally {
            clearTimeout(timer);
            confirmationSignal.removeEventListener('abort', onInnerAbort);
          }
        } catch {
          return false;
        } finally {
          confirmationSignal.removeEventListener('abort', onAbort);
          slot.resolve();
        }
      };

      const callId = ctx.callID ?? `${ctx.sessionID}:${ctx.messageID}`;
      const outcome = await execute(download, {id:callId, signal:ctx.abort, confirm});
      const formatted = formatOutcome(outcome);
      if (formatted.isError) throw new Error(formatted.text);
      return formatted.text;
    },
  });

  return {
    'tool.execute.before':async (input:{tool?:string}, output:{args?:Record<string, unknown>}) => {
      if (input?.tool?.toLowerCase() !== 'bash') return;
      const args = output?.args;
      const command = args?.command;
      if (typeof command !== 'string') throw new Error('Unsupported or unsafe download command');
      const cwd = typeof args?.workdir === 'string' ? args.workdir : (typeof args?.cwd === 'string' ? args.cwd : undefined);
      const bashInput:BashInput = {
        command,
        ...(cwd !== undefined ? {cwd} : {}),
      };
      const result = classify(bashInput, baseDirectory);
      if (result.tag === 'native') return;
      throw new Error(result.tag === 'download' ? DOWNLOAD_BLOCK_REASON : result.reason);
    },
    tool:{
      [TOOL_NAME]:airlockTool,
    },
  };
}

export const AirlockPlugin = async (input:OpenCodePluginInput) => createOpenCodePlugin(input);
export default AirlockPlugin;
