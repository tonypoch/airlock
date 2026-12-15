// Optional host-supplied modules resolved at runtime inside OMP or OpenCode.
declare module '@oh-my-pi/pi-utils' {
  export function getAgentDir(): string;
  export function getAgentDbPath(agentDir: string): string;
}

declare module '@oh-my-pi/pi-coding-agent/secrets' {
  export class UserSecretStore {
    readonly encrypted: boolean;
    static open(agentDir: string): Promise<UserSecretStore>;
    get(name: string): string | undefined;
    close(): void;
  }
}

declare module '@oh-my-pi/pi-ai' {
  export class AssistantMessageEventStream {
    push(event: unknown): void;
  }
}

declare module '@opencode-ai/plugin' {
  export const tool: unknown;
}
