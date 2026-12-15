# Airlock

[![CI](https://github.com/tonypoch/airlock/actions/workflows/ci.yml/badge.svg)](https://github.com/tonypoch/airlock/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Airlock is an artifact admission control and quarantine plugin for **OMP (Oh-My-Pi)**, **Pi**, **Claude Code**, **Codex CLI**, **OpenCode**, **Antigravity**, and **Hermes Agent**. It adds a dedicated `airlock_download` tool and blocks recognized download commands in each agent's native shell tool. It stages an artifact in isolation, verifies its integrity and security findings, and publishes only the exact inspected bytes. It is not a general network sandbox.

## Quickstart

```sh
# 1. Install dependencies (Linux + Bun required)
bun install

# 2. Provision the offline Trivy vulnerability database used by Airlock
trivy image --download-db-only --cache-dir ~/.cache/airlock/trivy

# 3. (Optional) Copy and customize the starter policy
mkdir -p ~/.config/airlock
cp examples/policy.json ~/.config/airlock/policy.json
```

Then connect Airlock to your coding agent below.

## Supported Agents

| Agent | Interception | `airlock_download` Tool | Interactive Confirmation |
|---|---|---|---|
| **OMP / Pi** | `tool_call` hook (`bash`) | Native extension tool (`src/extension.ts`) | Local TUI overlay (`ctx.mode === 'tui'`); fail-closed otherwise |
| **Claude Code** | `PreToolUse` hook (`Bash`, exit `2`) | MCP stdio server (`src/hosts/mcp-server.ts`) | MCP `elicitation/create` (`approve === true`); fail-closed if unsupported |
| **Codex CLI** | `PreToolUse` hook (`Bash\|shell\|exec_command`, exit `2`) | MCP stdio server (`src/hosts/mcp-server.ts`) | MCP `elicitation/create` (`approve === true`); fail-closed if unsupported |
| **Antigravity** | `PreToolUse` hook (`run_command`, `decision: "deny"`) | MCP stdio server (`src/hosts/mcp-server.ts`) | MCP `elicitation/create` (`approve === true`); fail-closed if unsupported |
| **OpenCode** | `tool.execute.before` (`bash`) | Native plugin tool (`src/hosts/opencode.ts`) | Native `ctx.ask` (single-artifact scope, `always: []`); fail-closed if unavailable |
| **Hermes Agent** | `pre_tool_call` hook (`terminal`, `action: "block"`) | Native plugin tool (`.hermes-plugin/`) or MCP server | Policy-only fail-closed in native plugin; MCP `elicitation/create` if configured via `mcp_servers` |

## Installation

Install dependencies first (Bun is required on all hosts):

```sh
bun install
```

### OMP (Oh-My-Pi)

Discovered via `omp.extensions` in `package.json`:

```sh
# Local development link
omp plugin link /path/to/airlock

# Or install from git / local path
omp plugin install /path/to/airlock

# Single session without installing
omp --extension ./src/extension.ts
```

### Pi

Discovered via `pi.extensions` in `package.json`:

```sh
pi install /path/to/airlock

# Or load directly for a single session
pi -e ./src/extension.ts
```

### Claude Code

Uses `.claude-plugin/plugin.json`, `hooks/hooks.json`, and `.mcp.json`:

```sh
# Load plugin directly from a local checkout
claude --plugin-dir /path/to/airlock
```

### Codex CLI

Uses `.codex-plugin/plugin.json`, `.codex-plugin/mcp-servers.json`, and `.codex/hooks.json`:

- Install/enable the plugin from this repository, or register the MCP server in `~/.codex/config.toml`:
  ```toml
  [mcp_servers.airlock]
  command = "bun"
  args = ["/path/to/airlock/src/hosts/mcp-server.ts"]
  ```
- Register the `PreToolUse` hook in `~/.codex/hooks.json` (or `.codex/hooks.json` in a project) and approve it via `/hooks`:
  ```json
  {
    "hooks": {
      "PreToolUse": [
        {
          "matcher": "Bash",
          "hooks": [
            {
              "type": "command",
              "command": "bun /path/to/airlock/src/hosts/hook-cli.ts --host=codex",
              "timeout": 15
            }
          ]
        }
      ]
    }
  }
  ```

### OpenCode

Uses `.opencode/plugins/airlock.ts` (re-exporting `src/hosts/opencode.ts`):

- Copy or symlink `.opencode/plugins/airlock.ts` into `~/.config/opencode/plugins/` (or point a project's `.opencode/plugins/airlock.ts` at `/path/to/airlock/src/hosts/opencode.ts`).
- OpenCode runs plugins directly on Bun and supplies `@opencode-ai/plugin` at runtime.

### Antigravity

Uses `plugin.json`, `hooks.json`, `mcp_config.json`, and `rules/AGENTS.md` at the repository root:

```sh
# Symlink or copy into Antigravity's global plugins directory
ln -s /path/to/airlock ~/.gemini/config/plugins/airlock
```

### Hermes Agent

Uses `.hermes-plugin/plugin.yaml` and `.hermes-plugin/__init__.py` (stdlib-only Python calling Bun):

```sh
# Install from GitHub or symlink a local checkout
hermes plugins install tonypoch/airlock
# Or manually:
ln -s /path/to/airlock ~/.hermes/plugins/airlock
```

Optionally, you can also connect Hermes to Airlock via `~/.hermes/config.yaml` (`mcp_servers` and/or `hooks.pre_tool_call`):

```yaml
hooks:
  pre_tool_call:
    - matcher: "terminal"
      command: "bun /path/to/airlock/src/hosts/hook-cli.ts --host=hermes"
      timeout: 15
      fail_closed: true

mcp_servers:
  airlock:
    command: "bun"
    args:
      - "/path/to/airlock/src/hosts/mcp-server.ts"
```

## Requirements and startup

Use Linux with glibc, `/proc`, and Bun (the adapters use Bun FFI and Linux no-replace filesystem operations). Install the project's `tree-sitter` and `tree-sitter-bash` dependencies with `bun install`. OMP integration was developed against OMP 19.4.0+ (with named-secret integration targeting OMP 19.4.9+).

Git inspection needs `/usr/bin/git` and `/usr/bin/trivy`. OCI inspection needs `/usr/bin/skopeo`, `/usr/bin/docker`, `/usr/bin/trivy`, and a local Docker Engine reachable via a Unix socket. Remote Docker daemons and ambiguous Docker context/host combinations are unsupported. Trivy runs offline with database updates disabled and uses `~/.cache/airlock/trivy`; provision an appropriate Trivy vulnerability database there beforehand. A missing scanner or database yields `scanner-unavailable` and requires explicit confirmation, not a clean scan. Production uses these fixed executable paths, not fixture-injected dependencies. Binary downloads use Bun's HTTPS fetch, with no redirects, and are limited to 100 MiB.

OCI registry access uses an isolated Skopeo configuration and HOME, with authentication copied from `$XDG_RUNTIME_DIR/containers/auth.json` and the user's `~/.docker/config.json` fallback when present. Airlock selects the first existing containers image policy from `~/.config/containers/policy.json`, then `/etc/containers/policy.json`; `$XDG_CONFIG_HOME` is not consulted for signature policy selection in this version. Only `reject` and `insecureAcceptAnything` requirements in the selected policy's default and Docker scopes are supported; unsupported requirements there fail closed. Restrictions configured only elsewhere are not enforced. Custom registry routing and certificate directories are unsupported and fail closed. The local Docker daemon must be able to reach the staging registry on the host loopback interface; a daemon in a different network namespace may not be able to publish.

### Confirmation and approval gates

- **OMP / Pi:** Configure OMP's independent `tools.approval.airlock_download` setting according to your preferred native tool-approval policy. This gate is separate from Airlock's artifact-specific confirmation and does not change `tools.approval.bash` or replace native Bash approval. Local-only confirmation appears only in the actual TUI (`ctx.mode === 'tui'`), shows sanitized artifact identity, source, destination and local reasons, requires pressing `a` to approve, and expires after 60 seconds; Enter and Escape deny. If the full details do not fit in the terminal, approval is unavailable. Headless, print, JSON, RPC, cancellation, timeout, and dismissal cannot approve an unknown artifact.
- **Claude Code / Codex CLI / Antigravity (MCP):** Interactive confirmation uses MCP `elicitation/create` with a 60-second timeout and requires an explicit `{ action: "accept", content: { approve: true } }` response (empty auto-approve payloads are rejected). If the client does not advertise MCP `elicitation` capability (for example in headless/CI runs or hosts without elicitation), unknown or risky artifacts fail closed while clean policy-trusted artifacts still publish.
- **OpenCode:** Interactive confirmation uses `ctx.ask` scoped to a single artifact with `always: []` so approvals cannot be persisted across future artifacts. Missing `ctx.ask`, rejection, abort, or timeout fails closed. **Important:** ensure `opencode.json` keeps `"permission": { "airlock_download": "ask" }` (do not set `"airlock_download": "allow"` or global `"*": "allow"`), otherwise OpenCode will auto-resolve `ctx.ask` without prompting the user.
- **Hermes Agent:** The native `.hermes-plugin/` tool operates strictly fail-closed for unverified or risky artifacts (requiring them to be trusted in `~/.config/airlock/policy.json`) because Hermes plugins run across non-TUI gateways without a standardized mid-tool confirmation prompt. When connected via `mcp_servers`, MCP `elicitation/create` is used whenever advertised by the client (and fails closed otherwise).
- Across all hosts, a clean policy-trusted artifact may publish without additional confirmation, and integrity failures always block publication.

## Policy

Optional policy is `$XDG_CONFIG_HOME/airlock/policy.json`, or `~/.config/airlock/policy.json` when `XDG_CONFIG_HOME` is unset or not absolute. A missing file means no trusted origins or binary pins and reputation disabled; an invalid file fails admission. Example (replace example values with verified ones):

```json
{
  "trustedGitOrigins": ["https://git.example.com"],
  "trustedRegistries": ["registry.example.com"],
  "binaries": {
    "https://downloads.example.com/tool": {
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "private": true
    }
  },
  "reputation": {"enabled": false, "privateOrigins": ["https://downloads.example.com"]}
}
```

Git origins are exact HTTPS origins; registry entries are registry hosts including any port. Binary keys are exact HTTPS URLs. A binary may specify a lowercase SHA-256 pin, or both `publicKeyPem` (an Ed25519 public key in PEM form) and `signatureUrl` (HTTPS URL for the raw 64-byte signature), or both mechanisms. A hash or signature mismatch blocks publication; incomplete signature configuration also blocks. An unpinned binary requires confirmation. `private: true` and exact `reputation.privateOrigins` prevent reputation requests and credential-vault access for matching binaries/origins. Never place private keys in the policy. Trusting an origin is not a vulnerability or integrity guarantee.

### VirusTotal credentials

VirusTotal is opt-in and receives only a binary's SHA-256 through a GET lookup, never its contents. To use an OMP named secret, run `omp secrets add virustotal`, then set the policy's reputation section to:

```json
{"enabled": true, "secretName": "virustotal", "privateOrigins": []}
```

Named-secret integration targets OMP 19.4.9+. The extension uses OMP's `UserSecretStore` and the active profile's `agent.db`; it does not copy the key into environment variables or another file. Only sealed records are accepted. OMP can store named secrets in plaintext when the OS vault is unavailable, but Airlock refuses those records. A short SQLite writer lock prevents rotation between checking the record's sealed state and reading it through OMP; no record is modified. The sealed-state check depends on OMP's `user_secrets` schema; incompatible versions require confirmation rather than silently bypassing reputation.

Without `secretName`, process-environment configuration via `AIRLOCK_VT_API_KEY` is supported across all hosts (OMP, Pi, Claude Code, Codex CLI, OpenCode, Antigravity, and Hermes Agent). An explicit `secretName` never falls back to that variable. Missing, plaintext, corrupt or inaccessible secrets and an unavailable VirusTotal service yield `reputation-unavailable` and require explicit confirmation; an unknown hash also requires confirmation, and a malicious result blocks admission. Secret lookup happens only for public binary requests with reputation enabled.

## Tool requests

Call `airlock_download` with structured arguments, for example:

```json
{"kind":"git","source":"https://git.example.com/team/project.git","destination":"project"}
{"kind":"binary","source":"https://downloads.example.com/tool","destination":"tool"}
{"kind":"oci","source":"registry.example.com/team/image:tag","platform":"linux/amd64"}
```

`cwd` is optional and must resolve to an existing directory relative to the session (for MCP hosts without `roots/list`, pass an explicit absolute workspace `cwd`; Airlock refuses to write into its own plugin installation directory). Git's destination is optional; binary destination is required; OCI has no destination parameter. Destinations for Git and binary publication must remain strictly inside `cwd` (path traversal, symlink escapes, and Airlock/container configuration directories are rejected) and must not already exist. OCI accepts an optional platform (`os/architecture[/variant]`) and tagged image references optionally pinned by `@sha256:<digest>`; digest-only references are unsupported.

The shell hook recognizes direct `git clone HTTPS_URL [DEST]`, `docker pull [--platform PLATFORM] IMAGE`, `curl -o DEST HTTPS_URL`, and `wget -O DEST HTTPS_URL` forms and blocks them with guidance to use `airlock_download`. Other detected clone/pull/download forms, compound shell commands containing them, dynamic arguments, and unsupported options fail closed. Explicit `curl -q --head URL` and `wget --no-config --spider --max-redirect=0 URL` metadata probes are exceptions. Parser failure also blocks shell execution. Ordinary non-download shell commands retain native behavior and approval policy.

This lexical hook does not intercept every possible downloader, arbitrary scripts, alternate executables, other tools, or indirect network activity; use OS/container network controls for enforcement against untrusted code. Scanner findings and untrusted provenance are not proof that an artifact is safe. OCI staging resolves and verifies descriptors before publishing the chosen image to the local daemon.

## Audit and diagnostics

Admission outcomes are appended as JSON lines to `$XDG_STATE_HOME/airlock/audit.jsonl`, or `~/.local/state/airlock/audit.jsonl` by default, with restricted directory/file permissions. Audit write failures do not override the admission result. Results expose sanitized source, artifact ID, destination, status and local reason codes, not scanner reports or command stderr. If a download fails, check policy syntax, local executable paths, the offline Trivy cache, TLS, destination permissions and Docker socket access. `scanner-unavailable`, `inspection-unavailable`, and reputation/signature availability reasons require an informed confirmation decision; `integrity-mismatch` is a hard block. An `admission-error` does not publish an artifact.

## Security and License

- See [SECURITY.md](SECURITY.md) for the security model, scope, and private vulnerability reporting instructions.
- Licensed under the [MIT License](LICENSE).
