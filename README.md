# Airlock

Airlock is an artifact admission control and quarantine plugin for **OMP** (Oh-My-Pi) and **Pi**. It adds a separate `airlock_download` tool and blocks recognized download commands in the native `bash` tool. It stages an artifact, checks it, and publishes only the inspected artifact. It is not a general network sandbox.

## Installation

Install dependencies first:

```sh
bun install
```

### OMP (Oh-My-Pi)

Link or install this repository as a plugin (discovered via `omp.extensions` in `package.json`):

```sh
# Local development link
omp plugin link /path/to/airlock

# Or install from a git URL / local path
omp plugin install /path/to/airlock
```

You can also load it for a single session without installing:

```sh
omp --extension ./src/extension.ts
```

### Pi

This package also declares `pi.extensions` in `package.json`:

```sh
# Install from a git URL / local path
pi install /path/to/airlock

# Or load directly for a single session
pi -e ./src/extension.ts
```

## Requirements and startup

Use Linux with glibc, `/proc`, and Bun (the adapters use Bun FFI and Linux no-replace filesystem operations). Install the project's `tree-sitter` and `tree-sitter-bash` dependencies with `bun install`. The extension was developed against OMP 19.4.0+ (with named-secret integration targeting OMP 19.4.9+); other hosts and versions are not established compatible.

Git inspection needs `/usr/bin/git` and `/usr/bin/trivy`. OCI inspection needs `/usr/bin/skopeo`, `/usr/bin/docker`, `/usr/bin/trivy`, and a local Docker Engine reachable via a Unix socket. Remote Docker daemons and ambiguous Docker context/host combinations are unsupported. Trivy runs offline with database updates disabled and uses `~/.cache/airlock/trivy`; provision an appropriate Trivy vulnerability database there beforehand. A missing scanner or database yields `scanner-unavailable` and requires explicit confirmation, not a clean scan. Production uses these fixed executable paths, not fixture-injected dependencies. Binary downloads use Bun's HTTPS fetch, with no redirects, and are limited to 100 MiB.

OCI registry access uses an isolated Skopeo configuration and HOME, with authentication copied from `$XDG_RUNTIME_DIR/containers/auth.json` and the user's `~/.docker/config.json` fallback when present. Airlock selects the first existing containers image policy from `~/.config/containers/policy.json`, then `/etc/containers/policy.json`; `$XDG_CONFIG_HOME` is not consulted for signature policy selection in this version. Only `reject` and `insecureAcceptAnything` requirements in the selected policy's default and Docker scopes are supported; unsupported requirements there fail closed. Restrictions configured only elsewhere are not enforced. Custom registry routing and certificate directories are unsupported and fail closed. The local Docker daemon must be able to reach the staging registry on the host loopback interface; a daemon in a different network namespace may not be able to publish.

Configure OMP's independent `tools.approval.airlock_download` setting according to your preferred native tool-approval policy. This gate is separate from Airlock's artifact-specific confirmation and does not change `tools.approval.bash` or replace native Bash approval. A local-only Airlock confirmation appears only in the actual TUI (`ctx.mode === 'tui'`), shows sanitized artifact identity, source, destination and local reasons, requires pressing `a` to approve, and expires after 60 seconds; Enter and Escape deny. If the full details do not fit in the terminal, approval is unavailable. Headless, print, JSON, RPC, cancellation, timeout, and dismissal cannot approve an unknown artifact. A clean artifact may publish without this additional confirmation. Integrity failures block publication.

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

Without `secretName`, process-environment configuration via `AIRLOCK_VT_API_KEY` is supported (on both OMP and Pi). An explicit `secretName` never falls back to that variable. Missing, plaintext, corrupt or inaccessible secrets and an unavailable VirusTotal service yield `reputation-unavailable` and require explicit confirmation; an unknown hash also requires confirmation, and a malicious result blocks admission. Secret lookup happens only for public binary requests with reputation enabled.

## Tool requests

Call the tool with structured arguments, for example:

```json
{"kind":"git","source":"https://git.example.com/team/project.git","destination":"project"}
{"kind":"binary","source":"https://downloads.example.com/tool","destination":"tool"}
{"kind":"oci","source":"registry.example.com/team/image:tag","platform":"linux/amd64"}
```

`cwd` is optional and must resolve to an existing directory relative to the session. Git's destination is optional; binary destination is required; OCI has no destination parameter. OCI accepts an optional platform (`os/architecture[/variant]`) and tagged image references optionally pinned by `@sha256:<digest>`; digest-only references are unsupported. Destinations must not already exist for Git and binary publication.

The Bash hook recognizes direct `git clone HTTPS_URL [DEST]`, `docker pull [--platform PLATFORM] IMAGE`, `curl -o DEST HTTPS_URL`, and `wget -O DEST HTTPS_URL` forms and blocks them with guidance to use the separate tool. Other detected clone/pull/download forms, compound shell commands containing them, dynamic arguments, and unsupported options fail closed. Explicit `curl -q --head URL` and `wget --no-config --spider --max-redirect=0 URL` metadata probes are exceptions. Parser failure also blocks Bash. Ordinary non-download Bash commands retain native behavior and approval policy.

This lexical hook does not intercept every possible downloader, arbitrary scripts, alternate executables, other tools, or indirect network activity; use OS/container network controls for enforcement against untrusted code. Scanner findings and untrusted provenance are not proof that an artifact is safe. OCI staging resolves and verifies descriptors before publishing the chosen image to the local daemon.

## Audit and diagnostics

Admission outcomes are appended as JSON lines to `$XDG_STATE_HOME/airlock/audit.jsonl`, or `~/.local/state/airlock/audit.jsonl` by default, with restricted directory/file permissions. Audit write failures do not override the admission result. Results expose sanitized source, artifact ID, destination, status and local reason codes, not scanner reports or command stderr. If a download fails, check policy syntax, local executable paths, the offline Trivy cache, TLS, destination permissions and Docker socket access. `scanner-unavailable`, `inspection-unavailable`, and reputation/signature availability reasons require an informed TUI decision; `integrity-mismatch` is a hard block. An `admission-error` does not publish an artifact.
