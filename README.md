# OMP Prescan

Prescan adds a separate `prescan_download` tool and blocks recognized download commands in OMP's native `bash` tool. It stages an artifact, checks it, and publishes only the inspected artifact. It is not a general network sandbox.

## Requirements and startup

Use Linux with glibc, `/proc`, and Bun (the adapters use Bun FFI and Linux no-replace filesystem operations). Install the project's `tree-sitter` and `tree-sitter-bash` dependencies with `bun install`. The extension was developed against OMP 19.4.0; other versions are not established compatible.

Git inspection needs `/usr/bin/git` and `/usr/bin/trivy`. OCI inspection needs `/usr/bin/skopeo`, `/usr/bin/docker`, `/usr/bin/trivy`, and a local Docker Engine reachable via a Unix socket. Remote Docker daemons and ambiguous Docker context/host combinations are unsupported. Trivy runs offline with database updates disabled and uses `~/.cache/omp-prescan/trivy`; provision an appropriate Trivy vulnerability database there beforehand. A missing scanner or database yields `scanner-unavailable` and requires explicit confirmation, not a clean scan. Production uses these fixed executable paths, not fixture-injected dependencies. Binary downloads use Bun's HTTPS fetch, with no redirects, and are limited to 100 MiB.

OCI registry access uses an isolated Skopeo configuration and HOME, with authentication copied from `$XDG_RUNTIME_DIR/containers/auth.json` and the user's `~/.docker/config.json` fallback when present. Prescan selects the first existing containers image policy from `~/.config/containers/policy.json`, then `/etc/containers/policy.json`; `$XDG_CONFIG_HOME` is not consulted for signature policy selection in this version. Only `reject` and `insecureAcceptAnything` requirements in the selected policy's default and Docker scopes are supported; unsupported requirements there fail closed. Restrictions configured only elsewhere are not enforced. Custom registry routing and certificate directories are unsupported and fail closed. The local Docker daemon must be able to reach the staging registry on the host loopback interface; a daemon in a different network namespace may not be able to publish.

```sh
omp --extension ./src/extension.ts
```

Configure OMP's independent `tools.approval.prescan_download` setting according to your preferred native tool-approval policy. This gate is separate from Prescan's artifact-specific confirmation and does not change `tools.approval.bash` or replace native Bash approval. A local-only Prescan confirmation appears only in the actual TUI, shows sanitized artifact identity, source, destination and local reasons, requires pressing `a` to approve, and expires after 60 seconds; Enter and Escape deny. If the full details do not fit in the terminal, approval is unavailable. Headless, print, JSON, RPC, cancellation, timeout, and dismissal cannot approve an unknown artifact. A clean artifact may publish without this additional confirmation. Integrity failures block publication.

## Policy

Optional policy is `$XDG_CONFIG_HOME/omp-prescan/policy.json`, or `~/.config/omp-prescan/policy.json` when XDG_CONFIG_HOME is unset or not absolute. A missing file means no trusted origins or binary pins and reputation disabled; an invalid file fails admission. Example (replace example values with verified ones):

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

Git origins are exact HTTPS origins; registry entries are registry hosts including any port. Binary keys are exact HTTPS URLs. A binary may specify a lowercase SHA-256 pin, or both `publicKeyPem` (an Ed25519 public key in PEM form) and `signatureUrl` (HTTPS URL for the raw 64-byte signature), or both mechanisms. A hash or signature mismatch blocks publication; incomplete signature configuration also blocks. An unpinned binary requires confirmation. `private: true` and exact `reputation.privateOrigins` prevent reputation requests for matching binaries/origins. When `reputation.enabled` is true, set `OMP_PRESCAN_VT_API_KEY` in the OMP process environment for the hash-only VirusTotal lookup; missing credentials or an unavailable service requires confirmation. Never place private keys in the policy. Trusting an origin is not a vulnerability or integrity guarantee.

## Tool requests

Call the tool with structured arguments, for example:

```json
{"kind":"git","source":"https://git.example.com/team/project.git","destination":"project"}
{"kind":"binary","source":"https://downloads.example.com/tool","destination":"tool"}
{"kind":"oci","source":"registry.example.com/team/image:tag","platform":"linux/amd64"}
```

`cwd` is optional and must resolve to an existing directory relative to the OMP session. Git's destination is optional; binary destination is required; OCI has no destination parameter. OCI accepts an optional platform (`os/architecture[/variant]`) and tagged image references optionally pinned by `@sha256:<digest>`; digest-only references are unsupported. Destinations must not already exist for Git and binary publication.

The Bash hook recognizes direct `git clone HTTPS_URL [DEST]`, `docker pull [--platform PLATFORM] IMAGE`, `curl -o DEST HTTPS_URL`, and `wget -O DEST HTTPS_URL` forms and blocks them with guidance to use the separate tool. Other detected clone/pull/download forms, compound shell commands containing them, dynamic arguments, and unsupported options fail closed. Explicit `curl -q --head URL` and `wget --no-config --spider --max-redirect=0 URL` metadata probes are exceptions. Parser failure also blocks Bash. Ordinary non-download Bash commands retain OMP's native behavior and approval policy.

This lexical hook does not intercept every possible downloader, arbitrary scripts, alternate executables, other tools, or indirect network activity; use OS/container network controls for enforcement against untrusted code. Scanner findings and untrusted provenance are not proof that an artifact is safe. OCI staging resolves and verifies descriptors before publishing the chosen image to the local daemon.

## Audit and diagnostics

Admission outcomes are appended as JSON lines to `$XDG_STATE_HOME/omp-prescan/audit.jsonl`, or `~/.local/state/omp-prescan/audit.jsonl` by default, with restricted directory/file permissions. Audit write failures do not override the admission result. Results expose sanitized source, artifact ID, destination, status and local reason codes, not scanner reports or command stderr. If a download fails, check policy syntax, local executable paths, the offline Trivy cache, TLS, destination permissions and Docker socket access. `scanner-unavailable`, `inspection-unavailable`, and reputation/signature availability reasons require an informed TUI decision; `integrity-mismatch` is a hard block. An `admission-error` does not publish an artifact.
