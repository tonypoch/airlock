# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue:

- Use **GitHub Private Vulnerability Reporting** under the repository's **Security** tab (`Security -> Advisories -> Report a vulnerability`).

Include a clear description of the issue, affected host integration or adapter (`git`, `oci`, `binary`, `classify`, `hook-cli`, `mcp-server`, `opencode`, `hermes`, `omp`), reproduction steps, and the observed vs. expected behavior.

## Security Model and Scope

Airlock is an **artifact admission control and quarantine gate**, not an operating-system or network sandbox.

### In Scope

- Bypassing integrity pinning or TOCTOU protections during staging, inspection, confirmation, or publication (`git`, `oci`, `binary`).
- Publishing unapproved, modified, or integrity-failing artifacts (including race conditions, symlink escapes, or destination overwrites).
- Bypassing fail-closed behavior in `PreToolUse` / `tool.execute.before` / `pre_tool_call` hooks or confirmation channels (for example, auto-approving unknown artifacts via malformed or empty host payloads).
- Credential or secret leakage into tool outputs, confirmation UIs, audit logs, or external reputation requests.
- Untrusted code execution during staging/inspection (for example, Git hooks/filters, shell injection, or untrusted relative plugin paths).
- Lexical bypasses of supported shell download forms (`git clone`, `docker pull` / `docker image pull`, `curl`, `wget`) in `src/classify.ts`.

### Out of Scope

- Arbitrary code execution or network egress via scripting languages, package managers (`npm`, `pip`, `cargo`, etc.), alternate binaries, or tools other than the recognized shell download commands. Use OS, container, or firewall controls for full network sandboxing.
- False negatives in upstream scanners (Trivy vulnerability/secret rules or VirusTotal verdicts).
- Host misconfigurations that explicitly disable confirmation (such as setting `"airlock_download": "allow"` or `"*": "allow"` in OpenCode).
