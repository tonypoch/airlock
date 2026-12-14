# Airlock Artifact Admission

Airlock intercepts recognized external download commands (`git clone`, `docker pull`, `curl -o`, `wget -O`) in `run_command`.
When a download is blocked, call the `airlock_download` MCP tool with structured arguments (`kind`, `source`, and optional `cwd`, `destination`, `platform`) instead of attempting workarounds in the shell.
