# Security Policy

## Local-Only & Privacy Guarantee

`clawleak` executes **100% offline** with zero runtime dependencies and zero network telemetry:

- No scanned content, filenames, masked previews, or fingerprints ever leave your machine.
- All findings mask credentials deterministically (`prefix****suffix`) before rendering text, JSON, Markdown, or SARIF reports.
- `clawleak clean --write` validates every modified JSON object and JSONL line via `JSON.parse` before atomic replacement and creates `.clawleak.bak` backups (`0600`) by default.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities or regex bypasses involving sensitive data.
Report privately via GitHub Security Advisories or email `tranhoangtu.it@gmail.com` with steps to reproduce using synthetic dummy values.
