<div align="center">

# clawleak

**Find, redact, and block plaintext secrets leaked into Claude Code, Cursor, Codex, Gemini CLI, Cline, Continue, Zed, Aider & MCP local files — 100% offline.**

[![CI](https://github.com/tranhoangtu-it/clawleak/actions/workflows/ci.yml/badge.svg)](https://github.com/tranhoangtu-it/clawleak/actions/workflows/ci.yml)
[![Live Playground](https://img.shields.io/badge/Live_Playground-Try_in_Browser-10B981?style=flat&logo=googlechrome&logoColor=white)](https://tranhoangtu-it.github.io/clawleak/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](package.json)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-emerald.svg)](package.json)

**[Try Live Offline Browser Playground](https://tranhoangtu-it.github.io/clawleak/)** — inspect & losslessly redact `.claude/settings.local.json`, `.cursor/mcp.json`, or session `.jsonl` files with zero uploads.

```bash
# Run immediately via GitHub (no clone needed)
npx github:tranhoangtu-it/clawleak

# Or install checksum-verified release binary
curl -fsSL https://raw.githubusercontent.com/tranhoangtu-it/clawleak/main/install.sh | sh

# Windows PowerShell
irm https://raw.githubusercontent.com/tranhoangtu-it/clawleak/main/install.ps1 | iex

# Homebrew / Scoop
brew tap tranhoangtu-it/tap https://github.com/tranhoangtu-it/homebrew-tap && brew install clawleak
scoop bucket add tranhoangtu https://github.com/tranhoangtu-it/scoop-bucket && scoop install clawleak
```

<img src="assets/demo.svg" alt="clawleak terminal security audit demo" width="840" />

</div>

---

## Why `clawleak`?

AI coding assistants silently write months of plaintext production secrets across hidden local files and repo configs:

1. **Claude Code `.claude/settings.local.json`** — clicking *"Yes, and don't ask again"* persists full shell invocations such as `Bash(PGPASSWORD=**** psql ...)` or `Bash(curl -H "Authorization: Bearer ****")` directly inside the repo without updating `.gitignore`.
2. **Agent JSONL Session Histories & Editor Configs** — `~/.claude/projects/**/*.jsonl`, `~/.codex/sessions/**/*.jsonl`, `~/.gemini/tmp/**`, `.continue/config.{json,yaml}`, `.clinerules`, `.zed/settings.json`, and `.aider.chat.history.md` record pasted `.env` snippets, database URIs, bearer JWTs, and private keys in plaintext.
3. **MCP Client Configs** — `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `cline_mcp_settings.json`, `claude_desktop_config.json`, and `opencode.json` frequently hardcode API tokens instead of using `${ENV_VAR}` references.

Standard secret scanners focus on git blobs and raw text regexes. They do **not** target agent stores automatically, cannot scrub JSON/JSONL records without breaking JSON syntax, and cannot install a Claude Code `PreToolUse` hook to prevent future leaks.

---

## Key Features

- **Zero Runtime Dependencies & 100% Offline** — zero network requests, single compact Node bundle, secrets strictly masked (`sk-ant****9a2f`) in every report.
- **145 Built-In Detectors + Custom Team Rules** — covers Anthropic, OpenAI, Gemini, Hugging Face, Groq, OpenRouter, Perplexity, Replicate, xAI, Fireworks AI, Tavily, Cohere, Mistral AI, Deepgram, ElevenLabs, Voyage AI, Cerebras, Sourcegraph, Helicone, Langfuse, Firecrawl, Browserbase, Apify, Polar, Inngest, Trigger.dev, Axiom, Unkey, Render, ReadMe, Typeform, PostHog, Netlify, Flutterwave, Contentful, Atlassian, Deno Deploy, RubyGems, 1Password, Prefect, dbt Cloud, Bitbucket, Clojars, Dynatrace, Duffel, Razorpay, Scalingo, Modrinth, Shippo, EasyPost, Cal.com, Harness, Dropbox, Terraform Cloud, Docker Hub, crates.io, NuGet, Codecov, Paddle, Brevo, Octopus Deploy, Alibaba Cloud, Hookdeck, LangSmith, Weights & Biases, HubSpot, Airtable, ClickUp, Asana, Twilio, Mailgun, LaunchDarkly, Square, SonarQube, Mapbox, age encryption keys, PlanetScale, Neon, Fly.io, DigitalOcean, Azure Storage, Vercel, Resend, Databricks, Sentry, Shopify, Pulumi, Grafana, Algolia, Postmark, CircleCI, Figma, Notion, Buildkite, Tailscale, Honeycomb, Okta, New Relic, AWS, GitHub, GitLab, Slack, Stripe, npm, PyPI, Supabase, Linear, SendGrid, Telegram, Discord, Doppler, Vault, Cloudflare, Database URIs, PEM keys, JWTs, `Bash(...)` permission rules, `PGPASSWORD=`/`MYSQL_PWD=`/`sshpass`/`curl -u`, and MCP `env` blocks, extensible via `clawleak init --with-rules` / `.clawleak.rules.json` / `--rules <file>`, and filterable via `clawleak rules --category <cat> --exclude-category agent-config --severity <lvl> --min-severity high --provider Slack --exclude-provider GitLab --sort severity --limit 5 -q <query> --only-custom --stats` (plus `--source` / `--exclude-source` across `scan`, `history`, `clean`, and `badge`).
- **Git Diff & Commit History Scanners (`--diff <ref>`, `clawleak history`)** — audit PR diffs (`--diff origin/main`) or historical `git log -p` commits (catching secrets committed and later deleted) with `--max-commits`, `--since`, `--author`, `--grep`, `--path`, `.clawleakignore`, baseline suppression, JSON, SARIF, and `--fail-on`.
- **Baseline Snapshots (`--write-baseline` / `--baseline`)** — freeze audited fingerprints in `.clawleak-baseline.json` so CI only fails on newly introduced leaks while keeping full audit visibility via `--no-baseline`.
- **Lossless JSON & JSONL Redaction (`clawleak clean`)** — dry-run by default; `--write` scrubs leaked substrings into `[REDACTED:<PROVIDER>]` at AST level and validates every modified JSON object and JSONL line via `JSON.parse` before atomic replacement with `.clawleak.bak` backups.
- **Environment & Guard Doctor (`clawleak doctor`)** — verifies `.gitignore` coverage, Git `pre-commit` and Claude `PreToolUse` hooks, tracked secret files, and local credential permissions (`chmod 600`), with `--only-issues`, `--exclude-check <csv>`, `--fail-on warning|error`, and `--json`.
- **Real-Time Leak Prevention (`clawleak guard`)** — installs a **Claude Code `PreToolUse` hook** (blocks inline credentials and `cat .env` / `Read ~/.aws/credentials` before they enter session history), a **Git `pre-commit` hook**, and `.gitignore` hardening in one command.
- **CI-Ready Outputs** — `--json`, `--sarif` (SARIF 2.1.0 for GitHub Code Scanning), `--markdown`, `--junit` (JUnit XML), `--badge`, `--fail-on <critical|high|medium|low>`, and `--min-score <0..100>`.

---

## Quickstart

### 1. Audit Local Agent Stores & Current Repo (Read-Only, Masked)

```bash
# Scan discovered AI agent files + current workspace
npx github:tranhoangtu-it/clawleak

# Audit AI agent stores only (skip source files)
npx github:tranhoangtu-it/clawleak scan --agents-only

# Audit specific agent/file store(s) only
npx github:tranhoangtu-it/clawleak scan --source cursor,claude-code,dotenv

# Audit only files changed relative to a git base ref (ideal for PR CI)
npx github:tranhoangtu-it/clawleak scan --diff origin/main --fail-on high

# Audit past git commits for secrets that were later deleted
npx github:tranhoangtu-it/clawleak history --max-commits 100 --since "30 days ago" --path .env --fail-on high

# CI / GitHub Code Scanning output
npx github:tranhoangtu-it/clawleak scan --repo-only --fail-on high --format sarif -o clawleak.sarif

# Bootstrap .clawleakignore, starter custom rules & baseline in one command
npx github:tranhoangtu-it/clawleak init --with-rules --with-baseline
```

### 2. Scrub Leaked Secrets Losslessly

```bash
# Preview what would be scrubbed without touching any file (or fail CI if leaks remain with --check)
npx github:tranhoangtu-it/clawleak clean
npx github:tranhoangtu-it/clawleak clean --check

# Scrub only specific AI agent/config stores cleanly
npx github:tranhoangtu-it/clawleak clean --source cursor,claude-code --write

# Apply in place (creates .clawleak.bak backups and verifies JSON/JSONL integrity)
npx github:tranhoangtu-it/clawleak clean --write
```

### 3. Block Future Leaks & Audit Your Environment (`guard` + `doctor`)

```bash
# Harden .gitignore + install Git pre-commit & Claude Code PreToolUse hooks
npx github:tranhoangtu-it/clawleak guard install

# Verify hooks, .gitignore hygiene, and credential permissions in CI or locally
npx github:tranhoangtu-it/clawleak doctor --fail-on warning
```

Claude Code adds an entry in `.claude/settings.json` running `clawleak guard check-stdin`, returning exit code `2` whenever a tool call attempts to inline credentials or read `.env` / `~/.aws/credentials` / SSH private keys into agent transcripts.

---

## Architecture

```mermaid
flowchart LR
  A["AI Agent Stores (~/.claude, ~/.codex, ~/.gemini, MCP, Aider)"] --> B["Discovery & Git Hygiene Auditor"]
  C["Workspace & Staged Files"] --> B
  B --> D["145 Precision Detectors + Entropy & Placeholder Filter"]
  D --> E["Masked Reports (Text / JSON / SARIF 2.1.0 / Markdown / JUnit / Badge)"]
  D --> F["Lossless AST Clean (JSON / JSONL -> JSON.parse verified)"]
  G["Claude PreToolUse & Git pre-commit Hooks"] --> D
```

---

## How `clawleak` Compares

| Capability | `clawleak` | `gitleaks` | `trufflehog` | `detect-secrets` |
|---|---|---|---|---|
| Auto-discovers Claude, Codex, Gemini, Cursor, Aider & MCP stores | **Yes (14 sources)** | Manual | Manual | Manual |
| Parses `.claude/settings.local.json` `Bash(...)` rules | **Yes** | No | No | No |
| Lossless JSON & JSONL in-place scrubbing with `JSON.parse` guard | **Yes** | Read-only | Read-only | Read-only |
| Installs Claude Code `PreToolUse` + Git `pre-commit` hooks | **Yes** | Git hook only | Git hook only | Git hook only |
| Interactive offline Browser Playground | **[Live Demo](https://tranhoangtu-it.github.io/clawleak/)** | No | No | No |
| Runtime Dependencies & Action | **0 (CJS + `@v1` Action)** | Go binary | Go binary | Python pkg |

---

## GitHub Actions & Pre-Commit Integration

```yaml
name: AI Secret Hygiene
on: [push, pull_request]

jobs:
  clawleak:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: tranhoangtu-it/clawleak@v1
        with:
          target: "."
          fail-on: "high"
          sarif-file: "clawleak.sarif"
```

Use directly with [`pre-commit`](https://pre-commit.com/) (`.pre-commit-config.yaml`):

```yaml
repos:
  - repo: https://github.com/tranhoangtu-it/clawleak
    rev: v1.22.0
    hooks:
      - id: clawleak
      - id: clawleak-doctor
```

---

## Ignoring Intentional Fixtures (`.clawleakignore`)

Create a `.clawleakignore` file in your repository root:

```gitignore
# Ignore test fixture paths
tests/fixtures/*

# Or suppress a specific rule ID globally
rule:slack-webhook
```

---

## Custom Rules (`.clawleak.rules.json` / `--rules`)

Add team-specific token detectors in `.clawleak.rules.json` at the repo root (or pass `--rules path/to/rules.json`):

```json
{
  "rules": [
    {
      "id": "acme-service-token",
      "name": "Acme Internal Token",
      "provider": "Acme",
      "severity": "high",
      "pattern": "acmetok_[a-z0-9]{16,32}",
      "redactionTag": "ACME_TOKEN"
    }
  ]
}
```

Custom rules work seamlessly across `clawleak scan` (including `--sarif`), `clawleak clean --write`, and `clawleak rules`.

---

## Programmatic TypeScript / Node.js SDK

```ts
import {
  cleanFiles,
  evaluateHookPayload,
  loadCustomRules,
  runDoctor,
  scanWorkspace,
} from "clawleak";

const customRules = loadCustomRules(process.cwd());
const report = scanWorkspace({ cwd: process.cwd(), repoOnly: true, customRules });
console.log(report.hygiene.score, report.hygiene.grade, report.findings.length);

const preview = cleanFiles({ cwd: process.cwd(), write: false, customRules });
const doctor = runDoctor({ cwd: process.cwd() });
const hookCheck = evaluateHookPayload(JSON.stringify({ tool_name: "Bash", tool_input: { command: "git status" } }));
```

---

## Related AI Agent Security & Ops Suite

Part of the open-source AI agent infrastructure toolchain by [@tranhoangtu-it](https://github.com/tranhoangtu-it):

- **[`twokey`](https://github.com/tranhoangtu-it/twokey)** — Two-person human approval proxy for destructive cloud API calls.
- **[`kvguard`](https://github.com/tranhoangtu-it/kvguard)** — Local proxy, CI gate & TUI that catches 1-token prompt/KV cache misses.
- **[`agentlens`](https://github.com/tranhoangtu-it/agentlens)** — Self-hosted observability, trace replay & prompt evals for AI agents.
- **[`mcpman`](https://github.com/tranhoangtu-it/mcpman)** — Universal package manager for MCP servers across AI coding clients.
- **[`mcphub`](https://github.com/tranhoangtu-it/mcphub)** — Curated registry & portability CLI for 40+ MCP servers.

---

## Star History

<a href="https://www.star-history.com/#tranhoangtu-it/clawleak&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=tranhoangtu-it/clawleak&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=tranhoangtu-it/clawleak&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=tranhoangtu-it/clawleak&type=Date" />
 </picture>
</a>

---

## License

[MIT](LICENSE) © 2026 [Tran Hoang Tu](https://github.com/tranhoangtu-it)
