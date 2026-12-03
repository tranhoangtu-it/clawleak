<div align="center">

# clawleak

**Find, redact, and block plaintext secrets leaked into Claude Code, Cursor, Codex, Gemini CLI, Cline, Continue, Zed, Aider & MCP local files — 0 runtime dependencies, 100% offline.**

[![npm version](https://img.shields.io/npm/v/clawleak.svg?color=10B981)](https://www.npmjs.com/package/clawleak)
[![CI](https://github.com/tranhoangtu-it/clawleak/actions/workflows/ci.yml/badge.svg)](https://github.com/tranhoangtu-it/clawleak/actions/workflows/ci.yml)
[![Live Playground](https://img.shields.io/badge/Live_Playground-100%25_Offline-10B981?style=flat&logo=googlechrome&logoColor=white)](https://tranhoangtu-it.github.io/clawleak/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10B981.svg)](package.json)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen.svg)](package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

```bash
npx clawleak
```

**Skeptical of running an unknown security CLI?** Zero runtime dependencies, zero network calls — or **[try the 100% Offline Browser Playground](https://tranhoangtu-it.github.io/clawleak/)** first (zero uploads).

<img src="assets/demo.gif" alt="clawleak scanning AI coding agent files, losslessly redacting leaked secrets, and verifying clean JSON" width="840" />

<details>
<summary>Alternative install methods (macOS/Linux curl, Windows PowerShell, Homebrew, Scoop)</summary>

```bash
# Checksum-verified release binary (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/tranhoangtu-it/clawleak/main/install.sh | sh

# Windows PowerShell
irm https://raw.githubusercontent.com/tranhoangtu-it/clawleak/main/install.ps1 | iex

# Homebrew / Scoop
brew tap tranhoangtu-it/tap https://github.com/tranhoangtu-it/homebrew-tap && brew install clawleak
scoop bucket add tranhoangtu https://github.com/tranhoangtu-it/scoop-bucket && scoop install clawleak
```

</details>

</div>

---

## Why `clawleak`?

AI coding assistants silently accumulate months of plaintext production secrets across hidden local files and repo configs:

1. **Claude Code `.claude/settings.local.json`** — clicking *"Yes, and don't ask again"* persists full shell invocations such as `Bash(PGPASSWORD=**** psql ...)` or `Bash(curl -H "Authorization: Bearer ****")` directly inside your repo without updating `.gitignore`.
2. **Agent JSONL Session Histories & Editor Configs** — `~/.claude/projects/**/*.jsonl`, `~/.codex/sessions/**/*.jsonl`, `~/.gemini/tmp/**`, `.continue/config.{json,yaml}`, `.clinerules`, `.zed/settings.json`, and `.aider.chat.history.md` record pasted `.env` snippets, database URIs, bearer JWTs, and private keys in plaintext.
3. **MCP Client Configs** — `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `cline_mcp_settings.json`, `claude_desktop_config.json`, and `opencode.json` frequently hardcode API tokens instead of `${ENV_VAR}` references.

Standard secret scanners focus on git blobs and raw text regexes. They do **not** target agent stores automatically, cannot scrub JSON/JSONL records without risking broken syntax, and cannot install a Claude Code `PreToolUse` hook to prevent future leaks.

---

## How `clawleak` Compares

| Capability | `clawleak` | `gitleaks` | `trufflehog` | `detect-secrets` |
|---|---|---|---|---|
| Auto-discovers Claude, Codex, Gemini, Cursor, Aider & MCP stores | **Yes (14 sources)** | Manual | Manual | Manual |
| Parses `.claude/settings.local.json` `Bash(...)` rules | **Yes** | No | No | No |
| Lossless JSON & JSONL in-place scrubbing with `JSON.parse` guard | **Yes** | Read-only | Read-only | Read-only |
| Installs Claude Code `PreToolUse` + Git `pre-commit` hooks | **Yes** | Git hook only | Git hook only | Git hook only |
| Interactive 100% offline Browser Playground | **[Live Demo](https://tranhoangtu-it.github.io/clawleak/)** | No | No | No |
| Runtime Dependencies & GitHub Action | **0 (`npx` + `@v1` Action)** | Go binary | Go binary | Python pkg |

---

## Key Features

- **Zero Runtime Dependencies & 100% Offline** — zero network requests, single compact Node bundle, secrets strictly masked (`sk-ant****9a2f`) in every report.
- **222 Built-In Detectors + Custom Team Rules** — covers AI/LLM providers, Cloud & Databases, VCS & CI/CD, SaaS/Payments, MCP `env` blocks, `Bash(...)` permission rules, `PGPASSWORD=`/`curl -u`, PEM keys & JWTs; extensible via `.clawleak.rules.json` / `--rules` and filterable via `clawleak rules` (plus `--source` / `--exclude-source` across `scan`, `history`, `clean`, and `badge`).

<details>
<summary>View all 222 built-in detector categories & providers</summary>

- **AI & LLM Platforms:** Anthropic, OpenAI, Gemini, Hugging Face, Groq, OpenRouter, Perplexity, Replicate, xAI, Fireworks AI, Tavily, Cohere, Mistral AI, Deepgram, ElevenLabs, Voyage AI, Cerebras, Cartesia, Scrapfly, Helicone, Langfuse, LangSmith, Weights & Biases, Firecrawl, Browserbase, Apify, Jina AI, RunPod, E2B, Zep, Mem0, Composio, Baseten, AssemblyAI, DeepInfra, fal.ai, Modal, Novita AI, SambaNova, Hyperbolic, Nebius AI, FriendliAI, SiliconFlow, Lepton AI, Chutes AI, Parasail, TwelveLabs, Mixedbread AI, Upstage, OpenPipe, Featherless AI, Kluster AI, NVIDIA NIM, Requesty, AI21 Labs, Lambda Cloud, Vectara, Nomic AI, LlamaCloud, Portkey, Gladia, Vapi, Retell AI, Bland AI, Hume AI, PlayHT, Speechmatics, Murf AI, Inworld AI, Hedra, Fireflies.ai, tl;dv, Recall.ai, Symbl.ai.
- **Cloud, Infrastructure & Databases:** AWS, Azure Storage, Cloudflare, DigitalOcean, Fly.io, Vercel, Netlify, Render, Deno Deploy, PlanetScale, Neon, Supabase, Tinybird, Databricks, Terraform Cloud, Pulumi, Docker Hub, Doppler, Vault, 1Password, Tailscale, Grafana, Sentry, Honeycomb, New Relic, Dynatrace, Axiom, Okta, Alibaba Cloud, Scalingo, Dropbox, Yandex Cloud, UpCloud, Database URIs.
- **VCS, CI/CD & Package Registries:** GitHub, GitLab, Bitbucket, Atlassian, Gitea, CircleCI, Buildkite, Harness, Sourcegraph, SonarQube, Codecov, npm, PyPI, RubyGems, crates.io, NuGet, Clojars, Modrinth.
- **SaaS, Messaging, Shipping & Payments:** Stripe, Razorpay, Paddle, Polar, Flutterwave, Square, Shopify, Duffel, Shippo, EasyPost, Cal.com, Frame.io, Mailchimp, MailerSend, Bitwarden, Stytch, Svix, Slack, Discord, Telegram, Linear, Notion, Figma, Airtable, ClickUp, Asana, HubSpot, Twilio, SendGrid, Mailgun, Postmark, Resend, Brevo, Algolia, LaunchDarkly, PostHog, Contentful, Typeform, ReadMe, Mapbox, Inngest, Trigger.dev, Prefect, dbt Cloud, Hookdeck, Unkey, Octopus Deploy.
- **Agent Configs & Generic Credentials:** Claude `Bash(...)` permission rules, MCP `env` blocks, `PGPASSWORD=` / `MYSQL_PWD=` / `sshpass` / `curl -u`, PEM private keys, `age` encryption keys, JWTs.
- **Filtering CLI:** `clawleak rules --category <cat> --exclude-category agent-config --severity <lvl> --min-severity high --provider Slack --exclude-provider GitLab --ignore-rule slack-token --sort severity --order asc --limit 5 -q <query> --only-custom --stats` (plus `--source` / `--exclude-source` across `scan`, `history`, `clean`, and `badge`).

</details>

- **Lossless JSON & JSONL Redaction (`clawleak clean`)** — dry-run by default; `--write` scrubs leaked substrings into `[REDACTED:<PROVIDER>]` at the AST level and validates every modified JSON object and JSONL line via `JSON.parse` before atomic replacement with `.clawleak.bak` backups.
- **Real-Time Leak Prevention (`clawleak guard`)** — installs a **Claude Code `PreToolUse` hook** (blocks inline credentials and `cat .env` / `Read ~/.aws/credentials` before they enter session history), a **Git `pre-commit` hook**, and `.gitignore` hardening in one command.
- **Git Diff & Commit History Scanners (`--diff <ref>`, `clawleak history`)** — audit PR diffs (`--diff origin/main`) or historical `git log -p` commits (catching secrets committed and later deleted) with `--max-commits`, `--since`, `--author`, `--grep`, `--path`, `.clawleakignore`, baseline suppression, JSON, SARIF, and `--fail-on`.
- **Baseline Snapshots (`--write-baseline` / `--baseline`)** — freeze audited fingerprints in `.clawleak-baseline.json` so CI only fails on newly introduced leaks while keeping full visibility via `--no-baseline`.
- **Environment & Guard Doctor (`clawleak doctor`)** — verifies `.gitignore` coverage, Git `pre-commit` and Claude `PreToolUse` hooks, tracked secret files, and local credential permissions (`chmod 600`), with `--only-issues`, `--only-check <csv>`, `--exclude-check <csv>`, `--fail-on warning|error`, and `--json`.
- **CI-Ready Outputs** — `--json`, `--sarif` (SARIF 2.1.0 for GitHub Code Scanning), `--markdown`, `--junit` (JUnit XML), `--badge`, `--fail-on <critical|high|medium|low>`, and `--min-score <0..100>`.

---

## Quickstart

### 1. Audit Local Agent Stores & Current Repo (Read-Only, Masked)

```bash
# Scan discovered AI agent files + current workspace
npx clawleak

# Audit AI agent stores only (skip source files)
npx clawleak scan --agents-only

# Audit specific agent/file store(s) only (or exclude noisy sources)
npx clawleak scan --source cursor,claude-code,dotenv
npx clawleak scan --exclude-source dotenv

# Audit only files changed relative to a git base ref (ideal for PR CI)
npx clawleak scan --diff origin/main --fail-on high

# Audit past git commits for secrets that were later deleted
npx clawleak history --max-commits 100 --since "30 days ago" --path .env --fail-on high

# CI / GitHub Code Scanning output
npx clawleak scan --repo-only --fail-on high --format sarif -o clawleak.sarif

# Bootstrap .clawleakignore, starter custom rules & baseline in one command
npx clawleak init --with-rules --with-baseline
```

### 2. Scrub Leaked Secrets Losslessly

```bash
# Preview what would be scrubbed without touching any file (or fail CI if leaks remain with --check)
npx clawleak clean
npx clawleak clean --check

# Scrub only specific AI agent/config stores cleanly
npx clawleak clean --source cursor,claude-code --write

# Apply in place (creates .clawleak.bak backups and verifies JSON/JSONL integrity)
npx clawleak clean --write
```

### 3. Block Future Leaks & Audit Your Environment (`guard` + `doctor`)

```bash
# Harden .gitignore + install Git pre-commit & Claude Code PreToolUse hooks
npx clawleak guard install

# Verify hooks, .gitignore hygiene, and credential permissions in CI or locally
npx clawleak doctor --fail-on warning
```

Claude Code adds an entry in `.claude/settings.json` running `clawleak guard check-stdin`, returning exit code `2` whenever a tool call attempts to inline credentials or read `.env` / `~/.aws/credentials` / SSH private keys into agent transcripts.

---

## Architecture

```mermaid
flowchart LR
  A["AI Agent Stores (~/.claude, ~/.codex, ~/.gemini, MCP, Aider)"] --> B["Discovery & Git Hygiene Auditor"]
  C["Workspace & Staged Files"] --> B
  B --> D["222 Precision Detectors + Entropy & Placeholder Filter"]
  D --> E["Masked Reports (Text / JSON / SARIF 2.1.0 / Markdown / JUnit / Badge)"]
  D --> F["Lossless AST Clean (JSON / JSONL -> JSON.parse verified)"]
  G["Claude PreToolUse & Git pre-commit Hooks"] --> D
```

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
    rev: v1.28.32
    hooks:
      - id: clawleak
      - id: clawleak-doctor
```

---

## Add the `Protected by clawleak` Badge

Show contributors and auditors that your repo scans AI agent files and PR diffs offline:

```markdown
[![Protected by clawleak](https://img.shields.io/badge/secrets-protected_by_clawleak-10B981)](https://github.com/tranhoangtu-it/clawleak)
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

## Related Zero-Dependency Guardrails & AI Ops Suite

Part of the open-source AI agent & healthcare security toolchain by [@tranhoangtu-it](https://github.com/tranhoangtu-it):

- **[`phiguard`](https://github.com/tranhoangtu-it/phiguard)** — Zero-dependency offline PHI de-identification, HIPAA / VN QĐ 4750 / JP APPI guardrails & MCP server for HL7 FHIR and clinical notes ([Live Playground](https://tranhoangtu-it.github.io/phiguard/)).
- **[`dicomguard`](https://github.com/tranhoangtu-it/dicomguard)** — Zero-dependency binary DICOM Part 10 inspector, NEMA PS3.15 de-identifier, burned-in PHI risk detector & MCP server ([Live Playground](https://tranhoangtu-it.github.io/dicomguard/)).
- **[`twokey`](https://github.com/tranhoangtu-it/twokey)** — Two-person human approval proxy for destructive cloud API calls.
- **[`kvguard`](https://github.com/tranhoangtu-it/kvguard)** — Local proxy, CI gate & TUI that catches 1-token prompt/KV cache misses.
- **[`agentlens`](https://github.com/tranhoangtu-it/agentlens)** — Self-hosted observability, trace replay & prompt evals for AI agents.
- **[`mcpman`](https://github.com/tranhoangtu-it/mcpman)** — Universal package manager for MCP servers across AI coding clients.
- **[`mcphub`](https://github.com/tranhoangtu-it/mcphub)** — Curated registry & portability CLI for 45+ MCP servers.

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

[MIT](LICENSE) © 2046 [Tran Hoang Tu](https://github.com/tranhoangtu-it)
