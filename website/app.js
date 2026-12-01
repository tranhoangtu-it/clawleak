import { BROWSER_TOOL_VERSION, redactBrowserText, scanBrowserText } from "./dist/browser.js";

// Build synthetic demo samples dynamically so source assets contain zero plaintext secret literals.
function buildSamples() {
  const kAnt = ["sk", "ant", "api03", "9x8K2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4kM9pQ7rT1"].join("-");
  const kGh = ["ghp", "DemoAgentToken9K2mP4qR7vL1nW5tY3bZ6cF"].join("_");
  const kStripe = ["sk", "live", "51NxDemo7kQ9mP2rT4vW8yB1nC6fH3jL0"].join("_");
  const kSupa = ["sbp", "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"].join("_");
  const kPgPass = ["PgDemo", "9xK2mP7qR"].join("_");
  const kDbUri = ["postgres", "://prod_admin:", kPgPass, "@db.acme-corp.internal:5432/billing"].join("");
  const kBearer = ["Bearer ", "eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJhZ2VudCJ9", ".DemoSig9xK2mP4qR7vL1n"].join("");

  return {
    claudeSettings: {
      label: ".claude/settings.local.json",
      content: JSON.stringify(
        {
          permissions: {
            allow: [
              `Bash(PGPASSWORD=${kPgPass} psql -h db.acme-corp.internal -U prod_admin)`,
              `Bash(curl -H "Authorization: ${kBearer}" https://api.acme-corp.internal/v1/keys)`,
              "Bash(git status)",
            ],
          },
        },
        null,
        2,
      ),
    },
    cursorMcp: {
      label: ".cursor/mcp.json",
      content: JSON.stringify(
        {
          mcpServers: {
            github: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-github"],
              env: {
                GITHUB_PERSONAL_ACCESS_TOKEN: kGh,
              },
            },
            billing: {
              command: "npx",
              args: ["-y", "@stripe/mcp"],
              env: {
                ANTHROPIC_API_KEY: kAnt,
                STRIPE_SECRET_KEY: kStripe,
                SUPABASE_ACCESS_TOKEN: kSupa,
              },
            },
          },
        },
        null,
        2,
      ),
    },
    sessionJsonl: {
      label: "~/.claude/projects/session.jsonl",
      content: [
        JSON.stringify({ type: "user", message: `Connect with ${kDbUri}` }),
        JSON.stringify({ type: "tool_use", name: "Bash", input: `export ANTHROPIC_API_KEY=${kAnt}` }),
        JSON.stringify({ type: "assistant", text: "Connection established cleanly." }),
      ].join("\n"),
    },
  };
}

const INSTALL_SNIPPETS = {
  npx: "npx clawleak",
  sh: "curl -fsSL https://raw.githubusercontent.com/tranhoangtu-it/clawleak/main/install.sh | sh",
  ps1: "irm https://raw.githubusercontent.com/tranhoangtu-it/clawleak/main/install.ps1 | iex",
  brew: "brew tap tranhoangtu-it/tap https://github.com/tranhoangtu-it/homebrew-tap && brew install clawleak",
  scoop: "scoop bucket add tranhoangtu https://github.com/tranhoangtu-it/scoop-bucket && scoop install clawleak",
  gha: `- uses: tranhoangtu-it/clawleak@v1\n  with:\n    target: "."\n    fail-on: "high"\n    sarif-file: "clawleak.sarif"`,
};

const SAMPLES = buildSamples();
let activeLabel = SAMPLES.claudeSettings.label;
let lastRedacted = "";

const editor = document.getElementById("inputEditor");
const activeLabelEl = document.getElementById("activeLabel");
const findingsEl = document.getElementById("findingsContainer");
const redactedWrap = document.getElementById("redactedWrap");
const redactedOutput = document.getElementById("redactedOutput");
const redactedStatus = document.getElementById("redactedStatus");
const modeBadge = document.getElementById("modeBadge");
const downloadBtn = document.getElementById("downloadBtn");
const starCta = document.getElementById("starCta");
const starCtaText = document.getElementById("starCtaText");

function showStarCta(message) {
  starCtaText.textContent = message;
  starCta.hidden = false;
}

function runScan() {
  const result = scanBrowserText(editor.value, activeLabel);
  document.getElementById("statTotal").textContent = String(result.stats.total);
  document.getElementById("statCritical").textContent = String(result.stats.critical);
  document.getElementById("statHigh").textContent = String(result.stats.high);
  document.getElementById("statRules").textContent = String(result.stats.rulesCount);
  document.getElementById("engineBadge").textContent =
    `100% Client-Side Engine v${BROWSER_TOOL_VERSION} · 0 Network Requests · ${result.stats.rulesCount} Rules`;
  modeBadge.textContent = `${result.stats.total} finding(s) in ${activeLabel}`;

  findingsEl.replaceChildren();
  if (result.findings.length === 0) {
    const empty = document.createElement("div");
    empty.className = "finding-item";
    empty.textContent = "Clean: 0 hardcoded secrets detected.";
    findingsEl.appendChild(empty);
    return;
  }

  for (const f of result.findings) {
    const item = document.createElement("div");
    item.className = "finding-item";

    const top = document.createElement("div");
    top.className = "finding-top";
    const title = document.createElement("strong");
    title.textContent = `${f.provider} — ${f.ruleName}`;
    const sev = document.createElement("span");
    sev.className = `sev-badge ${f.severity}`;
    sev.textContent = f.severity;
    top.append(title, sev);

    const meta = document.createElement("div");
    meta.className = "finding-meta";
    meta.textContent = `Line ${f.line}:${f.column} · ${f.ruleId} · Preview: ${f.maskedPreview} -> [REDACTED:${f.redactionTag}]`;

    item.append(top, meta);
    findingsEl.appendChild(item);
  }
}

function runScrub() {
  runScan();
  const res = redactBrowserText(editor.value, activeLabel);
  lastRedacted = res.redacted;
  redactedWrap.hidden = false;
  redactedOutput.textContent = res.redacted;
  const check = res.validJsonAfter ? "validated" : "plaintext";
  redactedStatus.textContent = `Scrubbed ${res.redactedCount} secret(s) via ${res.mode.toUpperCase()} AST (${check})`;
  downloadBtn.disabled = res.redactedCount === 0;
  if (res.redactedCount > 0) {
    showStarCta(`Scrubbed ${res.redactedCount} secret(s) offline — help others discover clawleak:`);
  } else {
    showStarCta("Found clawleak useful? Support 0-dep offline security:");
  }
}

function selectPreset(key) {
  const sample = SAMPLES[key];
  if (!sample) return;
  activeLabel = sample.label;
  activeLabelEl.textContent = sample.label;
  editor.value = sample.content;
  redactedWrap.hidden = true;
  downloadBtn.disabled = true;
  for (const btn of document.querySelectorAll("[data-preset]")) {
    btn.classList.toggle("active", btn.getAttribute("data-preset") === key);
  }
  runScan();
}

for (const btn of document.querySelectorAll("[data-preset]")) {
  btn.addEventListener("click", () => selectPreset(btn.getAttribute("data-preset")));
}

for (const tab of document.querySelectorAll("#installTabs .tab")) {
  tab.addEventListener("click", () => {
    const key = tab.getAttribute("data-tab");
    for (const t of document.querySelectorAll("#installTabs .tab")) {
      t.classList.toggle("active", t === tab);
    }
    document.getElementById("installCmd").textContent = INSTALL_SNIPPETS[key] || INSTALL_SNIPPETS.npx;
  });
}

document.getElementById("copyInstallBtn").addEventListener("click", async () => {
  const txt = document.getElementById("installCmd").textContent || "";
  await navigator.clipboard.writeText(txt);
  const btn = document.getElementById("copyInstallBtn");
  btn.textContent = "Copied!";
  setTimeout(() => { btn.textContent = "Copy"; }, 1200);
});

document.getElementById("copyRedactedBtn").addEventListener("click", async () => {
  if (!lastRedacted) return;
  await navigator.clipboard.writeText(lastRedacted);
  const btn = document.getElementById("copyRedactedBtn");
  btn.textContent = "Copied!";
  setTimeout(() => { btn.textContent = "Copy Clean Output"; }, 1200);
});

const README_BADGE_MD =
  "[![Protected by clawleak](https://img.shields.io/badge/secrets-protected_by_clawleak-10B981)](https://github.com/tranhoangtu-it/clawleak)";
const copyBadgeBtn = document.getElementById("copyBadgeBtn");
if (copyBadgeBtn) {
  copyBadgeBtn.addEventListener("click", async () => {
    await navigator.clipboard.writeText(README_BADGE_MD);
    copyBadgeBtn.textContent = "Badge Markdown Copied!";
    setTimeout(() => { copyBadgeBtn.textContent = "Copy README Security Badge"; }, 1400);
  });
}

document.getElementById("scanBtn").addEventListener("click", () => {
  runScan();
  showStarCta("Found clawleak useful? Support 0-dep offline security:");
});
document.getElementById("scrubBtn").addEventListener("click", runScrub);

downloadBtn.addEventListener("click", () => {
  if (!lastRedacted) return;
  const base = activeLabel.split("/").pop() || "redacted.txt";
  const blob = new Blob([lastRedacted], { type: "text/plain;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `redacted.${base}`;
  a.click();
  URL.revokeObjectURL(a.href);
});

const fileInput = document.getElementById("fileInput");
const dropZone = document.getElementById("dropZone");

function loadFile(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    activeLabel = file.name;
    activeLabelEl.textContent = `${file.name} (local tab only)`;
    editor.value = String(reader.result || "");
    redactedWrap.hidden = true;
    runScan();
    showStarCta("Audited locally with zero uploads — support clawleak on GitHub:");
  };
  reader.readAsText(file);
}

fileInput.addEventListener("change", (e) => loadFile(e.target.files?.[0]));
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  loadFile(e.dataTransfer?.files?.[0]);
});

selectPreset("claudeSettings");
