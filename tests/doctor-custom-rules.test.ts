import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  classifyPathSource,
  cleanFiles,
  discoverScanTargets,
  filterDoctorChecks,
  formatDoctorReport,
  formatSarifReport,
  installGuards,
  loadCustomRules,
  runDoctor,
  scanWorkspace,
  shouldFailDoctor,
} from "../src/index.js";

const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.cjs");
const tempDirs: string[] = [];

function makeSandbox(): { cwd: string; homeDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-v11-"));
  tempDirs.push(root);
  const cwd = path.join(root, "repo");
  const homeDir = path.join(root, "home");
  fs.mkdirSync(cwd, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  return { cwd, homeDir };
}

afterEach(() => {
  for (const dir of tempDirs.splice(0, tempDirs.length)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const SYNTH_INTERNAL = ["acmetok", "prod9988776655443322"].join("_");
const SYNTH_GH = ["ghp", "V11CliDoctorToken0123456789abcdef012"].join("_");

describe("v1.1.0 Cline/Continue/Zed discovery, custom rules, and doctor audit", () => {
  it("classifies and discovers Cline, Continue, and Zed config stores", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(path.join(cwd, ".clinerules"), `API_KEY=${SYNTH_INTERNAL}\n`);
    fs.mkdirSync(path.join(cwd, ".continue"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".continue", "config.yaml"),
      `models:\n  - apiKey: "${SYNTH_INTERNAL}"\n`,
    );
    fs.mkdirSync(path.join(cwd, ".zed"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".zed", "settings.json"),
      JSON.stringify({ context_servers: { custom: { settings: { api_key: SYNTH_INTERNAL } } } }),
    );
    const homeContinue = path.join(homeDir, ".continue", "config.json");
    fs.mkdirSync(path.dirname(homeContinue), { recursive: true });
    fs.writeFileSync(homeContinue, JSON.stringify({ env: { GITHUB_TOKEN: SYNTH_GH } }));

    expect(classifyPathSource(path.join(cwd, ".clinerules"))).toBe("cline");
    expect(classifyPathSource(path.join(cwd, ".continue", "config.yaml"))).toBe("continue");
    expect(classifyPathSource(path.join(cwd, ".zed", "settings.json"))).toBe("zed");

    const targets = discoverScanTargets({ cwd, homeDir });
    const sources = new Set(targets.map((t) => t.source));
    expect(sources.has("cline")).toBe(true);
    expect(sources.has("continue")).toBe(true);
    expect(sources.has("zed")).toBe(true);

    const report = scanWorkspace({ cwd, homeDir, agentsOnly: true });
    expect(report.countsBySource.continue).toBeGreaterThanOrEqual(1);
    expect(report.countsBySource.cline).toBeGreaterThanOrEqual(1);
    expect(report.findings.some((f) => f.source === "continue" && f.id === "github-pat")).toBe(
      true,
    );
  });

  it("loads .clawleak.rules.json for scan, clean, and SARIF output", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(
      path.join(cwd, ".clawleak.rules.json"),
      JSON.stringify({
        rules: [
          {
            id: "acme-internal-token",
            name: "Acme Internal Token",
            provider: "Acme Corp",
            severity: "critical",
            pattern: "acmetok_[a-z0-9]{16,32}",
            redactionTag: "ACME_TOKEN",
            description: "Detects Acme Corp bearer credentials.",
          },
        ],
      }),
    );
    const zedFile = path.join(cwd, ".zed", "settings.json");
    fs.mkdirSync(path.dirname(zedFile), { recursive: true });
    fs.writeFileSync(zedFile, JSON.stringify({ env: { ACME_API_KEY: SYNTH_INTERNAL } }));

    const loaded = loadCustomRules(cwd);
    expect(loaded).toHaveLength(1);
    expect(loaded[0]?.id).toBe("acme-internal-token");

    const report = scanWorkspace({ cwd, homeDir, repoOnly: true });
    const acmeFinding = report.findings.find((f) => f.id === "acme-internal-token");
    expect(acmeFinding).toBeDefined();
    expect(acmeFinding?.provider).toBe("Acme Corp");
    expect(acmeFinding?.maskedPreview).not.toContain("prod9988776655443322");

    const sarif = JSON.parse(formatSarifReport(report, loaded)) as {
      runs: Array<{ tool: { driver: { rules: Array<{ id: string }> } } }>;
    };
    const driverRuleIds = sarif.runs[0]?.tool.driver.rules.map((r) => r.id) ?? [];
    expect(driverRuleIds).toContain("acme-internal-token");

    const cleaned = cleanFiles({ cwd, homeDir, write: true, backup: false });
    expect(cleaned.totalRedactions).toBeGreaterThanOrEqual(1);
    expect(fs.readFileSync(zedFile, "utf-8")).toContain("[REDACTED:ACME_TOKEN]");
    expect(scanWorkspace({ cwd, homeDir, repoOnly: true }).findings).toHaveLength(0);
  });

  it("rejects missing or invalid custom rules files with descriptive errors", () => {
    const { cwd } = makeSandbox();
    expect(() => loadCustomRules(cwd, "missing.rules.json")).toThrow(/not found/i);

    const badJson = path.join(cwd, "bad.json");
    fs.writeFileSync(badJson, "{ not json");
    expect(() => loadCustomRules(cwd, "bad.json")).toThrow(/Invalid JSON/i);

    const badSev = path.join(cwd, "bad-sev.json");
    fs.writeFileSync(
      badSev,
      JSON.stringify([{ id: "bad-rule", severity: "extreme", pattern: "foo_[0-9]+" }]),
    );
    expect(() => loadCustomRules(cwd, "bad-sev.json")).toThrow(/invalid severity/i);
  });

  it("audits hooks, gitignore, tracked secrets, and credential permissions via runDoctor", () => {
    const { cwd, homeDir } = makeSandbox();
    execFileSync("git", ["init"], { cwd, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd, stdio: "ignore" });

    // Create tracked .env and world-readable auth file
    fs.writeFileSync(path.join(cwd, ".env"), "TEST_VAR=1\n");
    execFileSync("git", ["add", ".env"], { cwd, stdio: "ignore" });

    const codexAuth = path.join(homeDir, ".codex", "auth.json");
    fs.mkdirSync(path.dirname(codexAuth), { recursive: true });
    fs.writeFileSync(codexAuth, JSON.stringify({ OPENAI_API_KEY: "placeholder" }));

    const warnReport = runDoctor({
      cwd,
      homeDir,
      statModeProvider: () => 0o100644,
    });
    expect(warnReport.summary.errors).toBeGreaterThanOrEqual(1);
    expect(shouldFailDoctor(warnReport, "error")).toBe(true);
    expect(shouldFailDoctor(warnReport, "warning")).toBe(true);
    expect(formatDoctorReport(warnReport)).toContain("[ERR ]");
    const issuesOnly = filterDoctorChecks(warnReport, true);
    expect(issuesOnly.checks.length).toBeGreaterThanOrEqual(1);
    expect(issuesOnly.checks.every((c) => c.status !== "ok")).toBe(true);
    expect(issuesOnly.summary).toEqual(warnReport.summary);

    // Remediate: untrack .env, install guards, harden permissions
    execFileSync("git", ["rm", "--cached", ".env"], { cwd, stdio: "ignore" });
    installGuards({ cwd, commandPrefix: "clawleak" });

    const cleanReport = runDoctor({
      cwd,
      homeDir,
      statModeProvider: () => 0o100600,
    });
    expect(cleanReport.summary.errors).toBe(0);
    expect(cleanReport.summary.warnings).toBe(0);
    expect(cleanReport.summary.ok).toBe(4);
    expect(shouldFailDoctor(cleanReport, "warning")).toBe(false);
    const cleanIssuesOnly = filterDoctorChecks(cleanReport, true);
    expect(cleanIssuesOnly.checks).toHaveLength(0);
    expect(formatDoctorReport(cleanIssuesOnly)).toContain("No warning or error checks to display.");
  }, 15_000);

  it("runs compiled CLI doctor and --rules subcommands end-to-end", () => {
    const { cwd, homeDir } = makeSandbox();
    execFileSync("git", ["init"], { cwd, stdio: "ignore" });

    const docWarn = spawnSync(
      "node",
      [CLI_PATH, "doctor", "--cwd", cwd, "--home", homeDir, "--fail-on", "warning", "--json"],
      { encoding: "utf-8" },
    );
    expect(docWarn.status).toBe(1);
    const parsedDoc = JSON.parse(docWarn.stdout) as { summary: { warnings: number } };
    expect(parsedDoc.summary.warnings).toBeGreaterThanOrEqual(2);

    const docOnlyIssues = spawnSync(
      "node",
      [CLI_PATH, "doctor", "--cwd", cwd, "--home", homeDir, "--only-issues", "--json"],
      { encoding: "utf-8" },
    );
    expect(docOnlyIssues.status).toBe(0);
    const parsedIssues = JSON.parse(docOnlyIssues.stdout) as {
      checks: Array<{ status: string }>;
      summary: { ok: number; warnings: number };
    };
    expect(parsedIssues.checks.length).toBeGreaterThanOrEqual(2);
    expect(parsedIssues.checks.every((c) => c.status !== "ok")).toBe(true);
    expect(parsedIssues.summary.ok).toBeGreaterThanOrEqual(1);

    const docExcludeFailOn = spawnSync(
      "node",
      [
        CLI_PATH,
        "doctor",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--exclude-check",
        "git-pre-commit-hook,claude-pretooluse-hook,credential-permissions",
        "--fail-on",
        "warning",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(docExcludeFailOn.status).toBe(0);
    const parsedExcluded = JSON.parse(docExcludeFailOn.stdout) as {
      checks: Array<{ id: string }>;
      summary: { ok: number; warnings: number; errors: number };
    };
    expect(parsedExcluded.checks.map((c) => c.id)).toEqual(["gitignore-hygiene"]);
    expect(parsedExcluded.summary).toEqual({ ok: 1, warnings: 0, errors: 0 });

    const docOnlyCheck = spawnSync(
      "node",
      [
        CLI_PATH,
        "doctor",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--only-check",
        "gitignore-hygiene,git-pre-commit-hook",
        "--exclude-check",
        "git-pre-commit-hook",
        "--fail-on",
        "warning",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(docOnlyCheck.status).toBe(0);
    const parsedOnly = JSON.parse(docOnlyCheck.stdout) as {
      checks: Array<{ id: string }>;
      summary: { ok: number; warnings: number; errors: number };
    };
    expect(parsedOnly.checks.map((c) => c.id)).toEqual(["gitignore-hygiene"]);
    expect(parsedOnly.summary).toEqual({ ok: 1, warnings: 0, errors: 0 });

    const docErr = spawnSync(
      "node",
      [CLI_PATH, "doctor", "--cwd", cwd, "--home", homeDir, "--fail-on", "error"],
      { encoding: "utf-8" },
    );
    expect(docErr.status).toBe(0);
    expect(docErr.stdout).toContain("clawleak doctor");

    // Verify --rules propagates to `rules --json`, `scan --sarif`, and `clean --write`
    const customFile = path.join(cwd, "custom-team.json");
    fs.writeFileSync(
      customFile,
      JSON.stringify([
        {
          id: "team-vault-token",
          provider: "TeamVault",
          severity: "high",
          pattern: "acmetok_[a-z0-9]{16,32}",
          redactionTag: "TEAM_VAULT",
        },
      ]),
    );
    const zedSettings = path.join(cwd, ".zed", "settings.json");
    fs.mkdirSync(path.dirname(zedSettings), { recursive: true });
    fs.writeFileSync(zedSettings, JSON.stringify({ env: { TOKEN: SYNTH_INTERNAL } }));

    const rulesRes = spawnSync(
      "node",
      [CLI_PATH, "rules", "--cwd", cwd, "--rules", customFile, "--json"],
      { encoding: "utf-8" },
    );
    expect(rulesRes.status).toBe(0);
    expect((JSON.parse(rulesRes.stdout) as { count: number }).count).toBe(221);

    const onlyCustomRes = spawnSync(
      "node",
      [CLI_PATH, "rules", "--cwd", cwd, "--rules", customFile, "--only-custom", "--json"],
      { encoding: "utf-8" },
    );
    expect(onlyCustomRes.status).toBe(0);
    const onlyCustomPayload = JSON.parse(onlyCustomRes.stdout) as {
      count: number;
      rules: Array<{ id: string }>;
    };
    expect(onlyCustomPayload.count).toBe(1);
    expect(onlyCustomPayload.rules.map((r) => r.id)).toEqual(["team-vault-token"]);

    const sarifRes = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--rules", customFile, "--sarif"],
      { encoding: "utf-8" },
    );
    expect(sarifRes.status).toBe(0);
    expect(sarifRes.stdout).toContain("team-vault-token");

    const cleanRes = spawnSync(
      "node",
      [
        CLI_PATH,
        "clean",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--rules",
        customFile,
        "--write",
        "--no-backup",
      ],
      { encoding: "utf-8" },
    );
    expect(cleanRes.status).toBe(0);
    expect(fs.readFileSync(zedSettings, "utf-8")).toContain("[REDACTED:TEAM_VAULT]");
  }, 15_000);

  it("supports custom rules dry-run clean across Cline and Continue JSON configs", () => {
    const { cwd, homeDir } = makeSandbox();
    const customFile = path.join(cwd, "custom.rules.json");
    fs.writeFileSync(
      customFile,
      JSON.stringify([
        {
          id: "acme-dryrun-key",
          severity: "high",
          pattern: "acmetok_[a-z0-9]{16,32}",
          redactionTag: "ACME_DRY",
        },
      ]),
    );
    const clineMcp = path.join(cwd, ".cline", "mcp_settings.json");
    fs.mkdirSync(path.dirname(clineMcp), { recursive: true });
    fs.writeFileSync(
      clineMcp,
      JSON.stringify({ mcpServers: { s: { env: { K: SYNTH_INTERNAL } } } }),
    );

    const dry = cleanFiles({ cwd, homeDir, rulesFile: customFile, write: false });
    expect(dry.dryRun).toBe(true);
    expect(dry.totalRedactions).toBeGreaterThanOrEqual(1);
    expect(fs.readFileSync(clineMcp, "utf-8")).toContain(SYNTH_INTERNAL);

    const applied = cleanFiles({ cwd, homeDir, rulesFile: customFile, write: true, backup: false });
    expect(applied.dryRun).toBe(false);
    expect(fs.readFileSync(clineMcp, "utf-8")).toContain("[REDACTED:ACME_DRY]");
  });

  it("warns in runDoctor when ~/.claude/.credentials.json has broad permissions", () => {
    const { cwd, homeDir } = makeSandbox();
    const credsPath = path.join(homeDir, ".claude", ".credentials.json");
    fs.mkdirSync(path.dirname(credsPath), { recursive: true });
    fs.writeFileSync(credsPath, JSON.stringify({ claudeAiOauth: { accessToken: "demo" } }));

    const report = runDoctor({
      cwd,
      homeDir,
      statModeProvider: (absPath) => (absPath === credsPath ? 0o100644 : undefined),
    });
    const permCheck = report.checks.find((c) => c.id === "credential-permissions");
    expect(permCheck?.status).toBe("warning");
    expect(permCheck?.detail).toContain(".claude/.credentials.json");
  });
});
