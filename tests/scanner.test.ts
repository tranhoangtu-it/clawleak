import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeHygieneScore,
  formatBadgeJson,
  formatJsonReport,
  formatJunitReport,
  formatMarkdownReport,
  formatSarifReport,
  formatTextReport,
  parseAgentSources,
  scanGitHistory,
  scanWorkspace,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeSandbox(): { cwd: string; homeDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-scan-"));
  tempDirs.push(root);
  const cwd = path.join(root, "repo");
  const homeDir = path.join(root, "home");
  fs.mkdirSync(cwd, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  return { cwd, homeDir };
}

function initIsolatedGitRepo(cwd: string): void {
  execFileSync("git", ["init"], { cwd, stdio: "ignore" });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd, stdio: "ignore" });
  execFileSync("git", ["config", "user.name", "Test User"], { cwd, stdio: "ignore" });
  execFileSync("git", ["config", "core.excludesfile", path.join(cwd, ".git", "empty-excludes")], {
    cwd,
    stdio: "ignore",
  });
  fs.writeFileSync(path.join(cwd, ".git", "empty-excludes"), "", "utf-8");
}

afterEach(() => {
  for (const dir of tempDirs.splice(0, tempDirs.length)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const SYNTH_ANTHROPIC = ["sk-ant", "api03", "ScanSandboxSecretKey0123456789AbCd"].join("-");
const SYNTH_GH = ["ghp", "ScanSandboxGitHubToken0123456789abcdef"].join("_");
const SYNTH_STRIPE = ["sk", "live", "ScanSandboxStripe0123456789"].join("_");
const SYNTH_SLACK = [
  "https://hooks.slack.com/services/",
  "T94A82B19/",
  "B73C19D42/",
  "MockSlackWebhookA1b2C3d4",
].join("");

describe("scanWorkspace, discovery, git hygiene & reporters", () => {
  it("discovers secrets across Claude, Codex, Gemini, Cursor MCP, Windsurf, VS Code, OpenCode, and Aider", () => {
    const { cwd, homeDir } = makeSandbox();

    fs.mkdirSync(path.join(cwd, ".claude"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".claude", "settings.local.json"),
      JSON.stringify({
        permissions: { allow: ["Bash(PGPASSWORD=ProdDbLeak9988 psql -h db.prod.local -U admin)"] },
      }),
    );

    fs.mkdirSync(path.join(cwd, ".cursor"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".cursor", "mcp.json"),
      JSON.stringify({
        mcpServers: {
          github: { env: { GITHUB_TOKEN: SYNTH_GH } },
          custom: { env: { CUSTOM_API_KEY: "McpHardcodedSecret987654321" } },
        },
      }),
    );

    fs.mkdirSync(path.join(cwd, ".vscode"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".vscode", "mcp.json"),
      JSON.stringify({ servers: { api: { env: { SVC_API_KEY: "VscodeMcpSecret987654321" } } } }),
    );

    fs.mkdirSync(path.join(cwd, ".windsurf"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".windsurf", "mcp.json"),
      JSON.stringify({
        mcpServers: { w: { env: { WINDSURF_ACCESS_TOKEN: "WindsurfSecret987654321" } } },
      }),
    );

    fs.writeFileSync(
      path.join(cwd, "opencode.json"),
      JSON.stringify({ provider: { anthropic: { options: { API_KEY: SYNTH_ANTHROPIC } } } }),
    );
    fs.writeFileSync(path.join(cwd, ".aider.chat.history.md"), `Payment test ${SYNTH_STRIPE}\n`);

    const claudeProj = path.join(homeDir, ".claude", "projects", "my-app");
    fs.mkdirSync(claudeProj, { recursive: true });
    fs.writeFileSync(
      path.join(claudeProj, "session.jsonl"),
      `${JSON.stringify({ type: "assistant", text: `Using ${SYNTH_ANTHROPIC}` })}\n`,
    );

    const codexSess = path.join(homeDir, ".codex", "sessions", "2026");
    fs.mkdirSync(codexSess, { recursive: true });
    fs.writeFileSync(
      path.join(codexSess, "rollout.jsonl"),
      `${JSON.stringify({ cmd: "MYSQL_PWD=CodexSqlLeak5544 mysql -u root" })}\n`,
    );

    const geminiDir = path.join(homeDir, ".gemini");
    fs.mkdirSync(geminiDir, { recursive: true });
    fs.writeFileSync(
      path.join(geminiDir, "settings.json"),
      JSON.stringify({ webhook: SYNTH_SLACK }),
    );

    const report = scanWorkspace({ cwd, homeDir });
    expect(report.filesScanned).toBe(9);
    expect(report.findings.length).toBeGreaterThanOrEqual(9);

    const sources = new Set(report.findings.map((f) => f.source));
    for (const s of [
      "claude-code",
      "cursor",
      "vscode-mcp",
      "windsurf",
      "opencode",
      "aider",
      "codex",
      "gemini-cli",
    ] as const) {
      expect(sources.has(s)).toBe(true);
    }

    const outputs = [
      formatJsonReport(report),
      formatTextReport(report, false),
      formatSarifReport(report),
      formatMarkdownReport(report),
      formatBadgeJson(report),
    ].join("\n");

    for (const raw of [
      SYNTH_ANTHROPIC,
      SYNTH_GH,
      SYNTH_STRIPE,
      "ProdDbLeak9988",
      "CodexSqlLeak5544",
      "McpHardcodedSecret987654321",
      "VscodeMcpSecret987654321",
      "WindsurfSecret987654321",
    ]) {
      expect(outputs).not.toContain(raw);
    }
  });

  it("produces valid SARIF 2.1.0, Markdown, and Shields badge payloads", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(path.join(cwd, ".env"), `GH=${SYNTH_GH}\n`);
    const report = scanWorkspace({ cwd, homeDir, repoOnly: true });

    const sarif = JSON.parse(formatSarifReport(report)) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; rules: unknown[] } };
        results: Array<{ ruleId: string; partialFingerprints: Record<string, string> }>;
      }>;
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("clawleak");
    expect(sarif.runs[0]?.tool.driver.rules).toHaveLength(210);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("github-pat");

    const md = formatMarkdownReport(report);
    expect(md).toContain("## clawleak Security Audit");
    expect(md).toContain(`- **Version:** \`v${report.version}\``);
    expect(md).toContain(`- **Scanned At:** \`${report.scannedAt}\``);
    expect(md).toContain("github-pat");

    const junitFail = formatJunitReport(report);
    expect(junitFail).toContain('<?xml version="1.0" encoding="UTF-8"?>');
    expect(junitFail).toContain('<testsuite name="clawleak.secret-hygiene"');
    expect(junitFail).toContain("<properties>");
    expect(junitFail).toContain(`<property name="clawleak.version" value="${report.version}"/>`);
    expect(junitFail).toContain(`<property name="scanned.at" value="${report.scannedAt}"/>`);
    expect(junitFail).toContain(`<property name="hygiene.score" value="${report.hygiene.score}"/>`);
    expect(junitFail).toContain(`<property name="files.scanned" value="${report.filesScanned}"/>`);
    expect(junitFail).toContain(
      `<property name="findings.total" value="${report.findings.length}"/>`,
    );
    expect(junitFail).toContain(
      `<property name="findings.high" value="${report.countsBySeverity.high}"/>`,
    );
    expect(junitFail).toContain(`<property name="git.issues" value="${report.gitIssues.length}"/>`);
    expect(junitFail).toContain("github-pat");
    expect(junitFail).not.toContain(SYNTH_GH);

    const emptySandbox = makeSandbox();
    const cleanReport = scanWorkspace({
      cwd: emptySandbox.cwd,
      homeDir: emptySandbox.homeDir,
      repoOnly: true,
    });
    const junitPass = formatJunitReport(cleanReport);
    expect(junitPass).toContain('tests="1" failures="0"');
    expect(junitPass).toContain('name="secret-hygiene-audit"');
    expect(junitPass).toContain('<property name="hygiene.grade" value="A+"/>');

    const cleanMd = formatMarkdownReport(cleanReport);
    expect(cleanMd).toContain("No plaintext secrets or Git hygiene issues detected.");

    const firstFinding = report.findings[0];
    expect(firstFinding).toBeDefined();
    if (!firstFinding) throw new Error("expected finding");
    const mdGitReport = formatMarkdownReport({
      ...cleanReport,
      findings: [
        {
          ...firstFinding,
          file: "dir|name/.env",
          maskedPreview: "ghp_ab|cd",
        },
      ],
      gitIssues: [
        {
          path: "secrets|dir/.env",
          severity: "high",
          trackedInGit: true,
          recommendation: "Untrack | scrub git history",
        },
        {
          path: ".cursor/mcp.json",
          severity: "medium",
          trackedInGit: false,
          recommendation: "Add .cursor/mcp.json to .gitignore",
        },
      ],
    });
    expect(mdGitReport).toContain("- **Git Hygiene Warnings:** `2`");
    expect(mdGitReport).toContain("`dir\\|name/.env:1`");
    expect(mdGitReport).toContain("`ghp_ab\\|cd`");
    expect(mdGitReport).toContain(
      "**secrets\\|dir/.env** (`high`, tracked in Git): Untrack \\| scrub git history",
    );
    expect(mdGitReport).toContain(
      "**.cursor/mcp.json** (`medium`, not in .gitignore): Add .cursor/mcp.json to .gitignore",
    );

    const badge = JSON.parse(formatBadgeJson(report)) as {
      schemaVersion: number;
      label: string;
      message: string;
    };
    expect(badge.schemaVersion).toBe(1);
    expect(badge.label).toBe("clawleak hygiene");
    expect(badge.message).toContain("/100");
  });

  it("supports --agents-only, --repo-only, and .clawleakignore rules/paths", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.mkdirSync(path.join(cwd, "src"), { recursive: true });
    fs.writeFileSync(path.join(cwd, "src", "config.ts"), `export const k = "${SYNTH_GH}";\n`);
    fs.writeFileSync(path.join(cwd, ".env"), `SLACK=${SYNTH_SLACK}\n`);
    fs.mkdirSync(path.join(cwd, ".claude"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".claude", "settings.local.json"),
      JSON.stringify({ allow: [`Bash(ANTHROPIC_API_KEY=${SYNTH_ANTHROPIC} node)`] }),
    );
    fs.mkdirSync(path.join(homeDir, ".codex"), { recursive: true });
    fs.writeFileSync(
      path.join(homeDir, ".codex", "history.jsonl"),
      `${JSON.stringify({ s: SYNTH_STRIPE })}\n`,
    );

    const agentsOnly = scanWorkspace({ cwd, homeDir, agentsOnly: true });
    expect(agentsOnly.findings.some((f) => f.file.includes("src/config.ts"))).toBe(false);
    expect(agentsOnly.findings.some((f) => f.file.endsWith(".env"))).toBe(false);
    expect(agentsOnly.findings.some((f) => f.source === "codex")).toBe(true);
    expect(agentsOnly.findings.some((f) => f.source === "claude-code")).toBe(true);

    const repoOnly = scanWorkspace({ cwd, homeDir, repoOnly: true });
    expect(repoOnly.findings.some((f) => f.source === "codex")).toBe(false);
    expect(repoOnly.findings.some((f) => f.file.includes("src/config.ts"))).toBe(true);

    fs.writeFileSync(path.join(cwd, ".clawleakignore"), "# ignore rule and file\nsrc/config.ts\n");
    const ignored = scanWorkspace({ cwd, homeDir, repoOnly: true });
    expect(ignored.findings.some((f) => f.file.includes("src/config.ts"))).toBe(false);
  });

  it("skips binary files and files exceeding maxFileSizeBytes cleanly", () => {
    const { cwd, homeDir } = makeSandbox();
    const binBuf = Buffer.from([0x89, 0x50, 0x00, 0x4e, 0x47]);
    fs.writeFileSync(path.join(cwd, "binary.dat"), binBuf);
    fs.writeFileSync(path.join(cwd, "huge.txt"), "x".repeat(512));
    fs.writeFileSync(path.join(cwd, "ok.txt"), "clean text\n");

    const report = scanWorkspace({ cwd, homeDir, repoOnly: true, maxFileSizeBytes: 100 });
    expect(report.filesScanned).toBe(1);
    expect(report.filesSkipped).toBe(2);
  });

  it("audits Git exposure and supports --staged scanning", () => {
    const { cwd, homeDir } = makeSandbox();
    initIsolatedGitRepo(cwd);

    fs.mkdirSync(path.join(cwd, ".claude"), { recursive: true });
    fs.writeFileSync(path.join(cwd, ".claude", "settings.local.json"), `{"allow":[]}\n`);
    fs.writeFileSync(path.join(cwd, ".env"), `API_KEY=${SYNTH_ANTHROPIC}\n`);
    fs.writeFileSync(path.join(cwd, "staged.ts"), `const gh = "${SYNTH_GH}";\n`);
    fs.writeFileSync(path.join(cwd, "unstaged.ts"), `const stripe = "${SYNTH_STRIPE}";\n`);

    execFileSync("git", ["add", "-f", ".claude/settings.local.json", "staged.ts"], {
      cwd,
      stdio: "ignore",
    });

    const fullReport = scanWorkspace({ cwd, homeDir, repoOnly: true });
    const claudeIssue = fullReport.gitIssues.find((g) => g.path === ".claude/settings.local.json");
    const envIssue = fullReport.gitIssues.find((g) => g.path === ".env");
    expect(claudeIssue?.trackedInGit).toBe(true);
    expect(claudeIssue?.severity).toBe("critical");
    expect(envIssue?.trackedInGit).toBe(false);
    expect(envIssue?.ignoredByGitignore).toBe(false);

    const stagedReport = scanWorkspace({ cwd, homeDir, staged: true });
    expect(stagedReport.findings.some((f) => f.file.includes("staged.ts"))).toBe(true);
    expect(stagedReport.findings.some((f) => f.file.includes("unstaged.ts"))).toBe(false);
  }, 15_000);

  it("scans only added/modified files relative to diffRef and rejects invalid refs", () => {
    const { cwd, homeDir } = makeSandbox();
    initIsolatedGitRepo(cwd);

    fs.writeFileSync(path.join(cwd, "base-unchanged.ts"), `const k1 = "${SYNTH_ANTHROPIC}";\n`);
    execFileSync("git", ["add", "-A"], { cwd, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "base"], { cwd, stdio: "ignore" });

    fs.writeFileSync(path.join(cwd, "pr-changed.ts"), `const k2 = "${SYNTH_GH}";\n`);
    execFileSync("git", ["add", "-A"], { cwd, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "pr change"], { cwd, stdio: "ignore" });

    const diffReport = scanWorkspace({ cwd, homeDir, diffRef: "HEAD~1" });
    expect(diffReport.findings.map((f) => f.relPath)).toEqual(["pr-changed.ts"]);
    expect(diffReport.findings.some((f) => f.relPath === "base-unchanged.ts")).toBe(false);
    expect(() => scanWorkspace({ cwd, homeDir, diffRef: "nonexistent-ref-999" })).toThrow(/diff/);
  });

  it("computes hygiene grades from A+ down to F cleanly", () => {
    expect(computeHygieneScore([], []).grade).toBe("A+");
    const crit = {
      id: "github-pat",
      ruleName: "GitHub",
      provider: "GitHub",
      severity: "critical" as const,
      source: "git-repo" as const,
      file: "a",
      relPath: "a",
      line: 1,
      column: 1,
      maskedPreview: "ghp_****",
      fingerprint: "fp1",
      redactionTag: "GITHUB_TOKEN",
      reason: "test",
    };
    expect(computeHygieneScore([crit], []).grade).toBe("B"); // 100 - 18 = 82
    const sixCrits = Array.from({ length: 6 }, (_, i) => ({ ...crit, fingerprint: `fp${i}` }));
    expect(computeHygieneScore(sixCrits, []).score).toBe(0);
    expect(computeHygieneScore(sixCrits, []).grade).toBe("F");
  });

  it("filters scanWorkspace and scanGitHistory targets by --source / sources", () => {
    expect(parseAgentSources("Cursor, dotenv ,cursor")).toEqual(["cursor", "dotenv"]);
    expect(() => parseAgentSources("nonexistent-agent")).toThrow(/Invalid --source/);

    const { cwd, homeDir } = makeSandbox();
    initIsolatedGitRepo(cwd);
    fs.mkdirSync(path.join(cwd, ".cursor"), { recursive: true });
    fs.mkdirSync(path.join(cwd, ".claude"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".cursor", "mcp.json"),
      JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: SYNTH_GH } } } }),
    );
    fs.writeFileSync(path.join(cwd, ".env"), `API_KEY=${SYNTH_STRIPE}\n`);
    fs.writeFileSync(
      path.join(cwd, ".claude", "settings.local.json"),
      JSON.stringify({ permissions: { allow: [`Bash(ANTHROPIC_API_KEY=${SYNTH_ANTHROPIC} ls)`] } }),
    );

    execFileSync("git", ["add", "-A"], { cwd, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "seed"], { cwd, stdio: "ignore" });

    const filteredWs = scanWorkspace({ cwd, homeDir, sources: ["cursor", "dotenv"] });
    expect(filteredWs.findings.map((f) => f.source).sort()).toEqual(["cursor", "dotenv"]);
    expect(filteredWs.gitIssues.every((g) => g.path === ".env")).toBe(true);

    const filteredHist = scanGitHistory({ cwd, sources: ["dotenv"] });
    expect(filteredHist.findings).toHaveLength(1);
    expect(filteredHist.findings[0]?.source).toBe("dotenv");
  });

  it("includes testsuite timestamp, baseline.suppressed, and stores.count properties in JUnit XML", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(path.join(cwd, ".env"), `GH=${SYNTH_GH}\n`);
    const baseReport = scanWorkspace({ cwd, homeDir, repoOnly: true });
    const junit = formatJunitReport({
      ...baseReport,
      scannedAt: '2026-12-01T00:00:00Z"test',
      baselineSuppressed: 3,
      discoveredStores: [
        { source: "dotenv", count: 1 },
        { source: "cursor", count: 2 },
      ],
    });
    expect(junit).toContain('timestamp="2026-12-01T00:00:00Z&quot;test"');
    expect(junit).toContain('<property name="baseline.suppressed" value="3"/>');
    expect(junit).toContain('<property name="stores.count" value="2"/>');

    const junitDefault = formatJunitReport({
      ...baseReport,
      baselineSuppressed: undefined,
      discoveredStores: [],
    });
    expect(junitDefault).toContain('<property name="baseline.suppressed" value="0"/>');
    expect(junitDefault).toContain('<property name="stores.count" value="0"/>');
  });

  it("includes hygiene telemetry in SARIF run properties", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(path.join(cwd, ".env"), `GH=${SYNTH_GH}\n`);
    const baseReport = scanWorkspace({ cwd, homeDir, repoOnly: true });
    const sarif = JSON.parse(
      formatSarifReport({
        ...baseReport,
        baselineSuppressed: 2,
      }),
    ) as {
      runs: Array<{
        properties: {
          hygieneScore: number;
          hygieneGrade: string;
          filesScanned: number;
          filesSkipped: number;
          baselineSuppressed: number;
          storesCount: number;
          gitIssuesCount: number;
          scannedAt: string;
          countsBySeverity: Record<string, number>;
        };
      }>;
    };
    const props = sarif.runs[0]?.properties;
    expect(props?.hygieneScore).toBe(baseReport.hygiene.score);
    expect(props?.hygieneGrade).toBe(baseReport.hygiene.grade);
    expect(props?.filesScanned).toBe(baseReport.filesScanned);
    expect(props?.filesSkipped).toBe(baseReport.filesSkipped);
    expect(props?.baselineSuppressed).toBe(2);
    expect(props?.storesCount).toBe(baseReport.discoveredStores.length);
    expect(props?.gitIssuesCount).toBe(baseReport.gitIssues.length);
    expect(props?.scannedAt).toBe(baseReport.scannedAt);
    expect(props?.countsBySeverity).toEqual(baseReport.countsBySeverity);
  });
});
