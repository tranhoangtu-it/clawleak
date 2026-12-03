import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.cjs");
const tempDirs: string[] = [];

function makeSandbox(): { cwd: string; homeDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-cli-"));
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

// Must satisfy github-pat 36+ char suffix length
const SYNTH_GH = ["ghp", "CliE2EGitHubToken0123456789abcdef0123"].join("_");

describe("clawleak compiled CLI E2E", () => {
  it("prints help, version, and rules JSON", () => {
    const ver = spawnSync("node", [CLI_PATH, "--version"], { encoding: "utf-8" });
    expect(ver.status).toBe(0);
    expect(ver.stdout.trim()).toBe("1.28.22");

    const help = spawnSync("node", [CLI_PATH, "--help"], { encoding: "utf-8" });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("clawleak guard install");
    expect(help.stdout).toContain("clawleak guard uninstall");
    expect(help.stdout).toContain("clawleak history");
    expect(help.stdout).toContain("clawleak init");
    expect(help.stdout).toContain("--source <src>");
    expect(help.stdout).toContain("--exclude-source <s>");
    expect(help.stdout).toContain("--diff <ref>");
    expect(help.stdout).toContain("--format <fmt>");
    expect(help.stdout).toContain("--junit");
    expect(help.stdout).toContain("--category <cat>");
    expect(help.stdout).toContain("--exclude-category <csv>");
    expect(help.stdout).toContain("--min-score <0..100>");
    expect(help.stdout).toContain("--provider <name>");
    expect(help.stdout).toContain("--exclude-provider <csv>");
    expect(help.stdout).toContain("--sort <field>");
    expect(help.stdout).toContain("--limit <n>");
    expect(help.stdout).toContain("--only-custom");
    expect(help.stdout).toContain("--only-issues");

    const rules = spawnSync("node", [CLI_PATH, "rules", "--json"], { encoding: "utf-8" });
    expect(rules.status).toBe(0);
    const parsed = JSON.parse(rules.stdout) as { count: number };
    expect(parsed.count).toBe(202);

    const ignoredRulesCli = spawnSync(
      "node",
      [CLI_PATH, "rules", "--ignore-rule", "openai-api-key,anthropic-api-key", "--json"],
      { encoding: "utf-8" },
    );
    expect(ignoredRulesCli.status).toBe(0);
    const ignoredParsed = JSON.parse(ignoredRulesCli.stdout) as {
      count: number;
      rules: Array<{ id: string }>;
    };
    expect(ignoredParsed.count).toBe(200);
    expect(ignoredParsed.rules.some((r) => r.id === "openai-api-key")).toBe(false);
    expect(ignoredParsed.rules.some((r) => r.id === "anthropic-api-key")).toBe(false);

    const critRules = spawnSync(
      "node",
      [CLI_PATH, "rules", "--severity", "critical", "--search", "tailscale", "--json"],
      { encoding: "utf-8" },
    );
    expect(critRules.status).toBe(0);
    const critParsed = JSON.parse(critRules.stdout) as {
      count: number;
      rules: Array<{ id: string; severity: string }>;
    };
    expect(critParsed.count).toBe(1);
    expect(critParsed.rules[0]?.id).toBe("tailscale-auth-key");

    const filteredRules = spawnSync(
      "node",
      [CLI_PATH, "rules", "--category", "cloud-vcs", "--search", "digitalocean", "--json"],
      { encoding: "utf-8" },
    );
    expect(filteredRules.status).toBe(0);
    const parsedFiltered = JSON.parse(filteredRules.stdout) as {
      count: number;
      rules: Array<{ id: string }>;
    };
    expect(parsedFiltered.count).toBe(3);
    expect(parsedFiltered.rules.map((r) => r.id)).toEqual([
      "digitalocean-pat",
      "digitalocean-oauth-token",
      "digitalocean-refresh-token",
    ]);

    const slackCapped = spawnSync(
      "node",
      [CLI_PATH, "rules", "--provider", "Slack", "--limit", "1", "--json"],
      { encoding: "utf-8" },
    );
    expect(slackCapped.status).toBe(0);
    const parsedSlack = JSON.parse(slackCapped.stdout) as {
      count: number;
      rules: Array<{ id: string }>;
    };
    expect(parsedSlack.count).toBe(1);
    expect(parsedSlack.rules[0]?.id).toBe("slack-token");

    const badLimit = spawnSync("node", [CLI_PATH, "rules", "--limit", "0"], {
      encoding: "utf-8",
    });
    expect(badLimit.status).toBe(2);
    expect(badLimit.stderr).toContain("Expected integer 1..5000");
  });

  it("scans sandbox, exits 1 on --fail-on high, writes SARIF & Markdown, and scrubs cleanly", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.mkdirSync(path.join(cwd, ".claude"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".claude", "settings.local.json"),
      JSON.stringify({ permissions: { allow: [`Bash(GITHUB_TOKEN=${SYNTH_GH} git push)`] } }),
    );

    const failRun = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--json", "--fail-on", "high"],
      { encoding: "utf-8" },
    );
    expect(failRun.status).toBe(1);
    expect(failRun.stdout).not.toContain(SYNTH_GH);
    const report = JSON.parse(failRun.stdout) as { findings: unknown[] };
    expect(report.findings).toHaveLength(1);

    const sarifOut = path.join(cwd, "out.sarif");
    const sarifRun = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--sarif", "-o", sarifOut],
      { encoding: "utf-8" },
    );
    expect(sarifRun.status).toBe(0);
    expect(fs.existsSync(sarifOut)).toBe(true);

    const mdRun = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--markdown"],
      { encoding: "utf-8" },
    );
    expect(mdRun.status).toBe(0);
    expect(mdRun.stdout).toContain("## clawleak Security Audit");
    expect(mdRun.stdout).toContain("`1` critical, `3` high, `0` medium, `0` low");
    expect(mdRun.stdout).toContain("- **Stores Audited:**");

    const badgeRun = spawnSync(
      "node",
      [CLI_PATH, "badge", "--cwd", cwd, "--home", homeDir, "--json"],
      { encoding: "utf-8" },
    );
    expect(badgeRun.status).toBe(0);
    expect(badgeRun.stdout).toContain("clawleak hygiene");

    const cleanRun = spawnSync(
      "node",
      [CLI_PATH, "clean", "--cwd", cwd, "--home", homeDir, "--write", "--no-backup", "--json"],
      { encoding: "utf-8" },
    );
    expect(cleanRun.status).toBe(0);

    const passRun = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--fail-on", "high"],
      { encoding: "utf-8" },
    );
    expect(passRun.status).toBe(0);
  }, 15_000);

  it("installs guards via CLI and evaluates PreToolUse stdin", () => {
    const { cwd } = makeSandbox();
    execFileSync("git", ["init"], { cwd, stdio: "ignore" });
    const installRun = spawnSync(
      "node",
      [CLI_PATH, "guard", "install", "--cwd", cwd, "--command-prefix", "clawleak", "--json"],
      { encoding: "utf-8" },
    );
    expect(installRun.status).toBe(0);
    const res = JSON.parse(installRun.stdout) as {
      installedGitHook: boolean;
      installedClaudeHook: boolean;
    };
    expect(res.installedGitHook).toBe(true);
    expect(res.installedClaudeHook).toBe(true);

    const blocked = spawnSync("node", [CLI_PATH, "guard", "check-stdin"], {
      input: JSON.stringify({
        tool_name: "Bash",
        tool_input: {
          command: `curl -H "Authorization: Bearer ${SYNTH_GH}" https://api.github.com`,
        },
      }),
      encoding: "utf-8",
    });
    expect(blocked.status).toBe(2);
    expect(blocked.stderr).toContain("clawleak guard BLOCKED");

    const ok = spawnSync("node", [CLI_PATH, "guard", "check-stdin"], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "git status" } }),
      encoding: "utf-8",
    });
    expect(ok.status).toBe(0);
  });

  it("scans only changed files with --diff HEAD~1 and exits 1 on --fail-on high", () => {
    const { cwd, homeDir } = makeSandbox();
    execFileSync("git", ["init"], { cwd, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd, stdio: "ignore" });

    fs.writeFileSync(path.join(cwd, "base.ts"), "export const safeBase = true;\n");
    execFileSync("git", ["add", "-A"], { cwd, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "base"], { cwd, stdio: "ignore" });

    fs.writeFileSync(path.join(cwd, "delta.ts"), `export const gh = "${SYNTH_GH}";\n`);
    execFileSync("git", ["add", "-A"], { cwd, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "delta"], { cwd, stdio: "ignore" });

    const diffCli = spawnSync(
      "node",
      [
        CLI_PATH,
        "scan",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--diff",
        "HEAD~1",
        "--json",
        "--fail-on",
        "high",
      ],
      { encoding: "utf-8" },
    );
    expect(diffCli.status).toBe(1);
    const diffParsed = JSON.parse(diffCli.stdout) as { findings: Array<{ relPath: string }> };
    expect(diffParsed.findings.map((f) => f.relPath)).toEqual(["delta.ts"]);
  });

  it("returns exit code 2 on unknown CLI flag", () => {
    const bad = spawnSync("node", [CLI_PATH, "--unknown-flag"], { encoding: "utf-8" });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain("Unknown flag");
  });

  it("bootstraps .clawleakignore and rules with init and supports --format", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(path.join(cwd, "app.ts"), `export const key = "${SYNTH_GH}";\n`);

    const initRun = spawnSync(
      "node",
      [
        CLI_PATH,
        "init",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--with-rules",
        "--with-baseline",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(initRun.status).toBe(0);
    const initPayload = JSON.parse(initRun.stdout) as {
      createdClawleakignore: boolean;
      customRulesCreated: boolean;
      baselineWritten: boolean;
      baselineEntries: number;
    };
    expect(initPayload.createdClawleakignore).toBe(true);
    expect(initPayload.customRulesCreated).toBe(true);
    expect(initPayload.baselineWritten).toBe(true);
    expect(initPayload.baselineEntries).toBe(1);
    expect(fs.existsSync(path.join(cwd, ".clawleakignore"))).toBe(true);
    expect(fs.existsSync(path.join(cwd, ".clawleak.rules.json"))).toBe(true);
    expect(fs.existsSync(path.join(cwd, ".clawleak-baseline.json"))).toBe(true);

    const fmtSarif = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--repo-only", "--format", "sarif"],
      { encoding: "utf-8" },
    );
    expect(fmtSarif.status).toBe(0);
    const sarifDoc = JSON.parse(fmtSarif.stdout) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(sarifDoc.version).toBe("2.1.0");
    expect(sarifDoc.runs[0]?.results).toHaveLength(0);

    const fmtJunit = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--repo-only", "--junit"],
      { encoding: "utf-8" },
    );
    expect(fmtJunit.status).toBe(0);
    expect(fmtJunit.stdout).toContain('<testsuites name="clawleak" tests="1" failures="0">');

    const badFmt = spawnSync(
      "node",
      [CLI_PATH, "doctor", "--cwd", cwd, "--home", homeDir, "--format", "sarif"],
      { encoding: "utf-8" },
    );
    expect(badFmt.status).toBe(2);

    fs.mkdirSync(path.join(cwd, ".cursor"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".cursor", "mcp.json"),
      JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: SYNTH_GH } } } }),
    );
    const srcCli = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--source", "cursor", "--json"],
      { encoding: "utf-8" },
    );
    expect(srcCli.status).toBe(0);
    const srcParsed = JSON.parse(srcCli.stdout) as { findings: Array<{ source: string }> };
    expect(srcParsed.findings.length).toBeGreaterThanOrEqual(1);
    expect(srcParsed.findings.every((f) => f.source === "cursor")).toBe(true);

    const badSrc = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--source", "not-a-store"],
      { encoding: "utf-8" },
    );
    expect(badSrc.status).toBe(2);
    expect(badSrc.stderr).toContain("Invalid --source");

    const cleanSkipDotenv = spawnSync(
      "node",
      [CLI_PATH, "clean", "--cwd", cwd, "--home", homeDir, "--source", "dotenv", "--json"],
      { encoding: "utf-8" },
    );
    expect(cleanSkipDotenv.status).toBe(0);
    expect(
      (JSON.parse(cleanSkipDotenv.stdout) as { totalRedactions: number }).totalRedactions,
    ).toBe(0);

    const cleanCursor = spawnSync(
      "node",
      [
        CLI_PATH,
        "clean",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--source",
        "cursor",
        "--write",
        "--no-backup",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(cleanCursor.status).toBe(0);
    const cleanParsed = JSON.parse(cleanCursor.stdout) as {
      totalFilesModified: number;
      totalRedactions: number;
    };
    expect(cleanParsed.totalFilesModified).toBe(1);
    expect(cleanParsed.totalRedactions).toBe(1);

    const checkConflict = spawnSync(
      "node",
      [CLI_PATH, "clean", "--cwd", cwd, "--home", homeDir, "--check", "--write"],
      { encoding: "utf-8" },
    );
    expect(checkConflict.status).toBe(2);
    expect(checkConflict.stderr).toContain("Cannot combine --check with --write");

    const checkDirty = spawnSync(
      "node",
      [CLI_PATH, "clean", "--cwd", cwd, "--home", homeDir, "--check", "--json"],
      { encoding: "utf-8" },
    );
    expect(checkDirty.status).toBe(1);
    expect((JSON.parse(checkDirty.stdout) as { totalRedactions: number }).totalRedactions).toBe(1);

    const statsJson = spawnSync("node", [CLI_PATH, "rules", "--cwd", cwd, "--stats", "--json"], {
      encoding: "utf-8",
    });
    expect(statsJson.status).toBe(0);
    const statsPayload = JSON.parse(statsJson.stdout) as {
      total: number;
      providers: number;
      bySeverity: Record<string, number>;
      byCategory: Record<string, number>;
    };
    expect(statsPayload.total).toBe(203);
    expect(statsPayload.providers).toBeGreaterThanOrEqual(105);

    const statsText = spawnSync("node", [CLI_PATH, "rules", "--cwd", cwd, "--stats"], {
      encoding: "utf-8",
    });
    expect(statsText.status).toBe(0);
    expect(statsText.stdout).toContain("Rule coverage: 203 rule(s) across");

    const sortedRules = spawnSync(
      "node",
      [CLI_PATH, "rules", "--provider", "Slack", "--sort", "id", "--limit", "2", "--json"],
      { encoding: "utf-8" },
    );
    expect(sortedRules.status).toBe(0);
    const sortedParsed = JSON.parse(sortedRules.stdout) as {
      count: number;
      rules: Array<{ id: string }>;
    };
    expect(sortedParsed.count).toBe(2);
    expect(sortedParsed.rules.map((r) => r.id)).toEqual(["slack-app-level-token", "slack-token"]);

    const badSort = spawnSync("node", [CLI_PATH, "rules", "--sort", "bogus"], {
      encoding: "utf-8",
    });
    expect(badSort.status).toBe(2);
    expect(badSort.stderr).toContain("Invalid value 'bogus' for --sort");

    const descRules = spawnSync(
      "node",
      [
        CLI_PATH,
        "rules",
        "--provider",
        "Slack",
        "--sort",
        "id",
        "--order",
        "desc",
        "--limit",
        "2",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(descRules.status).toBe(0);
    const descParsed = JSON.parse(descRules.stdout) as { rules: Array<{ id: string }> };
    expect(descParsed.rules.map((r) => r.id)).toEqual(["slack-webhook", "slack-token"]);

    const badOrder = spawnSync("node", [CLI_PATH, "rules", "--order", "sideways"], {
      encoding: "utf-8",
    });
    expect(badOrder.status).toBe(2);
    expect(badOrder.stderr).toContain("Invalid value 'sideways' for --order");

    const excludedRules = spawnSync(
      "node",
      [CLI_PATH, "rules", "--provider", "GitLab", "--exclude-provider", "GitLab", "--json"],
      { encoding: "utf-8" },
    );
    expect(excludedRules.status).toBe(0);
    expect((JSON.parse(excludedRules.stdout) as { count: number }).count).toBe(0);

    const minSevRules = spawnSync(
      "node",
      [CLI_PATH, "rules", "--min-severity", "critical", "--json"],
      { encoding: "utf-8" },
    );
    expect(minSevRules.status).toBe(0);
    const minSevParsed = JSON.parse(minSevRules.stdout) as {
      count: number;
      rules: Array<{ severity: string }>;
    };
    expect(minSevParsed.count).toBeGreaterThan(0);
    expect(minSevParsed.rules.every((r) => r.severity === "critical")).toBe(true);

    const exclCatRules = spawnSync(
      "node",
      [CLI_PATH, "rules", "--exclude-category", "agent-config,infra-auth", "--json"],
      { encoding: "utf-8" },
    );
    expect(exclCatRules.status).toBe(0);
    const exclCatParsed = JSON.parse(exclCatRules.stdout) as {
      count: number;
      rules: Array<{ category: string }>;
    };
    expect(exclCatParsed.count).toBeGreaterThan(0);
    expect(
      exclCatParsed.rules.every(
        (r) => r.category !== "agent-config" && r.category !== "infra-auth",
      ),
    ).toBe(true);

    const badExclCat = spawnSync("node", [CLI_PATH, "rules", "--exclude-category", "bogus"], {
      encoding: "utf-8",
    });
    expect(badExclCat.status).toBe(2);
    expect(badExclCat.stderr).toContain("Invalid value 'bogus' for --exclude-category");

    const badgeBox = makeSandbox();
    const synthDynatrace = [
      "dt0c01",
      "A9B8C7D6E5F4G3H2J1K0M9N8",
      "A1B2C3D4E5F6G7H8J9K0L1M2N3P4Q5R6S7T8U9V0W1X2Y3Z4A5B6C7D8E9F0G1H2",
    ].join(".");
    fs.writeFileSync(path.join(badgeBox.cwd, ".gitignore"), ".env\n");
    fs.writeFileSync(path.join(badgeBox.cwd, ".env"), `DYNATRACE=${synthDynatrace}\n`);
    const badgeDefault = spawnSync(
      "node",
      [CLI_PATH, "badge", "--cwd", badgeBox.cwd, "--home", badgeBox.homeDir, "--json"],
      { encoding: "utf-8" },
    );
    expect(badgeDefault.status).toBe(0);
    expect((JSON.parse(badgeDefault.stdout) as { message: string }).message).toBe("90/100 (A)");

    const badgeMinSev = spawnSync(
      "node",
      [
        CLI_PATH,
        "badge",
        "--cwd",
        badgeBox.cwd,
        "--home",
        badgeBox.homeDir,
        "--min-severity",
        "critical",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(badgeMinSev.status).toBe(0);
    const badgePayload = JSON.parse(badgeMinSev.stdout) as { message: string };
    expect(badgePayload.message).toBe("100/100 (A+)");

    const scanScoreFail = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", badgeBox.cwd, "--home", badgeBox.homeDir, "--min-score", "95"],
      { encoding: "utf-8" },
    );
    expect(scanScoreFail.status).toBe(1);

    const badgeScoreFail = spawnSync(
      "node",
      [
        CLI_PATH,
        "badge",
        "--cwd",
        badgeBox.cwd,
        "--home",
        badgeBox.homeDir,
        "--min-score",
        "95",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(badgeScoreFail.status).toBe(1);

    const scanScorePass = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", badgeBox.cwd, "--home", badgeBox.homeDir, "--min-score", "90"],
      { encoding: "utf-8" },
    );
    expect(scanScorePass.status).toBe(0);

    const badMinScore = spawnSync("node", [CLI_PATH, "scan", "--min-score", "101"], {
      encoding: "utf-8",
    });
    expect(badMinScore.status).toBe(2);
    expect(badMinScore.stderr).toContain("Expected integer 0..100");

    const exclBox = makeSandbox();
    fs.writeFileSync(path.join(exclBox.cwd, ".env"), `GH=${SYNTH_GH}\n`);
    const exclCursor = path.join(exclBox.cwd, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(exclCursor), { recursive: true });
    fs.writeFileSync(
      exclCursor,
      JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: SYNTH_GH } } } }),
    );
    const exclScan = spawnSync(
      "node",
      [
        CLI_PATH,
        "scan",
        "--cwd",
        exclBox.cwd,
        "--home",
        exclBox.homeDir,
        "--exclude-source",
        "dotenv",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(exclScan.status).toBe(0);
    const exclFindings = (JSON.parse(exclScan.stdout) as { findings: Array<{ source: string }> })
      .findings;
    expect(exclFindings.length).toBeGreaterThanOrEqual(1);
    expect(exclFindings.every((f) => f.source !== "dotenv")).toBe(true);

    const exclClean = spawnSync(
      "node",
      [
        CLI_PATH,
        "clean",
        "--cwd",
        exclBox.cwd,
        "--home",
        exclBox.homeDir,
        "--exclude-source",
        "cursor,dotenv",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(exclClean.status).toBe(0);
    expect((JSON.parse(exclClean.stdout) as { totalRedactions: number }).totalRedactions).toBe(0);

    const badExclSource = spawnSync(
      "node",
      [
        CLI_PATH,
        "scan",
        "--cwd",
        exclBox.cwd,
        "--home",
        exclBox.homeDir,
        "--exclude-source",
        "bogus",
      ],
      { encoding: "utf-8" },
    );
    expect(badExclSource.status).toBe(2);
    expect(badExclSource.stderr).toContain("Invalid --exclude-source");
  }, 15_000);

  it("shows subtle GitHub star tip only in interactive text mode when not disabled", () => {
    const { cwd, homeDir } = makeSandbox();
    fs.writeFileSync(path.join(cwd, ".env"), `API_KEY=${SYNTH_GH}\n`);

    const baseEnv = { ...process.env, CI: "", CLAWLEAK_NO_TIP: "", CLAWLEAK_FORCE_TIP: "1" };

    const scanText = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--repo-only"],
      { encoding: "utf-8", env: baseEnv },
    );
    expect(scanText.status).toBe(0);
    expect(scanText.stdout).toContain(
      "Found clawleak useful? Star on GitHub: https://github.com/tranhoangtu-it/clawleak",
    );

    const scanDisabled = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--repo-only"],
      { encoding: "utf-8", env: { ...baseEnv, CLAWLEAK_NO_TIP: "1" } },
    );
    expect(scanDisabled.stdout).not.toContain("Star on GitHub");

    const scanCi = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--repo-only"],
      { encoding: "utf-8", env: { ...baseEnv, CI: "true" } },
    );
    expect(scanCi.stdout).not.toContain("Star on GitHub");

    const scanJson = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--repo-only", "--json"],
      { encoding: "utf-8", env: baseEnv },
    );
    expect(() => JSON.parse(scanJson.stdout)).not.toThrow();
    expect(scanJson.stdout).not.toContain("Star on GitHub");

    const cleanText = spawnSync(
      "node",
      [CLI_PATH, "clean", "--cwd", cwd, "--home", homeDir, "--repo-only"],
      { encoding: "utf-8", env: baseEnv },
    );
    expect(cleanText.status).toBe(0);
    expect(cleanText.stdout).toContain("Star on GitHub");

    const cleanJson = spawnSync(
      "node",
      [CLI_PATH, "clean", "--cwd", cwd, "--home", homeDir, "--repo-only", "--json"],
      { encoding: "utf-8", env: baseEnv },
    );
    expect(() => JSON.parse(cleanJson.stdout)).not.toThrow();
    expect(cleanJson.stdout).not.toContain("Star on GitHub");
  });
});
