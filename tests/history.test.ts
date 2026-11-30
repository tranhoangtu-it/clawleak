import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { scanGitHistory, scanWorkspace } from "../src/index.js";

const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.cjs");
const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-history-"));
  tempDirs.push(dir);
  execFileSync("git", ["init"], { cwd: dir, stdio: "ignore" });
  return dir;
}

function gitCommit(
  cwd: string,
  msg: string,
  authorName = "Tran Hoang Tu",
  authorEmail = "tranhoangtu.it@gmail.com",
): void {
  execFileSync("git", ["add", "-f", "-A"], { cwd, stdio: "ignore" });
  execFileSync(
    "git",
    ["-c", `user.name=${authorName}`, "-c", `user.email=${authorEmail}`, "commit", "-m", msg],
    { cwd, stdio: "ignore" },
  );
}

afterEach(() => {
  for (const dir of tempDirs.splice(0, tempDirs.length)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("v1.3.0 git commit history scanner", () => {
  it("catches secrets committed and later deleted from working tree with masked output", () => {
    const repo = makeTempRepo();
    const leaked = ["sk-ant", "api03", "HistoryLeakSecretKey0123456789AbCd"].join("-");
    const settingsPath = path.join(repo, ".claude", "settings.local.json");
    fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
    fs.writeFileSync(
      settingsPath,
      `${JSON.stringify({ permissions: { allow: [`Bash(ANTHROPIC_API_KEY=${leaked} npm test)`] } }, null, 2)}\n`,
    );
    gitCommit(repo, "commit leaked claude settings");

    fs.rmSync(path.join(repo, ".claude"), { recursive: true, force: true });
    fs.writeFileSync(path.join(repo, "README.md"), "# clean repo\n");
    gitCommit(repo, "remove leaked claude settings");

    const worktreeReport = scanWorkspace({ cwd: repo, repoOnly: true, noBaseline: true });
    expect(worktreeReport.findings).toHaveLength(0);

    const historyReport = scanGitHistory({ cwd: repo, noBaseline: true });
    expect(historyReport.findings.some((f) => f.id === "anthropic-api-key")).toBe(true);
    const finding = historyReport.findings.find((f) => f.id === "anthropic-api-key");
    expect(finding?.file).toMatch(/^[0-9a-f]{8}:\.claude\/settings\.local\.json$/);
    expect(finding?.relPath).toBe(".claude/settings.local.json");
    expect(finding?.line).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(historyReport)).not.toContain(leaked);

    const cliRun = spawnSync(
      "node",
      [CLI_PATH, "history", "--cwd", repo, "--max-commits", "10", "--json", "--fail-on", "high"],
      { encoding: "utf-8" },
    );
    expect(cliRun.status).toBe(1);
    expect(cliRun.stdout).not.toContain(leaked);
    const parsed = JSON.parse(cliRun.stdout) as { findings: Array<{ id: string }> };
    expect(parsed.findings.some((f) => f.id === "anthropic-api-key")).toBe(true);
  });

  it("handles repositories without commits gracefully and rejects invalid maxCommits", () => {
    const emptyRepo = makeTempRepo();
    const clean = scanGitHistory({ cwd: emptyRepo, noBaseline: true });
    expect(clean.findings).toHaveLength(0);
    expect(clean.filesScanned).toBe(0);
    expect(() => scanGitHistory({ cwd: emptyRepo, maxCommits: 0 })).toThrow(/maxCommits/);
    expect(() => scanGitHistory({ cwd: emptyRepo, since: "   " })).toThrow(/--since/);
    expect(() => scanGitHistory({ cwd: emptyRepo, author: "bad\nauthor" })).toThrow(/--author/);
  });

  it("filters commit history by --author and --since across commits", () => {
    const repo = makeTempRepo();
    const aliceKey = ["sgp", "a1b2c3d4e5f60718", "0123456789abcdef0123456789abcdef01234567"].join(
      "_",
    );
    const bobKey = ["csk", "MockCerebrasKeyValue0123456789AbCdEfGhIjKlMnOpQr"].join("-");

    fs.writeFileSync(path.join(repo, ".env"), `SOURCEGRAPH_TOKEN=${aliceKey}\n`);
    gitCommit(repo, "alice adds sourcegraph token", "Alice Dev", "alice@example.com");

    fs.writeFileSync(path.join(repo, ".env"), `CEREBRAS_API_KEY=${bobKey}\n`);
    gitCommit(repo, "tu adds cerebras key", "Tran Hoang Tu", "tranhoangtu.it@gmail.com");

    const aliceOnly = scanGitHistory({
      cwd: repo,
      author: "alice@example.com",
      since: "7 days ago",
      noBaseline: true,
    });
    expect(aliceOnly.findings.map((f) => f.id)).toEqual(["sourcegraph-access-token"]);

    const cliFiltered = spawnSync(
      "node",
      [
        CLI_PATH,
        "history",
        "--cwd",
        repo,
        "--author",
        "tranhoangtu.it@gmail.com",
        "--since",
        "7 days ago",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(cliFiltered.status).toBe(0);
    const parsed = JSON.parse(cliFiltered.stdout) as { findings: Array<{ id: string }> };
    expect(parsed.findings.map((f) => f.id)).toEqual(["cerebras-api-key"]);
  });

  it("filters commit history by --grep and --path and blocks flag-shaped --path", () => {
    const repo = makeTempRepo();
    const polarKey = ["polar", "pat", "MockPolarToken0123456789AbCdEfGhIj12"].join("_");
    const unkey = ["unkey", "MockUnkeyRoot0123456789AbCdEf"].join("_");

    fs.mkdirSync(path.join(repo, "apps"), { recursive: true });
    fs.writeFileSync(path.join(repo, ".env"), `POLAR_TOKEN=${polarKey}\n`);
    gitCommit(repo, "chore: root billing token");

    fs.writeFileSync(path.join(repo, "apps", ".env"), `UNKEY_ROOT=${unkey}\n`);
    gitCommit(repo, "feat: add unkey gateway secret");

    const byPath = scanGitHistory({
      cwd: repo,
      pathSpec: "apps/.env",
      noBaseline: true,
    });
    expect(byPath.findings.map((f) => f.id)).toEqual(["unkey-root-key"]);

    const cliByGrep = spawnSync(
      "node",
      [CLI_PATH, "history", "--cwd", repo, "--grep", "billing", "--json"],
      { encoding: "utf-8" },
    );
    expect(cliByGrep.status).toBe(0);
    const parsedGrep = JSON.parse(cliByGrep.stdout) as { findings: Array<{ id: string }> };
    expect(parsedGrep.findings.map((f) => f.id)).toEqual(["polar-access-token"]);

    expect(() =>
      scanGitHistory({
        cwd: repo,
        pathSpec: "--exec=evil",
      }),
    ).toThrow(/Invalid --path filter/);
  });
});
