import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { cleanFiles, redactContent, scanWorkspace } from "../src/index.js";

const tempDirs: string[] = [];

function makeSandbox(): { cwd: string; homeDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-clean-"));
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

const SYNTH_ANTHROPIC = ["sk-ant", "api03", "CleanUnitTestSecret0123456789ab"].join("-");
const SYNTH_GH = ["ghp", "CleanUnitTestGitHubToken0123456789abcd"].join("_");
const SYNTH_OPENAI = ["sk", "proj", "AiderSecret0123456789abcdefghijkl"].join("-");

describe("cleanFiles lossless JSON/JSONL/text redactor", () => {
  it("previews redactions in dry-run without modifying files", () => {
    const { cwd, homeDir } = makeSandbox();
    const mcpPath = path.join(cwd, ".mcp.json");
    const original = JSON.stringify({
      mcpServers: { github: { env: { GITHUB_TOKEN: SYNTH_GH } } },
    });
    fs.writeFileSync(mcpPath, original, "utf-8");

    const preview = cleanFiles({ cwd, homeDir, write: false });
    expect(preview.dryRun).toBe(true);
    expect(preview.totalFilesModified).toBe(1);
    expect(preview.totalRedactions).toBe(1);
    expect(preview.results[0]?.written).toBe(false);
    expect(fs.readFileSync(mcpPath, "utf-8")).toBe(original);
  });

  it("losslessly scrubs .claude/settings.local.json and multi-line .jsonl transcripts", () => {
    const { cwd, homeDir } = makeSandbox();
    const claudeLocalPath = path.join(cwd, ".claude", "settings.local.json");
    fs.mkdirSync(path.dirname(claudeLocalPath), { recursive: true });
    fs.writeFileSync(
      claudeLocalPath,
      JSON.stringify({
        permissions: {
          allow: [
            'Bash(PGPASSWORD="SqlSecret!99" psql -h localhost)',
            `Bash(ANTHROPIC_API_KEY=${SYNTH_ANTHROPIC} npm start)`,
          ],
        },
      }),
      "utf-8",
    );

    const sessionPath = path.join(homeDir, ".claude", "projects", "app", "chat.jsonl");
    fs.mkdirSync(path.dirname(sessionPath), { recursive: true });
    const lines = [
      JSON.stringify({ turn: 1, msg: 'normal message with "quotes" and\nnewlines' }),
      JSON.stringify({
        turn: 2,
        tool_input: {
          command: `curl -H "Authorization: Bearer ${SYNTH_GH}" https://api.github.com`,
        },
      }),
      JSON.stringify({ turn: 3, db: "postgres://user:DbPassSecret77@db.example.org/prod" }),
    ];
    fs.writeFileSync(sessionPath, `${lines.join("\n")}\n`, "utf-8");

    const aiderPath = path.join(cwd, ".aider.chat.history.md");
    fs.writeFileSync(aiderPath, `export OPENAI_API_KEY=${SYNTH_OPENAI}\n`);

    const applied = cleanFiles({ cwd, homeDir, write: true, backup: true });
    expect(applied.dryRun).toBe(false);
    expect(applied.totalFilesModified).toBe(3);
    expect(applied.totalRedactions).toBe(5);
    expect(fs.existsSync(`${claudeLocalPath}.clawleak.bak`)).toBe(true);
    expect(fs.existsSync(`${sessionPath}.clawleak.bak`)).toBe(true);

    const parsedLocal = JSON.parse(fs.readFileSync(claudeLocalPath, "utf-8")) as {
      permissions: { allow: string[] };
    };
    expect(parsedLocal.permissions.allow[0]).toContain("[REDACTED:CLAUDE_BASH_SECRET]");
    expect(parsedLocal.permissions.allow[1]).toContain("[REDACTED:ANTHROPIC_API_KEY]");

    const scrubbedJsonl = fs.readFileSync(sessionPath, "utf-8");
    const parsedLines = scrubbedJsonl
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(parsedLines).toHaveLength(3);
    expect(scrubbedJsonl).toContain("[REDACTED:GITHUB_TOKEN]");
    expect(scrubbedJsonl).toContain("postgres://user:[REDACTED:DB_PASSWORD]@db.example.org/prod");
    expect(scrubbedJsonl).not.toContain(SYNTH_GH);
    expect(scrubbedJsonl).not.toContain("DbPassSecret77");

    // Re-running scan and clean is idempotent
    expect(scanWorkspace({ cwd, homeDir }).findings).toHaveLength(0);
    expect(cleanFiles({ cwd, homeDir, write: true }).totalRedactions).toBe(0);
  });

  it("handles multiline JSON string values cleanly without corrupting escapes", () => {
    const raw = JSON.stringify({
      payload: `line1\nANTHROPIC_API_KEY=${SYNTH_ANTHROPIC}\nline3`,
    });
    const res = redactContent(raw, "json", ".mcp.json", "cursor", new Set());
    expect(res.validJsonAfter).toBe(true);
    expect(res.count).toBe(1);
    const parsed = JSON.parse(res.nextContent) as { payload: string };
    expect(parsed.payload).toBe("line1\nANTHROPIC_API_KEY=[REDACTED:ANTHROPIC_API_KEY]\nline3");
  });

  it("falls back safely when a .json file has invalid syntax", () => {
    const broken = `{"broken": true, "token": "${SYNTH_GH}"`;
    const res = redactContent(broken, "json", ".mcp.json", "cursor", new Set());
    expect(res.count).toBe(1);
    expect(res.validJsonAfter).toBe(false);
    expect(res.nextContent).not.toContain(SYNTH_GH);
  });

  it("respects backup: false and ignoreRules options", () => {
    const { cwd, homeDir } = makeSandbox();
    const envPath = path.join(cwd, ".env");
    fs.writeFileSync(envPath, `GITHUB_TOKEN=${SYNTH_GH}\n`);

    const ignored = cleanFiles({
      cwd,
      homeDir,
      write: true,
      backup: false,
      ignoreRules: ["github-pat"],
    });
    expect(ignored.totalRedactions).toBe(0);

    const applied = cleanFiles({ cwd, homeDir, write: true, backup: false });
    expect(applied.totalRedactions).toBe(1);
    expect(fs.existsSync(`${envPath}.clawleak.bak`)).toBe(false);
  });

  it("restricts cleanFiles redaction when sources, agentsOnly, or repoOnly are specified", () => {
    const { cwd, homeDir } = makeSandbox();
    const cursorPath = path.join(cwd, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(cursorPath), { recursive: true });
    fs.writeFileSync(
      cursorPath,
      JSON.stringify({ mcpServers: { gh: { env: { GITHUB_TOKEN: SYNTH_GH } } } }),
    );
    const envPath = path.join(cwd, ".env");
    fs.writeFileSync(envPath, `OPENAI_API_KEY=${SYNTH_OPENAI}\n`);

    const onlyCursor = cleanFiles({
      cwd,
      homeDir,
      sources: ["cursor"],
      write: true,
      backup: false,
    });
    expect(onlyCursor.totalFilesModified).toBe(1);
    expect(onlyCursor.results[0]?.source).toBe("cursor");
    expect(fs.readFileSync(cursorPath, "utf-8")).not.toContain(SYNTH_GH);
    expect(fs.readFileSync(envPath, "utf-8")).toContain(SYNTH_OPENAI);

    const remainingDotenv = cleanFiles({ cwd, homeDir, sources: ["dotenv"], write: false });
    expect(remainingDotenv.totalFilesModified).toBe(1);
    expect(remainingDotenv.results[0]?.source).toBe("dotenv");
  });
});
