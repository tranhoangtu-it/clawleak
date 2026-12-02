import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { BROWSER_TOOL_VERSION, redactBrowserText, scanBrowserText } from "../src/browser.js";

const SYNTH_ANTHROPIC = [
  "sk",
  "ant",
  "api03",
  "BrowserTest9xK2mP4qR7vL1nW5tY3bZ6cF0hJ8dG2sA4k",
].join("-");
const SYNTH_GITHUB = ["ghp", "BrowserDemoGitHubToken0123456789abcd"].join("_");
const SYNTH_PG = ["postgres", "://appuser:", "SuperSecretPass9876", "@db.internal:5432/prod"].join(
  "",
);

describe("browser-safe scanner & lossless redactor", () => {
  it("contains zero Node built-in imports inside browser entrypoint", () => {
    const src = fs.readFileSync(path.resolve(process.cwd(), "src", "browser.ts"), "utf-8");
    const core = fs.readFileSync(path.resolve(process.cwd(), "src", "core.ts"), "utf-8");
    expect(src).not.toMatch(/from\s+["']node:/);
    expect(core).not.toMatch(/from\s+["']node:/);
    expect(BROWSER_TOOL_VERSION).toBe("1.28.14");
  });

  it("scans and losslessly redacts .cursor/mcp.json without exposing raw tokens", () => {
    const sample = JSON.stringify(
      {
        mcpServers: {
          github: {
            command: "npx",
            env: {
              GITHUB_PERSONAL_ACCESS_TOKEN: SYNTH_GITHUB,
              ANTHROPIC_API_KEY: SYNTH_ANTHROPIC,
            },
          },
        },
      },
      null,
      2,
    );

    const scan = scanBrowserText(sample, ".cursor/mcp.json");
    expect(scan.stats.total).toBeGreaterThanOrEqual(2);
    expect(scan.stats.rulesCount).toBe(186);
    for (const f of scan.findings) {
      expect(f.maskedPreview).not.toBe(SYNTH_GITHUB);
      expect(f.maskedPreview).not.toBe(SYNTH_ANTHROPIC);
    }

    const clean = redactBrowserText(sample, ".cursor/mcp.json");
    expect(clean.mode).toBe("json");
    expect(clean.redactedCount).toBeGreaterThanOrEqual(2);
    expect(clean.validJsonAfter).toBe(true);
    expect(clean.redacted).not.toContain(SYNTH_GITHUB);
    expect(clean.redacted).not.toContain(SYNTH_ANTHROPIC);
    expect(() => JSON.parse(clean.redacted)).not.toThrow();
  });

  it("scans and losslessly redacts JSONL session histories and .env plaintext", () => {
    const jsonl = [
      JSON.stringify({ type: "user", text: `DB=${SYNTH_PG}` }),
      JSON.stringify({ type: "assistant", text: "Checking connection string." }),
    ].join("\n");

    const scanJsonl = scanBrowserText(jsonl, "~/.claude/projects/session.jsonl");
    expect(scanJsonl.findings.some((f) => f.ruleId === "database-connection-uri")).toBe(true);

    const cleanJsonl = redactBrowserText(jsonl, "~/.claude/projects/session.jsonl");
    expect(cleanJsonl.mode).toBe("jsonl");
    expect(cleanJsonl.redactedCount).toBeGreaterThanOrEqual(1);
    expect(cleanJsonl.validJsonAfter).toBe(true);
    for (const line of cleanJsonl.redacted.split("\n").filter(Boolean)) {
      expect(() => JSON.parse(line)).not.toThrow();
    }

    const envRes = redactBrowserText(`ANTHROPIC_API_KEY=${SYNTH_ANTHROPIC}\n`, ".env.local");
    expect(envRes.mode).toBe("text");
    expect(envRes.redactedCount).toBe(1);
    expect(envRes.redacted).not.toContain(SYNTH_ANTHROPIC);
  });
});
