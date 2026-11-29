import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_BASELINE_FILENAME,
  loadBaseline,
  scanText,
  scanWorkspace,
  writeBaseline,
} from "../src/index.js";

const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.cjs");
const tempDirs: string[] = [];

function makeSandbox(): { cwd: string; homeDir: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-base-"));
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

const SYNTH_VERCEL = "MockVercelTokenValue9876";
const SYNTH_TAVILY = ["tvly", "dev", "BaselineTavilySecretKey0123456789"].join("-");
const SYNTH_FIREWORKS = ["fw", "BaselineFireworksSecret0123456789"].join("_");

describe("v1.2.0 baseline suppression and new AI/DevTools detectors", () => {
  it("detects paired VERCEL_TOKEN without matching low-entropy placeholders", () => {
    const good = scanText(`VERCEL_TOKEN="${SYNTH_VERCEL}"`, {
      file: ".env.local",
      source: "dotenv",
    });
    expect(good.some((f) => f.id === "vercel-token")).toBe(true);

    const lowEnt = scanText('VERCEL_TOKEN="aaaaaaaaaaaaaaaaaaaaaaaa"', {
      file: ".env.local",
      source: "dotenv",
    });
    expect(lowEnt.some((f) => f.id === "vercel-token")).toBe(false);
  });

  it("writes, loads, and applies .clawleak-baseline.json so CI fails only on new leaks", () => {
    const { cwd, homeDir } = makeSandbox();
    const envPath = path.join(cwd, ".mcp.json");
    fs.writeFileSync(
      envPath,
      JSON.stringify({ mcpServers: { tavily: { env: { TAVILY_API_KEY: SYNTH_TAVILY } } } }),
    );

    const initial = scanWorkspace({ cwd, homeDir, repoOnly: true });
    expect(initial.findings).toHaveLength(1);
    const saved = writeBaseline(cwd, initial);
    expect(saved.count).toBe(1);
    expect(path.basename(saved.path)).toBe(DEFAULT_BASELINE_FILENAME);

    const loaded = loadBaseline(cwd);
    expect(loaded?.entries).toHaveLength(1);

    const suppressed = scanWorkspace({ cwd, homeDir, repoOnly: true });
    expect(suppressed.findings).toHaveLength(0);
    expect(suppressed.baselineSuppressed).toBe(1);
    expect(suppressed.hygiene.score).toBe(100);

    // Ignoring baseline restores raw findings visibility
    const rawAudit = scanWorkspace({ cwd, homeDir, repoOnly: true, noBaseline: true });
    expect(rawAudit.findings).toHaveLength(1);

    // Introducing a brand new secret bypasses the baseline and triggers detection
    fs.writeFileSync(path.join(cwd, ".clinerules"), `FIREWORKS_API_KEY=${SYNTH_FIREWORKS}\n`);
    const incremental = scanWorkspace({ cwd, homeDir, repoOnly: true });
    expect(incremental.baselineSuppressed).toBe(1);
    expect(incremental.findings.some((f) => f.id === "fireworks-api-key")).toBe(true);
  });

  it("validates explicit --baseline error handling and compiled CLI --write-baseline workflow", () => {
    const { cwd, homeDir } = makeSandbox();
    expect(() => loadBaseline(cwd, "does-not-exist.json")).toThrow(/not found/i);

    const badPath = path.join(cwd, "bad-base.json");
    fs.writeFileSync(badPath, JSON.stringify({ version: "1.2.0" }));
    expect(() => loadBaseline(cwd, "bad-base.json")).toThrow(/entries array/i);

    fs.mkdirSync(path.join(cwd, ".zed"), { recursive: true });
    fs.writeFileSync(
      path.join(cwd, ".zed", "settings.json"),
      JSON.stringify({ env: { TAVILY_API_KEY: SYNTH_TAVILY } }),
    );
    const baseFile = path.join(cwd, ".clawleak-baseline.json");

    const writeRes = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--write-baseline", baseFile, "--json"],
      { encoding: "utf-8" },
    );
    expect(writeRes.status).toBe(0);
    expect(fs.existsSync(baseFile)).toBe(true);
    expect((JSON.parse(writeRes.stdout) as { findings: unknown[] }).findings).toHaveLength(1);

    const passWithBaseline = spawnSync(
      "node",
      [
        CLI_PATH,
        "scan",
        "--cwd",
        cwd,
        "--home",
        homeDir,
        "--baseline",
        baseFile,
        "--fail-on",
        "high",
        "--json",
      ],
      { encoding: "utf-8" },
    );
    expect(passWithBaseline.status).toBe(0);
    const parsedPass = JSON.parse(passWithBaseline.stdout) as {
      findings: unknown[];
      baselineSuppressed: number;
    };
    expect(parsedPass.findings).toHaveLength(0);
    expect(parsedPass.baselineSuppressed).toBe(1);

    const failWithoutBaseline = spawnSync(
      "node",
      [CLI_PATH, "scan", "--cwd", cwd, "--home", homeDir, "--no-baseline", "--fail-on", "high"],
      { encoding: "utf-8" },
    );
    expect(failWithoutBaseline.status).toBe(1);
  });
});
