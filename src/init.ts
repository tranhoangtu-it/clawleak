import fs from "node:fs";
import path from "node:path";
import { DEFAULT_BASELINE_FILENAME, writeBaseline } from "./baseline.js";
import { scanWorkspace } from "./scanner.js";
import type { InitOptions, InitResult } from "./types.js";

export const DEFAULT_CLAWLEAKIGNORE_ENTRIES = [
  "# Ignore fixture directories & build outputs",
  "node_modules/",
  "dist/",
  "build/",
  ".next/",
  "coverage/",
  "*.test.*",
  "*.spec.*",
  "tests/fixtures/",
] as const;

const SAMPLE_CUSTOM_RULES = {
  rules: [
    {
      id: "internal-corp-token",
      name: "Internal Corporate API Token",
      provider: "Internal",
      severity: "high",
      category: "agent-config",
      description: "Example team-specific credential rule — replace with your prefix.",
      pattern: "CORP_SECRET_[A-Za-z0-9]{24,}",
      redactionTag: "CORP_SECRET",
    },
  ],
};

function ensureIgnoreFile(absPath: string): {
  created: boolean;
  updated: boolean;
  addedEntries: string[];
} {
  const existed = fs.existsSync(absPath);
  const existingText = existed ? fs.readFileSync(absPath, "utf-8") : "";
  const existingSet = new Set(
    existingText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#")),
  );

  const missingPatterns = DEFAULT_CLAWLEAKIGNORE_ENTRIES.filter(
    (entry) => !entry.startsWith("#") && !existingSet.has(entry),
  );

  if (existed && missingPatterns.length === 0) {
    return { created: false, updated: false, addedEntries: [] };
  }

  const linesToAppend = !existed ? [...DEFAULT_CLAWLEAKIGNORE_ENTRIES] : missingPatterns;
  const separator = existed && existingText.length > 0 && !existingText.endsWith("\n") ? "\n" : "";
  const nextContent = `${existingText}${separator}${linesToAppend.join("\n")}\n`;
  fs.writeFileSync(absPath, nextContent, "utf-8");

  return {
    created: !existed,
    updated: existed && missingPatterns.length > 0,
    addedEntries: missingPatterns,
  };
}

/**
 * Bootstrap `.clawleakignore` (and optional starter `.clawleak.rules.json` / baseline snapshot) idempotently.
 */
export function initWorkspace(options: InitOptions = {}): InitResult {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  fs.mkdirSync(cwd, { recursive: true });

  const ignorePath = path.join(cwd, ".clawleakignore");
  const ignoreRes = ensureIgnoreFile(ignorePath);

  let customRulesCreated = false;
  let customRulesPath: string | undefined;
  if (options.withRules) {
    const absRules = path.join(cwd, ".clawleak.rules.json");
    customRulesPath = absRules;
    if (options.force || !fs.existsSync(absRules)) {
      fs.writeFileSync(absRules, `${JSON.stringify(SAMPLE_CUSTOM_RULES, null, 2)}\n`, "utf-8");
      customRulesCreated = true;
    }
  }

  let baselineWritten = false;
  let baselinePath: string | undefined;
  let baselineEntries = 0;
  if (options.withBaseline) {
    const absBaseline = path.join(cwd, DEFAULT_BASELINE_FILENAME);
    if (options.force || !fs.existsSync(absBaseline)) {
      const report = scanWorkspace({
        cwd,
        homeDir: options.homeDir,
        repoOnly: true,
        noBaseline: true,
      });
      const saved = writeBaseline(cwd, report, DEFAULT_BASELINE_FILENAME);
      baselineWritten = true;
      baselinePath = saved.path;
      baselineEntries = saved.count;
    } else {
      baselinePath = absBaseline;
    }
  }

  return {
    cwd,
    clawleakignorePath: ignorePath,
    createdClawleakignore: ignoreRes.created,
    updatedClawleakignore: ignoreRes.updated,
    addedIgnoreEntries: ignoreRes.addedEntries,
    customRulesCreated,
    customRulesPath,
    baselineWritten,
    baselinePath,
    baselineEntries,
  };
}

export function formatInitReport(result: InitResult): string {
  const ignoreState = result.createdClawleakignore
    ? `created (${result.addedIgnoreEntries.length} patterns)`
    : result.updatedClawleakignore
      ? `updated (+${result.addedIgnoreEntries.length} patterns)`
      : "already covered";
  const lines = [
    "clawleak init complete:",
    `  .clawleakignore     : ${result.clawleakignorePath} (${ignoreState})`,
  ];
  if (result.customRulesPath) {
    lines.push(
      `  .clawleak.rules.json: ${result.customRulesPath} (${result.customRulesCreated ? "created" : "already exists"})`,
    );
  }
  if (result.baselinePath) {
    lines.push(
      `  .clawleak-baseline  : ${result.baselinePath} (${result.baselineWritten ? `${result.baselineEntries} entry/entries` : "already exists"})`,
    );
  }
  return `${lines.join("\n")}\n`;
}
