import { execFileSync } from "node:child_process";
import path from "node:path";
import { filterFindingsByBaseline, loadBaseline } from "./baseline.js";
import { classifyPathSource } from "./discovery.js";
import {
  TOOL_VERSION,
  computeHygieneScore,
  loadCustomRules,
  loadIgnoreConfig,
  scanText,
} from "./scanner.js";
import {
  type AgentSource,
  type Finding,
  type HistoryScanOptions,
  SEVERITY_RANK,
  type ScanReport,
  type Severity,
} from "./types.js";

const DEFAULT_MAX_COMMITS = 50;
const MIN_MAX_COMMITS = 1;
const MAX_MAX_COMMITS = 5000;
const COMMIT_HEADER_RE = /^commit ([0-9a-f]{40,64})(?:\s|$)/i;
const HUNK_HEADER_RE = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

function normalizeGitLogOutput(cwd: string, args: string[]): string {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf-8",
      maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err: unknown) {
    const rec = err as { stderr?: string | Buffer; message?: string };
    const stderr =
      typeof rec.stderr === "string"
        ? rec.stderr
        : Buffer.isBuffer(rec.stderr)
          ? rec.stderr.toString("utf-8")
          : (rec.message ?? "");
    if (
      /does not have any commits yet/i.test(stderr) ||
      /your current branch .* does not have any commits yet/i.test(stderr)
    ) {
      return "";
    }
    throw new Error(`Failed to read git history in '${cwd}': ${stderr.trim() || "git log error"}`);
  }
}

/** Validate optional single-line git log filter values such as --since / --author. */
function normalizeGitLogFilter(value: string | undefined, flagName: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed)) {
    throw new Error(`Invalid ${flagName} filter: expected a non-empty single-line value.`);
  }
  return trimmed;
}

/**
 * Scan added lines across git commit history diffs for leaked secrets, honoring ignore rules and baselines.
 */
export function scanGitHistory(options: HistoryScanOptions = {}): ScanReport {
  const maxCommits = options.maxCommits ?? DEFAULT_MAX_COMMITS;
  if (
    !Number.isInteger(maxCommits) ||
    maxCommits < MIN_MAX_COMMITS ||
    maxCommits > MAX_MAX_COMMITS
  ) {
    throw new Error(
      `Invalid maxCommits '${String(options.maxCommits)}'. Expected integer between ${MIN_MAX_COMMITS} and ${MAX_MAX_COMMITS}.`,
    );
  }
  const since = normalizeGitLogFilter(options.since, "--since");
  const author = normalizeGitLogFilter(options.author, "--author");
  const grep = normalizeGitLogFilter(options.grep, "--grep");
  const pathSpec = normalizeGitLogFilter(options.pathSpec, "--path");
  if (pathSpec?.startsWith("-")) {
    throw new Error(`Invalid --path filter '${pathSpec}': must not start with '-'.`);
  }

  const cwd = path.resolve(options.cwd ?? process.cwd());
  const ignore = loadIgnoreConfig(cwd, options.ignoreRules);
  const customRules = options.customRules ?? loadCustomRules(cwd, options.rulesFile);
  const sourceFilter =
    options.sources && options.sources.length > 0 ? new Set<AgentSource>(options.sources) : null;

  const args = [
    "log",
    "-p",
    "--no-color",
    "--unified=0",
    "-n",
    String(maxCommits),
    ...(since ? [`--since=${since}`] : []),
    ...(author ? [`--author=${author}`] : []),
    ...(grep ? [`--grep=${grep}`] : []),
    ...(options.range ? [options.range] : []),
    ...(pathSpec ? ["--", pathSpec] : []),
  ];
  const logOutput = normalizeGitLogOutput(cwd, args);

  const rawFindings: Finding[] = [];
  const countsByStore = new Map<AgentSource, number>();
  const scannedEntries = new Set<string>();
  const skippedEntries = new Set<string>();
  const seenFindingKeys = new Set<string>();

  let shortSha = "";
  let currentFile = "";
  let currentLine = 0;
  let inHunk = false;

  for (const line of logOutput.split(/\r?\n/)) {
    const commitMatch = COMMIT_HEADER_RE.exec(line);
    if (commitMatch) {
      shortSha = (commitMatch[1] ?? "").slice(0, 8);
      currentFile = "";
      currentLine = 0;
      inHunk = false;
      continue;
    }

    if (line.startsWith("diff --git ") || line === "+++ /dev/null") {
      currentFile = "";
      inHunk = false;
      continue;
    }

    if (line.startsWith("+++ b/")) {
      currentFile = line.slice(6).trim().split(path.sep).join("/");
      inHunk = false;
      continue;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      currentLine = Number.parseInt(hunkMatch[1] ?? "1", 10);
      inHunk = true;
      continue;
    }

    if (!inHunk || !shortSha || !currentFile) {
      continue;
    }

    if (line.startsWith("+") && !line.startsWith("+++")) {
      const entryKey = `${shortSha}:${currentFile}`;
      if (ignore.pathPatterns.some((re) => re.test(currentFile) || re.test(entryKey))) {
        skippedEntries.add(entryKey);
        currentLine++;
        continue;
      }

      const source = classifyPathSource(currentFile);
      if (sourceFilter && !sourceFilter.has(source)) {
        currentLine++;
        continue;
      }
      if (!scannedEntries.has(entryKey)) {
        scannedEntries.add(entryKey);
        countsByStore.set(source, (countsByStore.get(source) ?? 0) + 1);
      }

      const lineFindings = scanText(line.slice(1), {
        file: entryKey,
        relPath: currentFile,
        source,
        ignoreRuleIds: ignore.ruleIds,
        minSeverity: options.minSeverity,
        customRules,
      });

      for (const finding of lineFindings) {
        finding.line = currentLine;
        const dedupKey = `${shortSha}:${currentFile}:${finding.line}:${finding.fingerprint}`;
        if (!seenFindingKeys.has(dedupKey)) {
          seenFindingKeys.add(dedupKey);
          rawFindings.push(finding);
        }
      }

      currentLine++;
    }
  }

  const baseline = options.noBaseline ? null : loadBaseline(cwd, options.baselineFile);
  const { kept: filteredFindings, suppressed: baselineSuppressed } = filterFindingsByBaseline(
    rawFindings,
    baseline,
  );

  filteredFindings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }
    const fileDiff = a.file.localeCompare(b.file);
    return fileDiff !== 0 ? fileDiff : a.line - b.line;
  });

  const countsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const countsBySource: Partial<Record<AgentSource, number>> = {};
  for (const f of filteredFindings) {
    countsBySeverity[f.severity]++;
    countsBySource[f.source] = (countsBySource[f.source] ?? 0) + 1;
  }

  const hygiene = computeHygieneScore(filteredFindings, []);

  return {
    version: TOOL_VERSION,
    scannedAt: new Date().toISOString(),
    filesScanned: scannedEntries.size,
    filesSkipped: skippedEntries.size,
    discoveredStores: [...countsByStore.entries()]
      .map(([source, count]) => ({ source, count }))
      .sort((a, b) => b.count - a.count),
    findings: filteredFindings,
    countsBySeverity,
    countsBySource,
    gitIssues: [],
    ...(baselineSuppressed > 0 ? { baselineSuppressed } : {}),
    hygiene,
  };
}
