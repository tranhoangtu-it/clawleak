import fs from "node:fs";
import path from "node:path";
import { filterFindingsByBaseline, loadBaseline } from "./baseline.js";
import { auditGitHygiene, classifyPathSource, discoverScanTargets } from "./discovery.js";
import { isLikelyPlaceholder, maskSecret, secretFingerprint, shannonEntropy } from "./entropy.js";
import { BUILTIN_RULES } from "./rules.js";
import {
  type AgentSource,
  type Finding,
  type GitExposureIssue,
  type HygieneScore,
  SEVERITY_RANK,
  type ScanOptions,
  type ScanReport,
  type SecretRule,
  type Severity,
} from "./types.js";

export const TOOL_VERSION = "1.10.0";
const DEFAULT_MAX_FILE_SIZE_BYTES = 8 * 1024 * 1024;
const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low"]);

export interface RawMatch {
  rule: SecretRule;
  start: number;
  end: number;
  rawSecret: string;
}

interface IgnoreConfig {
  ruleIds: Set<string>;
  pathPatterns: RegExp[];
}

function ruleSpecificity(rule: SecretRule): number {
  if (
    rule.id !== "claude-bash-permission-secret" &&
    rule.id !== "inline-curl-sshpass-auth" &&
    rule.id !== "inline-shell-env-password" &&
    rule.id !== "mcp-config-plaintext-secret"
  ) {
    return 4;
  }
  if (rule.id === "claude-bash-permission-secret") {
    return 3;
  }
  if (rule.id === "inline-curl-sshpass-auth") {
    return 2;
  }
  return 1;
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*/g, "__DOUBLE_STAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/__DOUBLE_STAR__/g, ".*");
  return new RegExp(`(^|/)${escaped}(/|$)`, "i");
}

export function loadIgnoreConfig(cwd: string, extraIgnoreRules: string[] = []): IgnoreConfig {
  const ruleIds = new Set<string>(extraIgnoreRules.map((r) => r.trim()).filter(Boolean));
  const pathPatterns: RegExp[] = [];
  const ignoreFile = path.join(cwd, ".clawleakignore");
  if (fs.existsSync(ignoreFile)) {
    try {
      const content = fs.readFileSync(ignoreFile, "utf-8");
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#")) {
          continue;
        }
        if (line.toLowerCase().startsWith("rule:")) {
          const ruleId = line.slice(5).trim();
          if (ruleId) {
            ruleIds.add(ruleId);
          }
          continue;
        }
        pathPatterns.push(globToRegExp(line.replace(/^\.?\//, "")));
      }
    } catch {
      // Ignore unreadable ignore files
    }
  }
  return { ruleIds, pathPatterns };
}

function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function extractMatchSpan(
  rule: SecretRule,
  match: RegExpExecArray,
): { rawSecret: string; start: number; end: number } | null {
  const groupIdx = rule.captureGroup;
  if (groupIdx === undefined) {
    const raw = match[0];
    return { rawSecret: raw, start: match.index, end: match.index + raw.length };
  }
  const captured = match[groupIdx];
  if (!captured) {
    return null;
  }
  const withIndices = match as RegExpExecArray & {
    indices?: Array<[number, number] | undefined>;
  };
  const indexedSpan = withIndices.indices?.[groupIdx];
  if (indexedSpan) {
    return { rawSecret: captured, start: indexedSpan[0], end: indexedSpan[1] };
  }
  const offset = match[0].indexOf(captured);
  if (offset < 0) {
    return null;
  }
  const start = match.index + offset;
  return { rawSecret: captured, start, end: start + captured.length };
}

function spansOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart < bEnd && bStart < aEnd;
}

function matchRank(m: RawMatch): number {
  return ruleSpecificity(m.rule) * 1000 + SEVERITY_RANK[m.rule.severity] * 100 + m.rawSecret.length;
}

/**
 * Collect deduplicated, non-overlapping secret matches on a single line.
 * Shared by both the scanner and lossless redactor to prevent logic drift.
 */
export function loadCustomRules(cwd: string, rulesFile?: string): SecretRule[] {
  const explicit = rulesFile !== undefined && rulesFile.trim() !== "";
  const resolved = explicit
    ? path.resolve(cwd, rulesFile.trim())
    : path.join(cwd, ".clawleak.rules.json");

  if (!fs.existsSync(resolved)) {
    if (explicit) {
      throw new Error(`Custom rules file not found: ${resolved}`);
    }
    return [];
  }

  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(resolved, "utf-8"));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON in custom rules file '${resolved}': ${msg}`);
  }

  const list = Array.isArray(raw)
    ? raw
    : raw !== null &&
        typeof raw === "object" &&
        Array.isArray((raw as Record<string, unknown>).rules)
      ? ((raw as Record<string, unknown>).rules as unknown[])
      : null;

  if (!list) {
    throw new Error(`Custom rules file '${resolved}' must be a JSON array or {"rules": [...]}`);
  }

  return list.map((item, idx) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`Custom rule #${idx + 1} must be an object`);
    }
    const obj = item as Record<string, unknown>;
    const id = typeof obj.id === "string" ? obj.id.trim() : "";
    const pattern = typeof obj.pattern === "string" ? obj.pattern : "";
    if (!id || !pattern) {
      throw new Error(`Custom rule #${idx + 1} requires non-empty 'id' and 'pattern' fields`);
    }
    const sevRaw = typeof obj.severity === "string" ? obj.severity.trim().toLowerCase() : "high";
    if (!VALID_SEVERITIES.has(sevRaw as Severity)) {
      throw new Error(`Custom rule '${id}' has invalid severity '${sevRaw}'`);
    }
    let compiled: RegExp;
    try {
      compiled = new RegExp(pattern, "gd");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`Custom rule '${id}' has invalid regex pattern: ${msg}`);
    }
    const provider =
      typeof obj.provider === "string" && obj.provider.trim() ? obj.provider.trim() : "Custom";
    const name = typeof obj.name === "string" && obj.name.trim() ? obj.name.trim() : id;
    const description =
      typeof obj.description === "string" && obj.description.trim()
        ? obj.description.trim()
        : `Custom rule match for ${id}.`;
    const redactionTag =
      typeof obj.redactionTag === "string" && obj.redactionTag.trim()
        ? obj.redactionTag.trim()
        : id.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase();
    const captureGroup =
      typeof obj.captureGroup === "number" &&
      Number.isInteger(obj.captureGroup) &&
      obj.captureGroup > 0
        ? obj.captureGroup
        : undefined;
    const minEntropy =
      typeof obj.minEntropy === "number" && Number.isFinite(obj.minEntropy) && obj.minEntropy >= 0
        ? obj.minEntropy
        : undefined;

    return {
      id,
      name,
      provider,
      severity: sevRaw as Severity,
      category: "agent-config",
      description,
      pattern: compiled,
      ...(captureGroup !== undefined ? { captureGroup } : {}),
      ...(minEntropy !== undefined ? { minEntropy } : {}),
      redactionTag,
    };
  });
}

export function collectLineMatches(
  lineText: string,
  relPath: string,
  source: AgentSource,
  ignoreRuleIds: Set<string>,
  extraRules: SecretRule[] = [],
): RawMatch[] {
  const candidates: RawMatch[] = [];
  const rules = extraRules.length > 0 ? [...BUILTIN_RULES, ...extraRules] : BUILTIN_RULES;
  for (const rule of rules) {
    if (ignoreRuleIds.has(rule.id)) {
      continue;
    }
    if (rule.fileFilter && !rule.fileFilter(relPath, source)) {
      continue;
    }
    const flags = rule.pattern.flags.includes("d") ? rule.pattern.flags : `${rule.pattern.flags}d`;
    const regex = new RegExp(rule.pattern.source, flags);

    let match: RegExpExecArray | null = regex.exec(lineText);
    while (match !== null) {
      if (match[0].length === 0) {
        regex.lastIndex++;
        match = regex.exec(lineText);
        continue;
      }
      const span = extractMatchSpan(rule, match);
      if (span) {
        const { rawSecret, start, end } = span;
        if (
          !isLikelyPlaceholder(rawSecret) &&
          (rule.minEntropy === undefined || shannonEntropy(rawSecret) >= rule.minEntropy)
        ) {
          candidates.push({ rule, start, end, rawSecret });
        }
      }
      match = regex.exec(lineText);
    }
  }

  candidates.sort((a, b) => matchRank(b) - matchRank(a));
  const accepted: RawMatch[] = [];
  for (const cand of candidates) {
    if (accepted.some((prev) => spansOverlap(prev.start, prev.end, cand.start, cand.end))) {
      continue;
    }
    accepted.push(cand);
  }
  accepted.sort((a, b) => a.start - b.start);
  return accepted;
}

export function scanText(
  content: string,
  meta: {
    file: string;
    relPath?: string;
    source?: AgentSource;
    ignoreRuleIds?: Set<string>;
    minSeverity?: Severity;
    customRules?: SecretRule[];
  },
): Finding[] {
  const relPath = meta.relPath ?? meta.file;
  const source = meta.source ?? classifyPathSource(meta.file);
  const ignoreRules = meta.ignoreRuleIds ?? new Set<string>();
  const minRank = meta.minSeverity ? SEVERITY_RANK[meta.minSeverity] : 1;

  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const lineText = lines[lineIdx] ?? "";
    if (!lineText) {
      continue;
    }
    const matches = collectLineMatches(
      lineText,
      relPath,
      source,
      ignoreRules,
      meta.customRules ?? [],
    );
    for (const m of matches) {
      if (SEVERITY_RANK[m.rule.severity] < minRank) {
        continue;
      }
      findings.push({
        id: m.rule.id,
        ruleName: m.rule.name,
        provider: m.rule.provider,
        severity: m.rule.severity,
        source,
        file: meta.file,
        relPath,
        line: lineIdx + 1,
        column: m.start + 1,
        maskedPreview: maskSecret(m.rawSecret),
        fingerprint: secretFingerprint(m.rule.id, m.rawSecret),
        redactionTag: m.rule.redactionTag,
        reason: m.rule.description,
      });
    }
  }
  return findings;
}

export function computeHygieneScore(
  findings: Finding[],
  gitIssues: GitExposureIssue[],
): HygieneScore {
  let score = 100;
  const seenFingerprints = new Set<string>();
  for (const f of findings) {
    const key = `${f.file}:${f.fingerprint}`;
    if (seenFingerprints.has(key)) {
      continue;
    }
    seenFingerprints.add(key);
    if (f.severity === "critical") {
      score -= 18;
    } else if (f.severity === "high") {
      score -= 10;
    } else if (f.severity === "medium") {
      score -= 4;
    } else {
      score -= 1;
    }
  }
  for (const issue of gitIssues) {
    if (issue.trackedInGit) {
      score -= 15;
    } else if (!issue.ignoredByGitignore) {
      score -= 8;
    }
  }
  const bounded = Math.max(0, Math.min(100, score));
  let grade: HygieneScore["grade"] = "F";
  if (bounded >= 95) {
    grade = "A+";
  } else if (bounded >= 85) {
    grade = "A";
  } else if (bounded >= 70) {
    grade = "B";
  } else if (bounded >= 50) {
    grade = "C";
  } else if (bounded >= 30) {
    grade = "D";
  }

  const summary =
    findings.length === 0 && gitIssues.length === 0
      ? "Clean: no plaintext secrets or unignored agent files detected."
      : `${findings.length} leaked secret(s) across local agent/workspace files and ${gitIssues.length} git hygiene warning(s).`;
  return { score: bounded, grade, summary };
}

/**
 * Scan discovered local AI agent stores and workspace files and return a redacted report.
 */
export function scanWorkspace(options: ScanOptions = {}): ScanReport {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const maxBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;
  const ignore = loadIgnoreConfig(cwd, options.ignoreRules);
  const customRules = options.customRules ?? loadCustomRules(cwd, options.rulesFile);
  const sourceFilter =
    options.sources && options.sources.length > 0 ? new Set<AgentSource>(options.sources) : null;
  const discovered = discoverScanTargets(options);
  const targets = sourceFilter ? discovered.filter((t) => sourceFilter.has(t.source)) : discovered;

  const countsByStore = new Map<AgentSource, number>();
  const allFindings: Finding[] = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  for (const target of targets) {
    const normalizedRel = target.relPath.split(path.sep).join("/");
    if (ignore.pathPatterns.some((re) => re.test(normalizedRel) || re.test(target.displayPath))) {
      filesSkipped++;
      continue;
    }

    let buf: Buffer;
    try {
      const stat = fs.statSync(target.absolutePath);
      if (stat.size > maxBytes) {
        filesSkipped++;
        continue;
      }
      buf = fs.readFileSync(target.absolutePath);
    } catch {
      filesSkipped++;
      continue;
    }

    if (isBinaryBuffer(buf)) {
      filesSkipped++;
      continue;
    }

    filesScanned++;
    countsByStore.set(target.source, (countsByStore.get(target.source) ?? 0) + 1);
    const content = buf.toString("utf-8");
    const findings = scanText(content, {
      file: target.displayPath,
      relPath: normalizedRel,
      source: target.source,
      ignoreRuleIds: ignore.ruleIds,
      minSeverity: options.minSeverity,
      customRules,
    });
    allFindings.push(...findings);
  }

  const baseline = options.noBaseline ? null : loadBaseline(cwd, options.baselineFile);
  const { kept: filteredFindings, suppressed: baselineSuppressed } = filterFindingsByBaseline(
    allFindings,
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

  const rawGitIssues = options.targets && options.targets.length > 0 ? [] : auditGitHygiene(cwd);
  const gitIssues = sourceFilter
    ? rawGitIssues.filter((g) => sourceFilter.has(classifyPathSource(path.join(cwd, g.path))))
    : rawGitIssues;
  const hygiene = computeHygieneScore(filteredFindings, gitIssues);

  return {
    version: TOOL_VERSION,
    scannedAt: new Date().toISOString(),
    filesScanned,
    filesSkipped,
    discoveredStores: [...countsByStore.entries()]
      .map(([source, count]) => ({ source, count }))
      .sort((a, b) => b.count - a.count),
    findings: filteredFindings,
    countsBySeverity,
    countsBySource,
    gitIssues,
    ...(baselineSuppressed > 0 ? { baselineSuppressed } : {}),
    hygiene,
  };
}
