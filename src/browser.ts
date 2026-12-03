import { classifySourcePath, collectLineMatches, maskSecret, redactContent } from "./core.js";
import { BUILTIN_RULES, VALID_RULE_CATEGORIES, summarizeRules } from "./rules.js";
import type { RuleCategory, Severity } from "./types.js";

export const BROWSER_TOOL_VERSION = "1.28.32";

export { BUILTIN_RULES, VALID_RULE_CATEGORIES, summarizeRules };

export interface BrowserFinding {
  ruleId: string;
  ruleName: string;
  provider: string;
  severity: Severity;
  category: RuleCategory;
  line: number;
  column: number;
  maskedPreview: string;
  redactionTag: string;
  description: string;
}

export interface BrowserScanStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rulesCount: number;
  providerCount: number;
}

export interface BrowserScanResult {
  findings: BrowserFinding[];
  stats: BrowserScanStats;
}

export interface BrowserRedactResult {
  redacted: string;
  redactedCount: number;
  mode: "json" | "jsonl" | "text";
  validJsonAfter: boolean;
}

const EMPTY_IGNORE = new Set<string>();

function inferBrowserFormat(content: string, label?: string): "json" | "jsonl" | "text" {
  const lower = (label ?? "").toLowerCase();
  if (lower.endsWith(".jsonl")) {
    return "jsonl";
  }
  if (lower.endsWith(".json")) {
    return "json";
  }
  const trimmed = content.trim();
  if (!trimmed) {
    return "text";
  }
  try {
    JSON.parse(trimmed);
    return "json";
  } catch {
    // Check if every non-empty line is valid JSON (JSONL transcript)
    const nonEmpty = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
    if (nonEmpty.length > 0) {
      try {
        for (const l of nonEmpty) {
          const parsed: unknown = JSON.parse(l);
          if (parsed === null || typeof parsed !== "object") {
            return "text";
          }
        }
        return "jsonl";
      } catch {
        return "text";
      }
    }
    return "text";
  }
}

export function scanBrowserText(content: string, label = "pasted-input.txt"): BrowserScanResult {
  const source = classifySourcePath(label);
  const findings: BrowserFinding[] = [];
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  const lines = content.split(/\r?\n/);

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const lineText = lines[lineIdx] ?? "";
    if (!lineText) {
      continue;
    }
    const matches = collectLineMatches(lineText, label, source, EMPTY_IGNORE);
    for (const m of matches) {
      counts[m.rule.severity]++;
      findings.push({
        ruleId: m.rule.id,
        ruleName: m.rule.name,
        provider: m.rule.provider,
        severity: m.rule.severity,
        category: m.rule.category,
        line: lineIdx + 1,
        column: m.start + 1,
        maskedPreview: maskSecret(m.rawSecret),
        redactionTag: m.rule.redactionTag,
        description: m.rule.description,
      });
    }
  }

  const summary = summarizeRules(BUILTIN_RULES);
  return {
    findings,
    stats: {
      total: findings.length,
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      rulesCount: summary.total,
      providerCount: summary.providers,
    },
  };
}

export function redactBrowserText(
  content: string,
  label = "pasted-input.txt",
): BrowserRedactResult {
  const source = classifySourcePath(label);
  const mode = inferBrowserFormat(content, label);
  const result = redactContent(content, mode, label, source, EMPTY_IGNORE);
  return {
    redacted: result.nextContent,
    redactedCount: result.count,
    mode,
    validJsonAfter: result.validJsonAfter,
  };
}
