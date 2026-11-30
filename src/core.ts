import { BUILTIN_RULES } from "./rules.js";
import {
  type AgentSource,
  type RuleCategory,
  SEVERITY_RANK,
  type SecretRule,
  type Severity,
} from "./types.js";

const PLACEHOLDER_TOKENS = new Set([
  "password",
  "passwd",
  "secret",
  "token",
  "apikey",
  "api_key",
  "changeme",
  "placeholder",
  "example",
  "dummy",
  "redacted",
  "null",
  "none",
  "undefined",
  "localhost",
  "127.0.0.1",
]);

const PLACEHOLDER_SUBSTRINGS = [
  "your_",
  "your-",
  "<your",
  "replace_me",
  "replace-me",
  "insert_",
  "insert-",
  "changeme",
  "placeholder",
  "[redacted",
  "<token>",
  "<secret>",
  "<password>",
  "<api_key>",
];

export interface RawMatch {
  rule: SecretRule;
  start: number;
  end: number;
  rawSecret: string;
}

export function shannonEntropy(value: string): number {
  if (!value) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function maskSecret(raw: string): string {
  const cleaned = raw.trim();
  if (cleaned.length <= 8) {
    return "****";
  }
  if (cleaned.length <= 16) {
    return `${cleaned.slice(0, 3)}****${cleaned.slice(-3)}`;
  }
  return `${cleaned.slice(0, 6)}****${cleaned.slice(-4)}`;
}

export function isLikelyPlaceholder(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) {
    return true;
  }
  if (/^\$\{[A-Za-z0-9_.-]+\}$/.test(trimmed) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) {
    return true;
  }
  if (/^\{\{[A-Za-z0-9_.-]+\}\}$/.test(trimmed) || /^<[A-Za-z0-9_.-]+>$/.test(trimmed)) {
    return true;
  }
  if (/^env:/i.test(trimmed)) {
    return true;
  }

  const lower = trimmed.toLowerCase();
  if (PLACEHOLDER_TOKENS.has(lower)) {
    return true;
  }
  if (PLACEHOLDER_SUBSTRINGS.some((sub) => lower.includes(sub))) {
    return true;
  }
  if (/^[xX*._-]{4,}$/.test(trimmed) || /(.)\1{7,}/.test(trimmed)) {
    return true;
  }
  if (lower.length >= 6 && new Set(lower).size <= 3) {
    return true;
  }
  return false;
}

/**
 * Pure string-based agent source classification (works identically in Node and browser).
 */
export function classifySourcePath(filePath: string): AgentSource {
  const norm = filePath.replace(/\\/g, "/").toLowerCase();
  const base = norm.split("/").pop() ?? norm;

  if (norm.includes("/.claude/") || norm.startsWith(".claude/") || base === "settings.local.json") {
    return "claude-code";
  }
  if (
    norm.includes("/claude/claude_desktop_config.json") ||
    base === "claude_desktop_config.json"
  ) {
    return "claude-desktop";
  }
  if (norm.includes("/.codex/") || norm.startsWith(".codex/")) {
    return "codex";
  }
  if (norm.includes("/.gemini/") || norm.startsWith(".gemini/")) {
    return "gemini-cli";
  }
  if (norm.includes("/.cursor/") || norm.startsWith(".cursor/") || base === ".cursorrules") {
    return "cursor";
  }
  if (
    norm.includes("/windsurf/") ||
    norm.includes("/.windsurf/") ||
    norm.startsWith(".windsurf/")
  ) {
    return "windsurf";
  }
  if (
    norm.includes("/.vscode/mcp.json") ||
    norm.startsWith(".vscode/mcp.json") ||
    norm.includes("/code/user/mcp.json")
  ) {
    return "vscode-mcp";
  }
  if (norm.includes("opencode")) {
    return "opencode";
  }
  if (
    norm.includes("cline_mcp_settings.json") ||
    norm.includes("/.cline/") ||
    norm.startsWith(".cline/") ||
    base === ".clinerules"
  ) {
    return "cline";
  }
  if (norm.includes("/.continue/") || norm.startsWith(".continue/")) {
    return "continue";
  }
  if (norm.includes("/.zed/") || norm.startsWith(".zed/") || norm.includes("/zed/settings.json")) {
    return "zed";
  }
  if (base.startsWith(".aider")) {
    return "aider";
  }
  if (base === ".mcp.json" || base === "mcp.json" || base === "mcp_config.json") {
    return "cursor";
  }
  if (/^\.env(?:\.|$)/.test(base)) {
    return "dotenv";
  }
  return "git-repo";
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

function redactSingleLine(
  line: string,
  relPath: string,
  source: AgentSource,
  ignoreRuleIds: Set<string>,
  extraRules: SecretRule[] = [],
): { text: string; count: number } {
  const matches = collectLineMatches(line, relPath, source, ignoreRuleIds, extraRules);
  if (matches.length === 0) {
    return { text: line, count: 0 };
  }
  let cursor = 0;
  let out = "";
  for (const m of matches) {
    out += line.slice(cursor, m.start);
    out += `[REDACTED:${m.rule.redactionTag}]`;
    cursor = m.end;
  }
  out += line.slice(cursor);
  return { text: out, count: matches.length };
}

function redactPlaintext(
  content: string,
  relPath: string,
  source: AgentSource,
  ignoreRuleIds: Set<string>,
  extraRules: SecretRule[] = [],
): { text: string; count: number } {
  const lines = content.split(/\r?\n/);
  let count = 0;
  const outLines = lines.map((line) => {
    if (!line) {
      return line;
    }
    const res = redactSingleLine(line, relPath, source, ignoreRuleIds, extraRules);
    count += res.count;
    return res.text;
  });
  return { text: outLines.join("\n"), count };
}

function redactJsonNode(
  node: unknown,
  relPath: string,
  source: AgentSource,
  ignoreRuleIds: Set<string>,
  extraRules: SecretRule[] = [],
): { value: unknown; count: number } {
  if (typeof node === "string") {
    if (node.includes("\n")) {
      const res = redactPlaintext(node, relPath, source, ignoreRuleIds, extraRules);
      return { value: res.text, count: res.count };
    }
    const res = redactSingleLine(node, relPath, source, ignoreRuleIds, extraRules);
    return { value: res.text, count: res.count };
  }
  if (Array.isArray(node)) {
    let count = 0;
    const arr = node.map((item) => {
      const res = redactJsonNode(item, relPath, source, ignoreRuleIds, extraRules);
      count += res.count;
      return res.value;
    });
    return { value: arr, count };
  }
  if (node !== null && typeof node === "object") {
    let count = 0;
    const next: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      const res = redactJsonNode(v, relPath, source, ignoreRuleIds, extraRules);
      count += res.count;
      next[k] = res.value;
    }
    return { value: next, count };
  }
  return { value: node, count: 0 };
}

export function validateJsonOrJsonl(format: "json" | "jsonl" | "text", content: string): boolean {
  if (format === "text") {
    return true;
  }
  try {
    if (format === "json") {
      JSON.parse(content);
      return true;
    }
    for (const line of content.split(/\r?\n/)) {
      if (!line.trim()) {
        continue;
      }
      JSON.parse(line);
    }
    return true;
  } catch {
    return false;
  }
}

export function redactContent(
  content: string,
  format: "json" | "jsonl" | "text",
  relPath: string,
  source: AgentSource,
  ignoreRuleIds: Set<string>,
  extraRules: SecretRule[] = [],
): { nextContent: string; count: number; validJsonAfter: boolean } {
  if (format === "json") {
    try {
      const parsed: unknown = JSON.parse(content);
      const res = redactJsonNode(parsed, relPath, source, ignoreRuleIds, extraRules);
      if (res.count === 0) {
        return { nextContent: content, count: 0, validJsonAfter: true };
      }
      const serialized = `${JSON.stringify(res.value, null, 2)}\n`;
      return {
        nextContent: serialized,
        count: res.count,
        validJsonAfter: validateJsonOrJsonl("json", serialized),
      };
    } catch {
      const fallback = redactPlaintext(content, relPath, source, ignoreRuleIds, extraRules);
      return {
        nextContent: fallback.text,
        count: fallback.count,
        validJsonAfter: validateJsonOrJsonl("json", fallback.text),
      };
    }
  }

  if (format === "jsonl") {
    const lines = content.split(/\r?\n/);
    const hadTrailingNewline = content.endsWith("\n");
    const effectiveLines =
      hadTrailingNewline && lines[lines.length - 1] === "" ? lines.slice(0, -1) : lines;

    let totalCount = 0;
    const outLines: string[] = [];
    for (const line of effectiveLines) {
      if (!line.trim()) {
        outLines.push(line);
        continue;
      }
      try {
        const parsed: unknown = JSON.parse(line);
        const res = redactJsonNode(parsed, relPath, source, ignoreRuleIds, extraRules);
        totalCount += res.count;
        outLines.push(res.count > 0 ? JSON.stringify(res.value) : line);
      } catch {
        const fallback = redactSingleLine(line, relPath, source, ignoreRuleIds, extraRules);
        totalCount += fallback.count;
        outLines.push(fallback.text);
      }
    }

    const joined = outLines.join("\n") + (hadTrailingNewline ? "\n" : "");
    return {
      nextContent: totalCount > 0 ? joined : content,
      count: totalCount,
      validJsonAfter: validateJsonOrJsonl("jsonl", totalCount > 0 ? joined : content),
    };
  }

  const plain = redactPlaintext(content, relPath, source, ignoreRuleIds, extraRules);
  return {
    nextContent: plain.count > 0 ? plain.text : content,
    count: plain.count,
    validJsonAfter: true,
  };
}

export type { AgentSource, RuleCategory, SecretRule, Severity };
