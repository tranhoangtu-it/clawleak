import fs from "node:fs";
import path from "node:path";
import { discoverScanTargets, filterTargetsBySource } from "./discovery.js";
import { collectLineMatches, loadCustomRules, loadIgnoreConfig } from "./scanner.js";
import type {
  AgentSource,
  CleanFileResult,
  CleanOptions,
  CleanReport,
  SecretRule,
} from "./types.js";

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

function detectFormat(filePath: string): "json" | "jsonl" | "text" {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".jsonl")) {
    return "jsonl";
  }
  if (lower.endsWith(".json")) {
    return "json";
  }
  return "text";
}

function validateJsonOrJsonl(format: "json" | "jsonl" | "text", content: string): boolean {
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

function writeAtomic(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.clawleak.tmp.${process.pid}.${Date.now()}`,
  );
  fs.writeFileSync(tmpPath, content, { encoding: "utf-8", mode: 0o600 });
  fs.renameSync(tmpPath, targetPath);
}

/**
 * Redact detected plaintext secrets inside local AI agent configs, transcripts, and workspace files.
 * Runs in dry-run mode unless `options.write === true`.
 */
export function cleanFiles(options: CleanOptions = {}): CleanReport {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const write = options.write === true;
  const backup = options.backup !== false;
  const ignore = loadIgnoreConfig(cwd, options.ignoreRules);
  const customRules = options.customRules ?? loadCustomRules(cwd, options.rulesFile);
  const targets = filterTargetsBySource(
    discoverScanTargets({
      cwd: options.cwd,
      homeDir: options.homeDir,
      targets: options.targets,
      sources: options.sources,
      agentsOnly: options.agentsOnly,
      repoOnly: options.repoOnly,
      includeHome: options.includeHome,
      includeRepo: options.includeRepo,
    }),
    options.sources,
  );

  const results: CleanFileResult[] = [];
  let totalFilesModified = 0;
  let totalRedactions = 0;

  for (const target of targets) {
    const normalizedRel = target.relPath.split(path.sep).join("/");
    if (ignore.pathPatterns.some((re) => re.test(normalizedRel) || re.test(target.displayPath))) {
      continue;
    }
    let content: string;
    try {
      content = fs.readFileSync(target.absolutePath, "utf-8");
    } catch {
      continue;
    }

    const format = detectFormat(target.absolutePath);
    const { nextContent, count, validJsonAfter } = redactContent(
      content,
      format,
      normalizedRel,
      target.source,
      ignore.ruleIds,
      customRules,
    );

    if (count === 0) {
      continue;
    }

    let backupPath: string | undefined;
    let written = false;

    if (write && validJsonAfter) {
      if (backup) {
        backupPath = `${target.absolutePath}.clawleak.bak`;
        fs.writeFileSync(backupPath, content, { encoding: "utf-8", mode: 0o600 });
      }
      writeAtomic(target.absolutePath, nextContent);
      written = true;
      totalFilesModified++;
    } else if (!write) {
      totalFilesModified++;
    }

    totalRedactions += count;
    results.push({
      file: target.displayPath,
      source: target.source,
      format,
      findingsRedacted: count,
      ...(backupPath ? { backupPath } : {}),
      written,
      validJsonAfter,
    });
  }

  return {
    dryRun: !write,
    totalFilesModified,
    totalRedactions,
    results,
  };
}
