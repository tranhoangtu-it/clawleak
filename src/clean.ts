import fs from "node:fs";
import path from "node:path";
import { redactContent } from "./core.js";
import { discoverScanTargets, filterTargetsBySource } from "./discovery.js";
import { loadCustomRules, loadIgnoreConfig } from "./scanner.js";
import type { CleanFileResult, CleanOptions, CleanReport } from "./types.js";

export { redactContent };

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
      excludeSources: options.excludeSources,
      agentsOnly: options.agentsOnly,
      repoOnly: options.repoOnly,
      includeHome: options.includeHome,
      includeRepo: options.includeRepo,
    }),
    options.sources,
    options.excludeSources,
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
