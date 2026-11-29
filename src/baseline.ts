import fs from "node:fs";
import path from "node:path";
import { TOOL_VERSION } from "./scanner.js";
import type { Finding, ScanReport } from "./types.js";

export const DEFAULT_BASELINE_FILENAME = ".clawleak-baseline.json";

export interface BaselineEntry {
  fingerprint: string;
  id: string;
  relPath: string;
  provider: string;
}

export interface BaselineFile {
  version: string;
  generatedAt: string;
  entries: BaselineEntry[];
}

function baselineKey(fingerprint: string, relPath: string): string {
  return `${fingerprint}::${relPath}`;
}

/**
 * Load a `.clawleak-baseline.json` (or explicit `--baseline` path) if present.
 */
export function loadBaseline(cwd: string, baselineFile?: string): BaselineFile | null {
  const explicit = baselineFile !== undefined && baselineFile.trim() !== "";
  const resolved = explicit
    ? path.resolve(cwd, baselineFile.trim())
    : path.join(cwd, DEFAULT_BASELINE_FILENAME);

  if (!fs.existsSync(resolved)) {
    if (explicit) {
      throw new Error(`Baseline file not found: ${resolved}`);
    }
    return null;
  }

  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(resolved, "utf-8"));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON in baseline file '${resolved}': ${msg}`);
  }

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Baseline file '${resolved}' must be a JSON object with an entries array`);
  }
  const obj = raw as Record<string, unknown>;
  if (!Array.isArray(obj.entries)) {
    throw new Error(`Baseline file '${resolved}' is missing an entries array`);
  }

  const entries: BaselineEntry[] = [];
  for (let i = 0; i < obj.entries.length; i++) {
    const item = obj.entries[i];
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`Baseline entry #${i + 1} in '${resolved}' must be an object`);
    }
    const rec = item as Record<string, unknown>;
    const fingerprint = typeof rec.fingerprint === "string" ? rec.fingerprint.trim() : "";
    const id = typeof rec.id === "string" ? rec.id.trim() : "";
    const relPath = typeof rec.relPath === "string" ? rec.relPath.trim() : "*";
    const provider = typeof rec.provider === "string" ? rec.provider.trim() : "Unknown";
    if (!fingerprint || !id) {
      throw new Error(`Baseline entry #${i + 1} requires non-empty fingerprint and id`);
    }
    entries.push({ fingerprint, id, relPath, provider });
  }

  return {
    version: typeof obj.version === "string" ? obj.version : TOOL_VERSION,
    generatedAt: typeof obj.generatedAt === "string" ? obj.generatedAt : new Date(0).toISOString(),
    entries,
  };
}

/**
 * Filter findings against a loaded baseline snapshot, returning unbaselined findings and suppressed count.
 */
export function filterFindingsByBaseline(
  findings: Finding[],
  baseline: BaselineFile | null,
): { kept: Finding[]; suppressed: number } {
  if (!baseline || baseline.entries.length === 0) {
    return { kept: findings, suppressed: 0 };
  }
  const exactKeys = new Set<string>();
  const globalFingerprints = new Set<string>();
  for (const entry of baseline.entries) {
    if (entry.relPath === "*") {
      globalFingerprints.add(entry.fingerprint);
    } else {
      exactKeys.add(baselineKey(entry.fingerprint, entry.relPath));
    }
  }

  const kept: Finding[] = [];
  let suppressed = 0;
  for (const f of findings) {
    if (
      globalFingerprints.has(f.fingerprint) ||
      exactKeys.has(baselineKey(f.fingerprint, f.relPath))
    ) {
      suppressed++;
    } else {
      kept.push(f);
    }
  }
  return { kept, suppressed };
}

/**
 * Persist all active findings from a ScanReport into a deduplicated `.clawleak-baseline.json` snapshot.
 */
export function writeBaseline(
  cwd: string,
  report: ScanReport,
  outFile = DEFAULT_BASELINE_FILENAME,
): { path: string; count: number } {
  const abs = path.resolve(cwd, outFile);
  fs.mkdirSync(path.dirname(abs), { recursive: true });

  const seen = new Set<string>();
  const entries: BaselineEntry[] = [];
  for (const f of report.findings) {
    const key = baselineKey(f.fingerprint, f.relPath);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    entries.push({
      fingerprint: f.fingerprint,
      id: f.id,
      relPath: f.relPath,
      provider: f.provider,
    });
  }

  entries.sort((a, b) => a.relPath.localeCompare(b.relPath) || a.id.localeCompare(b.id));
  const payload: BaselineFile = {
    version: report.version,
    generatedAt: report.scannedAt,
    entries,
  };
  fs.writeFileSync(abs, `${JSON.stringify(payload, null, 2)}\n`, "utf-8");
  return { path: abs, count: entries.length };
}
