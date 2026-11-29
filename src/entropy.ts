import crypto from "node:crypto";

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

/**
 * Compute Shannon entropy in bits per character for a candidate secret string.
 */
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

/**
 * Mask a secret value deterministically so plaintext secrets are never exposed in logs or reports.
 */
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

/**
 * Produce a stable 12-char SHA-256 fingerprint for deduplication without storing raw secrets.
 */
export function secretFingerprint(ruleId: string, raw: string): string {
  return crypto.createHash("sha256").update(`${ruleId}:${raw}`).digest("hex").slice(0, 12);
}

/**
 * Heuristic placeholder/template filter to keep false positives near zero.
 */
export function isLikelyPlaceholder(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) {
    return true;
  }
  // Template variables & env interpolations are safe placeholders, not leaked values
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

  // Filter repeated trivial sequences (e.g. abcdefgh, 12345678)
  if (lower.length >= 6 && new Set(lower).size <= 3) {
    return true;
  }
  return false;
}
