import crypto from "node:crypto";

export { isLikelyPlaceholder, maskSecret, shannonEntropy } from "./core.js";

/**
 * Produce a stable 12-char SHA-256 fingerprint for deduplication without storing raw secrets.
 */
export function secretFingerprint(ruleId: string, raw: string): string {
  return crypto.createHash("sha256").update(`${ruleId}:${raw}`).digest("hex").slice(0, 12);
}
