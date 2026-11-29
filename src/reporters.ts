import { BUILTIN_RULES } from "./rules.js";
import { TOOL_VERSION } from "./scanner.js";
import type { ScanReport, SecretRule, Severity } from "./types.js";

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

function badgeColor(score: number): string {
  if (score >= 90) {
    return "brightgreen";
  }
  if (score >= 75) {
    return "green";
  }
  if (score >= 55) {
    return "yellow";
  }
  if (score >= 35) {
    return "orange";
  }
  return "red";
}

function ansi(code: string, text: string, enabled: boolean): string {
  return enabled ? `\u001b[${code}m${text}\u001b[0m` : text;
}

function colorSeverity(severity: Severity, enabled: boolean): string {
  const label = severity.toUpperCase().padEnd(8);
  if (severity === "critical") {
    return ansi("31;1", label, enabled);
  }
  if (severity === "high") {
    return ansi("91", label, enabled);
  }
  if (severity === "medium") {
    return ansi("33", label, enabled);
  }
  return ansi("36", label, enabled);
}

/**
 * Render a human-readable terminal audit report with strictly masked previews.
 */
export function formatTextReport(report: ScanReport, color = false): string {
  const lines: string[] = [];
  lines.push(ansi("1", `clawleak v${report.version} — AI Agent Secret Hygiene Audit`, color));
  lines.push(
    `Hygiene Score: ${ansi("1", `${report.hygiene.score}/100 (Grade ${report.hygiene.grade})`, color)} | Files scanned: ${report.filesScanned} | Skipped: ${report.filesSkipped}`,
  );

  if (report.discoveredStores.length > 0) {
    const stores = report.discoveredStores.map((s) => `${s.source}(${s.count})`).join(", ");
    lines.push(`Stores audited: ${stores}`);
  }
  if (report.baselineSuppressed && report.baselineSuppressed > 0) {
    lines.push(`Baseline suppressed: ${report.baselineSuppressed} known finding(s)`);
  }

  lines.push("");

  if (report.findings.length === 0) {
    lines.push(ansi("32", "No plaintext secrets detected.", color));
  } else {
    lines.push(
      `Findings (${report.findings.length}): critical=${report.countsBySeverity.critical}, high=${report.countsBySeverity.high}, medium=${report.countsBySeverity.medium}, low=${report.countsBySeverity.low}`,
    );
    lines.push("-".repeat(88));
    for (const f of report.findings) {
      lines.push(
        `${colorSeverity(f.severity, color)} ${f.id} [${f.source}] ${f.file}:${f.line}:${f.column}`,
      );
      lines.push(`         provider=${f.provider} preview=${f.maskedPreview} fp=${f.fingerprint}`);
    }
  }

  if (report.gitIssues.length > 0) {
    lines.push("");
    lines.push(ansi("33", `Git Hygiene Warnings (${report.gitIssues.length}):`, color));
    for (const issue of report.gitIssues) {
      const status = issue.trackedInGit ? "TRACKED IN GIT" : "NOT IN .gitignore";
      lines.push(`  [${issue.severity.toUpperCase()}] ${issue.path} (${status})`);
      lines.push(`    -> ${issue.recommendation}`);
    }
  }

  if (report.findings.length > 0 || report.gitIssues.length > 0) {
    lines.push("");
    lines.push("Next steps:");
    if (report.findings.length > 0) {
      lines.push("  1. Scrub leaked secrets safely (dry-run first): npx clawleak clean");
      lines.push("     Apply in-place with .bak backups:             npx clawleak clean --write");
      lines.push("     Rotate any exposed production credentials at their provider.");
    }
    if (report.gitIssues.length > 0) {
      lines.push(
        "  2. Harden .gitignore & install pre-commit + Claude hooks: npx clawleak guard install",
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatJsonReport(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * Render a SARIF 2.1.0 report suitable for GitHub Code Scanning alerts.
 */
export function formatSarifReport(report: ScanReport, extraRules: SecretRule[] = []): string {
  const mergedRules = extraRules.length > 0 ? [...BUILTIN_RULES, ...extraRules] : BUILTIN_RULES;
  const seenIds = new Set(mergedRules.map((r) => r.id));
  const findingFallbackRules = report.findings
    .filter((f) => !seenIds.has(f.id) && seenIds.add(f.id))
    .map((f) => ({
      id: f.id,
      name: f.ruleName,
      description: f.reason,
      severity: f.severity,
      category: "agent-config" as const,
      provider: f.provider,
    }));
  const allRules = [...mergedRules, ...findingFallbackRules];

  const sarif = {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "clawleak",
            version: TOOL_VERSION,
            informationUri: "https://github.com/tranhoangtu-it/clawleak",
            rules: allRules.map((rule) => ({
              id: rule.id,
              name: rule.name,
              shortDescription: { text: rule.name },
              fullDescription: { text: rule.description },
              defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
              properties: {
                category: rule.category,
                provider: rule.provider,
                severity: rule.severity,
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.id,
          level: SARIF_LEVEL[f.severity],
          message: {
            text: `${f.ruleName} in ${f.source} (${f.maskedPreview}). ${f.reason}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.relPath.replace(/^~\//, ""),
                },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                },
              },
            },
          ],
          partialFingerprints: {
            "clawleak/v1": f.fingerprint,
          },
        })),
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [
    "## clawleak Security Audit",
    "",
    `- **Hygiene Score:** \`${report.hygiene.score}/100\` (**Grade ${report.hygiene.grade}**)`,
    `- **Files Scanned:** \`${report.filesScanned}\` (Skipped: \`${report.filesSkipped}\`)`,
    `- **Findings:** \`${report.findings.length}\` (\`${report.countsBySeverity.critical}\` critical, \`${report.countsBySeverity.high}\` high, \`${report.countsBySeverity.medium}\` medium)`,
    ...(report.baselineSuppressed && report.baselineSuppressed > 0
      ? [`- **Baseline Suppressed:** \`${report.baselineSuppressed}\``]
      : []),
    "",
  ];

  if (report.findings.length > 0) {
    lines.push("| Severity | Rule | Store | Location | Preview |");
    lines.push("|---|---|---|---|---|");
    for (const f of report.findings) {
      lines.push(
        `| \`${f.severity}\` | \`${f.id}\` | \`${f.source}\` | \`${f.file}:${f.line}\` | \`${f.maskedPreview}\` |`,
      );
    }
    lines.push("");
  }

  if (report.gitIssues.length > 0) {
    lines.push("### Git Hygiene Warnings", "");
    for (const issue of report.gitIssues) {
      lines.push(`- **${issue.path}** (${issue.severity}): ${issue.recommendation}`);
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}

export function formatBadgeJson(report: ScanReport): string {
  return `${JSON.stringify(
    {
      schemaVersion: 1,
      label: "clawleak hygiene",
      message: `${report.hygiene.score}/100 (${report.hygiene.grade})`,
      color: badgeColor(report.hygiene.score),
    },
    null,
    2,
  )}\n`;
}
