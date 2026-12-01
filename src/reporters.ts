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
        properties: {
          hygieneScore: report.hygiene.score,
          hygieneGrade: report.hygiene.grade,
          filesScanned: report.filesScanned,
          filesSkipped: report.filesSkipped,
          baselineSuppressed: report.baselineSuppressed ?? 0,
          storesCount: report.discoveredStores.length,
          gitIssuesCount: report.gitIssues.length,
          scannedAt: report.scannedAt,
          countsBySeverity: report.countsBySeverity,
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

function escapeMd(raw: string): string {
  return raw.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [
    "## clawleak Security Audit",
    "",
    `- **Hygiene Score:** \`${report.hygiene.score}/100\` (**Grade ${report.hygiene.grade}**)`,
    `- **Version:** \`v${escapeMd(report.version)}\``,
    `- **Scanned At:** \`${escapeMd(report.scannedAt)}\``,
    `- **Files Scanned:** \`${report.filesScanned}\` (Skipped: \`${report.filesSkipped}\`)`,
    `- **Findings:** \`${report.findings.length}\` (\`${report.countsBySeverity.critical}\` critical, \`${report.countsBySeverity.high}\` high, \`${report.countsBySeverity.medium}\` medium, \`${report.countsBySeverity.low}\` low)`,
    ...(report.discoveredStores.length > 0
      ? [
          `- **Stores Audited:** ${report.discoveredStores.map((s) => `\`${s.source}\` (${s.count})`).join(", ")}`,
        ]
      : []),
    ...(report.gitIssues.length > 0
      ? [`- **Git Hygiene Warnings:** \`${report.gitIssues.length}\``]
      : []),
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
        `| \`${f.severity}\` | \`${f.id}\` | \`${f.source}\` | \`${escapeMd(f.file)}:${f.line}\` | \`${escapeMd(f.maskedPreview)}\` |`,
      );
    }
    lines.push("");
  } else if (report.gitIssues.length === 0) {
    lines.push("No plaintext secrets or Git hygiene issues detected.", "");
  }

  if (report.gitIssues.length > 0) {
    lines.push("### Git Hygiene Warnings", "");
    for (const issue of report.gitIssues) {
      const tracking = issue.trackedInGit ? "tracked in Git" : "not in .gitignore";
      lines.push(
        `- **${escapeMd(issue.path)}** (\`${issue.severity}\`, ${tracking}): ${escapeMd(issue.recommendation)}`,
      );
    }
    lines.push("");
  }

  return `${lines.join("\n")}\n`;
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Render a JUnit XML report for CI dashboards and test-result aggregators.
 */
export function formatJunitReport(report: ScanReport): string {
  const cases: string[] = [];

  for (const f of report.findings) {
    const name = escapeXml(`${f.id} in ${f.relPath}:${f.line}:${f.column}`);
    const cls = escapeXml(`clawleak.${f.source}`);
    const msg = escapeXml(`${f.ruleName} (${f.maskedPreview})`);
    const body = escapeXml(
      `${f.reason}\nprovider=${f.provider}\nseverity=${f.severity}\npreview=${f.maskedPreview}\nfingerprint=${f.fingerprint}`,
    );
    cases.push(
      `    <testcase name="${name}" classname="${cls}"><failure message="${msg}" type="${escapeXml(f.severity)}">${body}</failure></testcase>`,
    );
  }

  for (const issue of report.gitIssues) {
    const state = issue.trackedInGit ? "tracked-in-git" : "unignored-agent-file";
    const name = escapeXml(`git-hygiene:${state} ${issue.path}`);
    const msg = escapeXml(issue.recommendation);
    cases.push(
      `    <testcase name="${name}" classname="clawleak.git-hygiene"><failure message="${msg}" type="${escapeXml(issue.severity)}">${msg}</failure></testcase>`,
    );
  }

  const failures = cases.length;
  if (cases.length === 0) {
    cases.push(`    <testcase name="secret-hygiene-audit" classname="clawleak"/>`);
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="clawleak" tests="${cases.length}" failures="${failures}">`,
    `  <testsuite name="clawleak.secret-hygiene" tests="${cases.length}" failures="${failures}" timestamp="${escapeXml(report.scannedAt)}">`,
    "    <properties>",
    `      <property name="clawleak.version" value="${escapeXml(report.version)}"/>`,
    `      <property name="scanned.at" value="${escapeXml(report.scannedAt)}"/>`,
    `      <property name="hygiene.score" value="${report.hygiene.score}"/>`,
    `      <property name="hygiene.grade" value="${escapeXml(report.hygiene.grade)}"/>`,
    `      <property name="files.scanned" value="${report.filesScanned}"/>`,
    `      <property name="files.skipped" value="${report.filesSkipped}"/>`,
    `      <property name="baseline.suppressed" value="${report.baselineSuppressed ?? 0}"/>`,
    `      <property name="stores.count" value="${report.discoveredStores.length}"/>`,
    `      <property name="git.issues" value="${report.gitIssues.length}"/>`,
    `      <property name="findings.total" value="${report.findings.length}"/>`,
    `      <property name="findings.critical" value="${report.countsBySeverity.critical}"/>`,
    `      <property name="findings.high" value="${report.countsBySeverity.high}"/>`,
    `      <property name="findings.medium" value="${report.countsBySeverity.medium}"/>`,
    `      <property name="findings.low" value="${report.countsBySeverity.low}"/>`,
    "    </properties>",
    ...cases,
    "  </testsuite>",
    "</testsuites>",
    "",
  ].join("\n");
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
