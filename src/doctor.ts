import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { auditGitHygiene } from "./discovery.js";
import { TOOL_VERSION } from "./scanner.js";
import type { DoctorCheck, DoctorOptions, DoctorReport, DoctorStatus } from "./types.js";

function isInsideGitRepo(cwd: string): boolean {
  try {
    const out = execFileSync("git", ["rev-parse", "--is-inside-work-tree"], {
      cwd,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return out.trim() === "true";
  } catch {
    return false;
  }
}

function checkGitIgnoreHygiene(cwd: string): DoctorCheck {
  const issues = auditGitHygiene(cwd);
  if (issues.length === 0) {
    return {
      id: "gitignore-hygiene",
      name: "Gitignore & Tracked Agent Files",
      status: "ok",
      detail:
        "No tracked or unignored .claude/settings.local.json, .env, or .aider* files detected.",
    };
  }
  const hasTracked = issues.some((i) => i.trackedInGit);
  const paths = issues.map((i) => i.path).join(", ");
  return {
    id: "gitignore-hygiene",
    name: "Gitignore & Tracked Agent Files",
    status: hasTracked ? "error" : "warning",
    detail: hasTracked
      ? `Sensitive file(s) actively tracked in Git: ${paths}.`
      : `Sensitive local agent/env file(s) missing from .gitignore: ${paths}.`,
    recommendation: "Run 'npx clawleak guard install' and 'git rm --cached' on tracked secrets.",
  };
}

function checkGitPreCommitHook(cwd: string): DoctorCheck {
  if (!isInsideGitRepo(cwd)) {
    return {
      id: "git-pre-commit-hook",
      name: "Git pre-commit Hook",
      status: "ok",
      detail: "Not inside a Git repository (skipped).",
    };
  }
  const hookPath = path.join(cwd, ".git", "hooks", "pre-commit");
  const exists = fs.existsSync(hookPath);
  const content = exists ? fs.readFileSync(hookPath, "utf-8") : "";
  if (content.includes("clawleak")) {
    return {
      id: "git-pre-commit-hook",
      name: "Git pre-commit Hook",
      status: "ok",
      detail: "Pre-commit hook invokes clawleak staged secret scanning.",
    };
  }
  return {
    id: "git-pre-commit-hook",
    name: "Git pre-commit Hook",
    status: "warning",
    detail: "Git pre-commit hook does not run clawleak yet.",
    recommendation: "Run 'npx clawleak guard install' to add staged commit leak protection.",
  };
}

function checkClaudeHook(cwd: string): DoctorCheck {
  const settingsPath = path.join(cwd, ".claude", "settings.json");
  if (!fs.existsSync(settingsPath)) {
    return {
      id: "claude-pretooluse-hook",
      name: "Claude Code PreToolUse Hook",
      status: "warning",
      detail: ".claude/settings.json has no clawleak PreToolUse hook configured.",
      recommendation:
        "Run 'npx clawleak guard install' to block inline secrets before transcripts.",
    };
  }
  try {
    const raw = fs.readFileSync(settingsPath, "utf-8");
    if (raw.includes("guard check-stdin")) {
      return {
        id: "claude-pretooluse-hook",
        name: "Claude Code PreToolUse Hook",
        status: "ok",
        detail: "Claude Code PreToolUse guard hook is active.",
      };
    }
  } catch {
    // treat unreadable config as missing hook
  }
  return {
    id: "claude-pretooluse-hook",
    name: "Claude Code PreToolUse Hook",
    status: "warning",
    detail: ".claude/settings.json exists without a clawleak PreToolUse guard hook.",
    recommendation: "Run 'npx clawleak guard install' to register guard check-stdin.",
  };
}

function checkCredentialPermissions(
  homeDir: string,
  statModeProvider?: (absPath: string) => number | undefined,
): DoctorCheck {
  const candidateRel = [
    path.join(".codex", "auth.json"),
    path.join(".gemini", "oauth_creds.json"),
    path.join(".claude", ".credentials.json"),
    ".claude.json",
  ];
  const exposed: string[] = [];

  for (const rel of candidateRel) {
    const abs = path.join(homeDir, rel);
    if (!fs.existsSync(abs)) {
      continue;
    }
    const mode =
      statModeProvider !== undefined
        ? statModeProvider(abs)
        : process.platform === "win32"
          ? undefined
          : fs.statSync(abs).mode;
    if (mode !== undefined && (mode & 0o077) !== 0) {
      exposed.push(`~/${rel.split(path.sep).join("/")} (mode ${(mode & 0o777).toString(8)})`);
    }
  }

  if (exposed.length > 0) {
    return {
      id: "credential-permissions",
      name: "Agent Credential File Permissions",
      status: "warning",
      detail: `Group/world-readable credential file(s): ${exposed.join(", ")}.`,
      recommendation: "Restrict permissions with chmod 600 on those credential files.",
    };
  }

  return {
    id: "credential-permissions",
    name: "Agent Credential File Permissions",
    status: "ok",
    detail: "Checked local agent auth files have no excessive POSIX group/world permissions.",
  };
}

/**
 * Audit repository guard configuration, .gitignore hygiene, hooks, and credential permissions.
 */
export function runDoctor(options: DoctorOptions = {}): DoctorReport {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const homeDir = path.resolve(options.homeDir ?? os.homedir());

  const checks: DoctorCheck[] = [
    checkGitIgnoreHygiene(cwd),
    checkGitPreCommitHook(cwd),
    checkClaudeHook(cwd),
    checkCredentialPermissions(homeDir, options.statModeProvider),
  ];

  const summary = {
    ok: checks.filter((c) => c.status === "ok").length,
    warnings: checks.filter((c) => c.status === "warning").length,
    errors: checks.filter((c) => c.status === "error").length,
  };

  return {
    version: TOOL_VERSION,
    checkedAt: new Date().toISOString(),
    summary,
    checks,
  };
}

export function parseDoctorCheckList(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  const seen = new Set<string>();
  const ids: string[] = [];
  for (const part of raw.split(",")) {
    const norm = part.trim().toLowerCase();
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      ids.push(norm);
    }
  }
  return ids;
}

export function filterDoctorChecks(
  report: DoctorReport,
  onlyIssues: boolean,
  excludeCheckIds: string[] = [],
  includeCheckIds: string[] = [],
): DoctorReport {
  const included = new Set(includeCheckIds.map((id) => id.trim().toLowerCase()).filter(Boolean));
  const excluded = new Set(excludeCheckIds.map((id) => id.trim().toLowerCase()).filter(Boolean));
  const hasScope = included.size > 0 || excluded.size > 0;
  const scoped = hasScope
    ? report.checks.filter((c) => {
        const id = c.id.toLowerCase();
        if (included.size > 0 && !included.has(id)) {
          return false;
        }
        return !excluded.has(id);
      })
    : report.checks;
  const summary = hasScope
    ? {
        ok: scoped.filter((c) => c.status === "ok").length,
        warnings: scoped.filter((c) => c.status === "warning").length,
        errors: scoped.filter((c) => c.status === "error").length,
      }
    : report.summary;
  const checks = onlyIssues ? scoped.filter((c) => c.status !== "ok") : scoped;
  return {
    ...report,
    summary,
    checks,
  };
}

export function shouldFailDoctor(report: DoctorReport, threshold?: "warning" | "error"): boolean {
  if (!threshold) {
    return false;
  }
  if (threshold === "error") {
    return report.summary.errors > 0;
  }
  return report.summary.errors > 0 || report.summary.warnings > 0;
}

export function formatDoctorReport(report: DoctorReport): string {
  const labelMap: Record<DoctorStatus, string> = {
    ok: "OK  ",
    warning: "WARN",
    error: "ERR ",
  };
  const lines = [
    `clawleak doctor v${report.version} — Guard & Environment Audit`,
    `Summary: ${report.summary.ok} ok, ${report.summary.warnings} warning(s), ${report.summary.errors} error(s)`,
    "",
  ];
  if (report.checks.length === 0) {
    lines.push("No warning or error checks to display.");
  } else {
    for (const c of report.checks) {
      lines.push(`[${labelMap[c.status]}] ${c.name}: ${c.detail}`);
      if (c.recommendation) {
        lines.push(`       -> ${c.recommendation}`);
      }
    }
  }
  return `${lines.join("\n")}\n`;
}
