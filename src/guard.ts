import fs from "node:fs";
import path from "node:path";
import { RECOMMENDED_GITIGNORE_ENTRIES } from "./discovery.js";
import { scanText } from "./scanner.js";
import type {
  Finding,
  GuardInstallOptions,
  GuardInstallResult,
  GuardUninstallOptions,
  GuardUninstallResult,
  HookEvaluation,
} from "./types.js";

const GIT_HOOK_MARKER_START = "# >>> clawleak guard pre-commit >>>";
const GIT_HOOK_MARKER_END = "# <<< clawleak guard pre-commit <<<";

const SENSITIVE_READ_PATTERN =
  /(?:^|[\s"'=/\\])(?:\.env(?:\.(?:local|prod|production|dev|development|staging))?|\.aws[/\\]credentials|\.ssh[/\\]id_(?:rsa|ed25519|ecdsa)|\.netrc|\.pypirc)(?=$|[\s"'])/i;

const READ_CMD_PATTERN = /\b(?:cat|head|tail|less|more|type|Get-Content|bat|strings|base64)\b/i;

function extractStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) {
      extractStrings(item, out);
    }
  } else if (value !== null && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      extractStrings(v, out);
    }
  }
  return out;
}

function isSensitiveFilePath(filePath: string): boolean {
  const lower = filePath.toLowerCase().trim();
  if (lower.endsWith(".example") || lower.endsWith(".sample") || lower.endsWith(".template")) {
    return false;
  }
  return SENSITIVE_READ_PATTERN.test(filePath);
}

/**
 * Evaluate a Claude Code PreToolUse / UserPromptSubmit JSON payload (from stdin)
 * to block inline credentials or raw credential-file reads before they enter transcripts.
 */
export function evaluateHookPayload(rawInput: string): HookEvaluation {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      allowed: true,
      hookType: "Unknown",
      findings: [],
      reason: "Empty payload.",
    };
  }

  let parsed: Record<string, unknown> | null = null;
  try {
    const candidate: unknown = JSON.parse(trimmed);
    if (candidate !== null && typeof candidate === "object" && !Array.isArray(candidate)) {
      parsed = candidate as Record<string, unknown>;
    }
  } catch {
    parsed = null;
  }

  if (!parsed) {
    const findings = scanText(trimmed, {
      file: "<hook-stdin>",
      relPath: "<hook-stdin>",
      source: "claude-code",
    });
    if (findings.length > 0) {
      return {
        allowed: false,
        hookType: "Unknown",
        findings,
        reason: `Blocked potential secret leak (${findings.map((f) => `${f.id}:${f.maskedPreview}`).join(", ")}).`,
      };
    }
    return { allowed: true, hookType: "Unknown", findings: [], reason: "Clean." };
  }

  const eventName = typeof parsed.hook_event_name === "string" ? parsed.hook_event_name : "";
  const toolName = typeof parsed.tool_name === "string" ? parsed.tool_name : undefined;
  const promptText = typeof parsed.prompt === "string" ? parsed.prompt : undefined;

  if (promptText !== undefined || eventName === "UserPromptSubmit") {
    const text = promptText ?? extractStrings(parsed).join("\n");
    const findings = scanText(text, {
      file: "<user-prompt>",
      relPath: "<user-prompt>",
      source: "claude-code",
    });
    if (findings.length > 0) {
      return {
        allowed: false,
        hookType: "UserPromptSubmit",
        findings,
        reason: `Prompt contains ${findings.length} potential plaintext secret(s): ${findings
          .map((f) => `${f.provider} (${f.maskedPreview})`)
          .join(", ")}. Pass via environment variables instead.`,
      };
    }
    return {
      allowed: true,
      hookType: "UserPromptSubmit",
      findings: [],
      reason: "Prompt is clean.",
    };
  }

  const toolInput = parsed.tool_input;
  const strings = extractStrings(toolInput ?? parsed);
  const joinedText = strings.join("\n");
  const findings: Finding[] = scanText(joinedText, {
    file: toolName ? `<tool:${toolName}>` : "<tool-input>",
    relPath: ".claude/hook-input",
    source: "claude-code",
  });

  if (findings.length > 0) {
    return {
      allowed: false,
      hookType: "PreToolUse",
      toolName,
      findings,
      reason: `Blocked ${toolName ?? "tool"} call containing ${findings.length} inline secret(s): ${findings
        .map((f) => `${f.provider} (${f.maskedPreview})`)
        .join(", ")}.`,
    };
  }

  if (toolName === "Read" && toolInput && typeof toolInput === "object") {
    const filePath = (toolInput as Record<string, unknown>).file_path;
    if (typeof filePath === "string" && isSensitiveFilePath(filePath)) {
      return {
        allowed: false,
        hookType: "PreToolUse",
        toolName,
        findings: [],
        reason: `Blocked direct Read of sensitive credential file '${filePath}' so contents do not enter session JSONL history.`,
      };
    }
  }

  if (toolName === "Bash" && toolInput && typeof toolInput === "object") {
    const command = (toolInput as Record<string, unknown>).command;
    if (
      typeof command === "string" &&
      READ_CMD_PATTERN.test(command) &&
      SENSITIVE_READ_PATTERN.test(command) &&
      !/\.env\.(?:example|sample|template)\b/i.test(command)
    ) {
      return {
        allowed: false,
        hookType: "PreToolUse",
        toolName,
        findings: [],
        reason:
          "Blocked shell read of sensitive credential file (.env / ~/.aws/credentials / SSH private key) to protect agent transcripts.",
      };
    }
  }

  return {
    allowed: true,
    hookType: eventName === "PreToolUse" || toolName ? "PreToolUse" : "Unknown",
    toolName,
    findings: [],
    reason: "Allowed.",
  };
}

function upsertGitignore(cwd: string): { updated: boolean; additions: string[] } {
  const gitignorePath = path.join(cwd, ".gitignore");
  const existing = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, "utf-8") : "";
  const existingLines = new Set(
    existing
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean),
  );
  const additions = RECOMMENDED_GITIGNORE_ENTRIES.filter((entry) => !existingLines.has(entry));
  if (additions.length === 0) {
    return { updated: false, additions: [] };
  }
  const prefix = existing.length > 0 && !existing.endsWith("\n") ? "\n" : "";
  const block = `${prefix}${existing ? "\n" : ""}# Added by clawleak guard\n${additions.join("\n")}\n`;
  fs.writeFileSync(gitignorePath, `${existing}${block}`, "utf-8");
  return { updated: true, additions };
}

function upsertGitPreCommitHook(cwd: string, commandPrefix: string): string | null {
  const gitDir = path.join(cwd, ".git");
  if (!fs.existsSync(gitDir) || !fs.statSync(gitDir).isDirectory()) {
    return null;
  }
  const hooksDir = path.join(gitDir, "hooks");
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, "pre-commit");
  const existing = fs.existsSync(hookPath) ? fs.readFileSync(hookPath, "utf-8") : "";
  if (existing.includes(GIT_HOOK_MARKER_START)) {
    return hookPath;
  }

  const snippet = [
    GIT_HOOK_MARKER_START,
    `${commandPrefix} scan --staged --fail-on high`,
    GIT_HOOK_MARKER_END,
  ].join("\n");

  const next = existing
    ? `${existing.trimEnd()}\n\n${snippet}\n`
    : `#!/bin/sh\nset -e\n\n${snippet}\n`;
  fs.writeFileSync(hookPath, next, { encoding: "utf-8", mode: 0o755 });
  return hookPath;
}

function upsertClaudePreToolUseHook(cwd: string, commandPrefix: string): string {
  const claudeDir = path.join(cwd, ".claude");
  fs.mkdirSync(claudeDir, { recursive: true });
  const settingsPath = path.join(claudeDir, "settings.json");

  let settings: Record<string, unknown> = {};
  if (fs.existsSync(settingsPath)) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(settingsPath, "utf-8"));
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        settings = parsed as Record<string, unknown>;
      }
    } catch {
      settings = {};
    }
  }

  const hooksObj =
    settings.hooks && typeof settings.hooks === "object" && !Array.isArray(settings.hooks)
      ? ({ ...(settings.hooks as Record<string, unknown>) } as Record<string, unknown>)
      : {};
  const existingPre = Array.isArray(hooksObj.PreToolUse) ? [...hooksObj.PreToolUse] : [];
  const hookCmd = `${commandPrefix} guard check-stdin`;

  const alreadyRegistered = existingPre.some((entry) => {
    if (!entry || typeof entry !== "object") {
      return false;
    }
    const inner = (entry as Record<string, unknown>).hooks;
    if (!Array.isArray(inner)) {
      return false;
    }
    return inner.some(
      (h) =>
        h &&
        typeof h === "object" &&
        String((h as Record<string, unknown>).command ?? "").includes("guard check-stdin"),
    );
  });

  if (!alreadyRegistered) {
    existingPre.push({
      matcher: "Bash|Read|Write|Edit",
      hooks: [
        {
          type: "command",
          command: hookCmd,
        },
      ],
    });
  }

  hooksObj.PreToolUse = existingPre;
  settings.hooks = hooksObj;
  fs.writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, "utf-8");
  return settingsPath;
}

/**
 * Idempotently harden .gitignore and install Git pre-commit & Claude Code PreToolUse guards.
 */
export function installGuards(options: GuardInstallOptions = {}): GuardInstallResult {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const commandPrefix = options.commandPrefix ?? "npx --yes clawleak";

  const gi = options.gitignore !== false ? upsertGitignore(cwd) : { updated: false, additions: [] };
  const gitHookPath = options.gitHook !== false ? upsertGitPreCommitHook(cwd, commandPrefix) : null;
  const claudeSettingsPath =
    options.claudeHook !== false ? upsertClaudePreToolUseHook(cwd, commandPrefix) : undefined;

  return {
    updatedGitignore: gi.updated,
    gitignoreAdditions: gi.additions,
    installedGitHook: gitHookPath !== null,
    ...(gitHookPath ? { gitHookPath } : {}),
    installedClaudeHook: claudeSettingsPath !== undefined,
    ...(claudeSettingsPath ? { claudeSettingsPath } : {}),
  };
}

function removeGitPreCommitHook(cwd: string): string | null {
  const hookPath = path.join(cwd, ".git", "hooks", "pre-commit");
  if (!fs.existsSync(hookPath)) {
    return null;
  }
  const existing = fs.readFileSync(hookPath, "utf-8");
  const startIdx = existing.indexOf(GIT_HOOK_MARKER_START);
  const endIdx = existing.indexOf(GIT_HOOK_MARKER_END);
  if (startIdx < 0 || endIdx < startIdx) {
    return null;
  }
  const afterEnd = endIdx + GIT_HOOK_MARKER_END.length;
  const remaining = `${existing.slice(0, startIdx)}${existing.slice(afterEnd)}`.trim();
  if (!remaining || remaining === "#!/bin/sh" || remaining === "#!/bin/sh\nset -e") {
    fs.rmSync(hookPath, { force: true });
  } else {
    fs.writeFileSync(hookPath, `${remaining}\n`, { encoding: "utf-8", mode: 0o755 });
  }
  return hookPath;
}

function removeClaudePreToolUseHook(cwd: string): string | null {
  const settingsPath = path.join(cwd, ".claude", "settings.json");
  if (!fs.existsSync(settingsPath)) {
    return null;
  }
  let settings: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(settingsPath, "utf-8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    settings = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  const hooksObj =
    settings.hooks && typeof settings.hooks === "object" && !Array.isArray(settings.hooks)
      ? ({ ...(settings.hooks as Record<string, unknown>) } as Record<string, unknown>)
      : null;
  if (!hooksObj || !Array.isArray(hooksObj.PreToolUse)) {
    return null;
  }

  const beforeLen = hooksObj.PreToolUse.length;
  const kept = hooksObj.PreToolUse.filter((entry) => {
    if (!entry || typeof entry !== "object") {
      return true;
    }
    const inner = (entry as Record<string, unknown>).hooks;
    if (!Array.isArray(inner)) {
      return true;
    }
    return !inner.some(
      (h) =>
        h &&
        typeof h === "object" &&
        String((h as Record<string, unknown>).command ?? "").includes("guard check-stdin"),
    );
  });

  if (kept.length === beforeLen) {
    return null;
  }
  if (kept.length === 0) {
    Reflect.deleteProperty(hooksObj, "PreToolUse");
  } else {
    hooksObj.PreToolUse = kept;
  }
  if (Object.keys(hooksObj).length === 0) {
    Reflect.deleteProperty(settings, "hooks");
  } else {
    settings.hooks = hooksObj;
  }
  fs.writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, "utf-8");
  return settingsPath;
}

/**
 * Cleanly uninstall clawleak Git pre-commit & Claude Code PreToolUse hook blocks while preserving user hooks.
 */
export function uninstallGuards(options: GuardUninstallOptions = {}): GuardUninstallResult {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const removedGit = options.gitHook !== false ? removeGitPreCommitHook(cwd) : null;
  const removedClaude = options.claudeHook !== false ? removeClaudePreToolUseHook(cwd) : null;

  return {
    removedGitHook: removedGit !== null,
    ...(removedGit ? { gitHookPath: removedGit } : {}),
    removedClaudeHook: removedClaude !== null,
    ...(removedClaude ? { claudeSettingsPath: removedClaude } : {}),
  };
}
