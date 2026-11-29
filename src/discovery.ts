import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { AgentSource, GitExposureIssue, ScanOptions, ScanTarget } from "./types.js";

export const VALID_AGENT_SOURCES: ReadonlySet<AgentSource> = new Set<AgentSource>([
  "claude-code",
  "codex",
  "gemini-cli",
  "cursor",
  "windsurf",
  "vscode-mcp",
  "claude-desktop",
  "opencode",
  "cline",
  "continue",
  "zed",
  "aider",
  "dotenv",
  "git-repo",
]);

/**
 * Parse and validate comma-separated or repeated `--source` agent/file store names.
 */
export function parseAgentSources(raw: string | string[]): AgentSource[] {
  const inputs = Array.isArray(raw) ? raw : [raw];
  const seen = new Set<AgentSource>();
  const ordered: AgentSource[] = [];
  for (const item of inputs) {
    for (const part of item.split(",")) {
      const normalized = part.trim().toLowerCase();
      if (!normalized) {
        continue;
      }
      if (!VALID_AGENT_SOURCES.has(normalized as AgentSource)) {
        throw new Error(
          `Invalid --source '${part.trim()}'. Expected one of: ${[...VALID_AGENT_SOURCES].join("|")}.`,
        );
      }
      const typed = normalized as AgentSource;
      if (!seen.has(typed)) {
        seen.add(typed);
        ordered.push(typed);
      }
    }
  }
  if (ordered.length === 0) {
    throw new Error(
      `Empty --source value. Expected one of: ${[...VALID_AGENT_SOURCES].join("|")}.`,
    );
  }
  return ordered;
}

/**
 * Filter discovered targets to only the requested AI agent / repo source stores.
 */
export function filterTargetsBySource(
  targets: ScanTarget[],
  sources?: AgentSource[],
): ScanTarget[] {
  if (!sources || sources.length === 0) {
    return targets;
  }
  const allowed = new Set<AgentSource>(sources);
  return targets.filter((t) => allowed.has(t.source));
}

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  "target",
  ".venv",
  "venv",
  "__pycache__",
  ".cache",
  ".turbo",
]);

const SKIP_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".mp4",
  ".mp3",
  ".wav",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
  ".lock",
  ".sqlite",
  ".db",
]);

const SKIP_FILENAMES = new Set(["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock"]);

export const RECOMMENDED_GITIGNORE_ENTRIES = [
  ".claude/settings.local.json",
  ".aider.chat.history.md",
  ".aider.input.history",
  ".env",
  ".env.local",
  ".env.*.local",
  "*.clawleak.bak",
];

const SENSITIVE_REPO_DOTFILES: Array<{ rel: string; severityWhenExposed: "critical" | "high" }> = [
  { rel: ".claude/settings.local.json", severityWhenExposed: "critical" },
  { rel: ".aider.chat.history.md", severityWhenExposed: "high" },
  { rel: ".aider.input.history", severityWhenExposed: "high" },
  { rel: ".env", severityWhenExposed: "critical" },
  { rel: ".env.local", severityWhenExposed: "critical" },
  { rel: ".env.production", severityWhenExposed: "critical" },
];

function toDisplayPath(absPath: string, cwd: string, homeDir: string): string {
  const relCwd = path.relative(cwd, absPath);
  if (relCwd && !relCwd.startsWith("..") && !path.isAbsolute(relCwd)) {
    return relCwd.split(path.sep).join("/");
  }
  const relHome = path.relative(homeDir, absPath);
  if (relHome && !relHome.startsWith("..") && !path.isAbsolute(relHome)) {
    return `~/${relHome.split(path.sep).join("/")}`;
  }
  return absPath.split(path.sep).join("/");
}

function toRelPath(absPath: string, cwd: string): string {
  const rel = path.relative(cwd, absPath);
  if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
    return rel.split(path.sep).join("/");
  }
  return absPath.split(path.sep).join("/");
}

/**
 * Infer AI agent or file source classification from a filesystem path.
 */
export function classifyPathSource(absPath: string): AgentSource {
  const norm = absPath.split(path.sep).join("/").toLowerCase();
  const base = path.basename(norm);

  if (norm.includes("/.claude/") || base === "settings.local.json") {
    return "claude-code";
  }
  if (norm.includes("/claude/claude_desktop_config.json")) {
    return "claude-desktop";
  }
  if (norm.includes("/.codex/")) {
    return "codex";
  }
  if (norm.includes("/.gemini/")) {
    return "gemini-cli";
  }
  if (norm.includes("/.cursor/") || base === ".cursorrules") {
    return "cursor";
  }
  if (norm.includes("/windsurf/") || norm.includes("/.windsurf/")) {
    return "windsurf";
  }
  if (norm.includes("/.vscode/mcp.json") || norm.includes("/code/user/mcp.json")) {
    return "vscode-mcp";
  }
  if (norm.includes("opencode")) {
    return "opencode";
  }
  if (
    norm.includes("cline_mcp_settings.json") ||
    norm.includes("/.cline/") ||
    base === ".clinerules"
  ) {
    return "cline";
  }
  if (norm.includes("/.continue/")) {
    return "continue";
  }
  if (norm.includes("/.zed/") || norm.includes("/zed/settings.json")) {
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

function shouldSkipFilename(filePath: string): boolean {
  const base = path.basename(filePath);
  if (base.endsWith(".clawleak.bak")) {
    return true;
  }
  if (SKIP_FILENAMES.has(base)) {
    return true;
  }
  const ext = path.extname(base).toLowerCase();
  return SKIP_EXTENSIONS.has(ext);
}

function collectFilesRecursive(
  dirPath: string,
  maxDepth: number,
  maxFiles: number,
  out: string[],
  depth = 0,
): void {
  if (depth > maxDepth || out.length >= maxFiles) {
    return;
  }
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (out.length >= maxFiles) {
      return;
    }
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) {
        continue;
      }
      collectFilesRecursive(full, maxDepth, maxFiles, out, depth + 1);
    } else if (entry.isFile() && !shouldSkipFilename(full)) {
      out.push(full);
    }
  }
}

function addTargetIfExists(
  map: Map<string, ScanTarget>,
  absPath: string,
  source: AgentSource,
  cwd: string,
  homeDir: string,
): void {
  const resolved = path.resolve(absPath);
  if (map.has(resolved) || shouldSkipFilename(resolved)) {
    return;
  }
  try {
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) {
      return;
    }
  } catch {
    return;
  }
  map.set(resolved, {
    absolutePath: resolved,
    displayPath: toDisplayPath(resolved, cwd, homeDir),
    relPath: toRelPath(resolved, cwd),
    source,
  });
}

function runGit(args: string[], cwd: string): { ok: boolean; stdout: string } {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf-8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { ok: true, stdout };
  } catch {
    return { ok: false, stdout: "" };
  }
}

function addGitDiffTargets(
  gitArgs: string[],
  cwd: string,
  homeDir: string,
  targetMap: Map<string, ScanTarget>,
): boolean {
  const diffOut = runGit(gitArgs, cwd);
  if (!diffOut.ok) {
    return false;
  }
  for (const rel of diffOut.stdout.split(/\r?\n/)) {
    const trimmed = rel.trim();
    if (trimmed) {
      const abs = path.join(cwd, trimmed);
      addTargetIfExists(targetMap, abs, classifyPathSource(abs), cwd, homeDir);
    }
  }
  return true;
}

/**
 * Discover all local AI agent configuration/transcript files and workspace targets.
 */
export function discoverScanTargets(options: ScanOptions = {}): ScanTarget[] {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const homeOverridden = options.homeDir !== undefined;
  const homeDir = path.resolve(options.homeDir ?? os.homedir());
  const targetMap = new Map<string, ScanTarget>();

  if (options.targets && options.targets.length > 0) {
    for (const rawTarget of options.targets) {
      const resolved = path.resolve(cwd, rawTarget);
      if (!fs.existsSync(resolved)) {
        continue;
      }
      const stat = fs.statSync(resolved);
      if (stat.isFile()) {
        addTargetIfExists(targetMap, resolved, classifyPathSource(resolved), cwd, homeDir);
      } else if (stat.isDirectory()) {
        const collected: string[] = [];
        collectFilesRecursive(resolved, 6, 3000, collected);
        for (const f of collected) {
          addTargetIfExists(targetMap, f, classifyPathSource(f), cwd, homeDir);
        }
      }
    }
    return [...targetMap.values()];
  }

  if (options.diffRef !== undefined) {
    const ref = options.diffRef.trim();
    if (!ref) {
      throw new Error("Invalid empty git revision ref for --diff.");
    }
    const ok = addGitDiffTargets(
      ["diff", "--name-only", "--diff-filter=ACM", ref],
      cwd,
      homeDir,
      targetMap,
    );
    if (!ok) {
      throw new Error(`Failed to resolve git diff '${ref}' in '${cwd}'.`);
    }
    if (options.staged) {
      addGitDiffTargets(
        ["diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd,
        homeDir,
        targetMap,
      );
    }
    return [...targetMap.values()];
  }

  const includeHome = options.repoOnly ? false : (options.includeHome ?? true);
  const includeRepo = options.agentsOnly ? false : (options.includeRepo ?? true);

  if (includeHome) {
    const appData =
      !homeOverridden && process.env.APPDATA
        ? process.env.APPDATA
        : path.join(homeDir, "AppData", "Roaming");
    const xdgConfig =
      !homeOverridden && process.env.XDG_CONFIG_HOME
        ? process.env.XDG_CONFIG_HOME
        : path.join(homeDir, ".config");

    const singleHomeFiles: Array<{ path: string; source: AgentSource }> = [
      { path: path.join(homeDir, ".claude", "settings.json"), source: "claude-code" },
      { path: path.join(homeDir, ".claude", "settings.local.json"), source: "claude-code" },
      { path: path.join(homeDir, ".claude", "history.jsonl"), source: "claude-code" },
      { path: path.join(homeDir, ".claude.json"), source: "claude-code" },
      { path: path.join(homeDir, ".codex", "config.toml"), source: "codex" },
      { path: path.join(homeDir, ".codex", "auth.json"), source: "codex" },
      { path: path.join(homeDir, ".codex", "history.jsonl"), source: "codex" },
      { path: path.join(homeDir, ".gemini", "settings.json"), source: "gemini-cli" },
      { path: path.join(homeDir, ".gemini", "oauth_creds.json"), source: "gemini-cli" },
      { path: path.join(homeDir, ".cursor", "mcp.json"), source: "cursor" },
      { path: path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"), source: "windsurf" },
      { path: path.join(xdgConfig, "opencode", "opencode.json"), source: "opencode" },
      { path: path.join(homeDir, ".continue", "config.json"), source: "continue" },
      { path: path.join(homeDir, ".continue", "config.yaml"), source: "continue" },
      { path: path.join(xdgConfig, "zed", "settings.json"), source: "zed" },
      { path: path.join(appData, "Zed", "settings.json"), source: "zed" },
      {
        path: path.join(homeDir, "Library", "Application Support", "Zed", "settings.json"),
        source: "zed",
      },
      {
        path: path.join(
          xdgConfig,
          "Code",
          "User",
          "globalStorage",
          "saoudrizwan.claude-dev",
          "settings",
          "cline_mcp_settings.json",
        ),
        source: "cline",
      },
      {
        path: path.join(
          appData,
          "Code",
          "User",
          "globalStorage",
          "saoudrizwan.claude-dev",
          "settings",
          "cline_mcp_settings.json",
        ),
        source: "cline",
      },
      {
        path: path.join(
          homeDir,
          "Library",
          "Application Support",
          "Code",
          "User",
          "globalStorage",
          "saoudrizwan.claude-dev",
          "settings",
          "cline_mcp_settings.json",
        ),
        source: "cline",
      },
      { path: path.join(xdgConfig, "Code", "User", "mcp.json"), source: "vscode-mcp" },
      { path: path.join(appData, "Code", "User", "mcp.json"), source: "vscode-mcp" },
      {
        path: path.join(appData, "Claude", "claude_desktop_config.json"),
        source: "claude-desktop",
      },
      {
        path: path.join(
          homeDir,
          "Library",
          "Application Support",
          "Claude",
          "claude_desktop_config.json",
        ),
        source: "claude-desktop",
      },
      {
        path: path.join(homeDir, "Library", "Application Support", "Code", "User", "mcp.json"),
        source: "vscode-mcp",
      },
    ];

    for (const item of singleHomeFiles) {
      addTargetIfExists(targetMap, item.path, item.source, cwd, homeDir);
    }

    const homeDirs: Array<{ dir: string; source: AgentSource; depth: number }> = [
      { dir: path.join(homeDir, ".claude", "projects"), source: "claude-code", depth: 4 },
      { dir: path.join(homeDir, ".codex", "sessions"), source: "codex", depth: 5 },
      { dir: path.join(homeDir, ".gemini", "tmp"), source: "gemini-cli", depth: 4 },
    ];
    for (const entry of homeDirs) {
      if (fs.existsSync(entry.dir)) {
        const collected: string[] = [];
        collectFilesRecursive(entry.dir, entry.depth, 1000, collected);
        for (const f of collected) {
          addTargetIfExists(targetMap, f, entry.source, cwd, homeDir);
        }
      }
    }
  }

  // Always check workspace agent files (even in agentsOnly mode, because .claude/settings.local.json lives in repo!)
  const repoAgentFiles: Array<{ rel: string; source: AgentSource }> = [
    { rel: ".claude/settings.local.json", source: "claude-code" },
    { rel: ".claude/settings.json", source: "claude-code" },
    { rel: ".mcp.json", source: "cursor" },
    { rel: ".cursor/mcp.json", source: "cursor" },
    { rel: ".windsurf/mcp.json", source: "windsurf" },
    { rel: ".vscode/mcp.json", source: "vscode-mcp" },
    { rel: "opencode.json", source: "opencode" },
    { rel: ".clinerules", source: "cline" },
    { rel: ".cline/mcp_settings.json", source: "cline" },
    { rel: ".continue/config.json", source: "continue" },
    { rel: ".continue/config.yaml", source: "continue" },
    { rel: ".zed/settings.json", source: "zed" },
    { rel: ".aider.chat.history.md", source: "aider" },
    { rel: ".aider.input.history", source: "aider" },
    { rel: ".aider.conf.yml", source: "aider" },
  ];
  for (const item of repoAgentFiles) {
    addTargetIfExists(targetMap, path.join(cwd, item.rel), item.source, cwd, homeDir);
  }
  if (!options.agentsOnly) {
    for (const rel of [".env", ".env.local", ".env.production"]) {
      addTargetIfExists(targetMap, path.join(cwd, rel), "dotenv", cwd, homeDir);
    }
  }

  if (options.staged) {
    addGitDiffTargets(
      ["diff", "--cached", "--name-only", "--diff-filter=ACM"],
      cwd,
      homeDir,
      targetMap,
    );
    return [...targetMap.values()];
  }

  if (includeRepo) {
    const collected: string[] = [];
    collectFilesRecursive(cwd, 5, 2000, collected);
    for (const f of collected) {
      addTargetIfExists(targetMap, f, classifyPathSource(f), cwd, homeDir);
    }
  }

  return [...targetMap.values()];
}

/**
 * Audit whether sensitive local agent/env files in cwd are tracked in Git or missing from .gitignore.
 */
export function auditGitHygiene(cwdInput?: string): GitExposureIssue[] {
  const cwd = path.resolve(cwdInput ?? process.cwd());
  const inside = runGit(["rev-parse", "--is-inside-work-tree"], cwd);
  if (!inside.ok || inside.stdout.trim() !== "true") {
    return [];
  }

  const issues: GitExposureIssue[] = [];
  for (const entry of SENSITIVE_REPO_DOTFILES) {
    const full = path.join(cwd, entry.rel);
    if (!fs.existsSync(full)) {
      continue;
    }
    const tracked = runGit(["ls-files", "--error-unmatch", entry.rel], cwd).ok;
    const ignored = runGit(["check-ignore", "-q", entry.rel], cwd).ok;

    if (tracked) {
      issues.push({
        path: entry.rel,
        trackedInGit: true,
        ignoredByGitignore: ignored,
        severity: "critical",
        recommendation: `Remove from Git index ('git rm --cached ${entry.rel}') and add '${entry.rel}' to .gitignore.`,
      });
    } else if (!ignored) {
      issues.push({
        path: entry.rel,
        trackedInGit: false,
        ignoredByGitignore: false,
        severity: entry.severityWhenExposed === "critical" ? "high" : "medium",
        recommendation: `Add '${entry.rel}' to .gitignore so 'git add .' never commits local agent history or keys.`,
      });
    }
  }
  return issues;
}
