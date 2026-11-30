export type Severity = "critical" | "high" | "medium" | "low";

export type OutputFormat = "text" | "json" | "sarif" | "markdown" | "junit";
export type RuleCategory = "ai-llm" | "cloud-vcs" | "infra-auth" | "agent-config";

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export type AgentSource =
  | "claude-code"
  | "codex"
  | "gemini-cli"
  | "cursor"
  | "windsurf"
  | "vscode-mcp"
  | "claude-desktop"
  | "opencode"
  | "cline"
  | "continue"
  | "zed"
  | "aider"
  | "dotenv"
  | "git-repo";

export interface SecretRule {
  id: string;
  name: string;
  provider: string;
  severity: Severity;
  category: RuleCategory;
  description: string;
  pattern: RegExp;
  captureGroup?: number;
  minEntropy?: number;
  redactionTag: string;
  fileFilter?: (relPath: string, source: AgentSource) => boolean;
}

export interface Finding {
  id: string;
  ruleName: string;
  provider: string;
  severity: Severity;
  source: AgentSource;
  file: string;
  relPath: string;
  line: number;
  column: number;
  maskedPreview: string;
  fingerprint: string;
  redactionTag: string;
  reason: string;
}

export interface ScanTarget {
  absolutePath: string;
  displayPath: string;
  relPath: string;
  source: AgentSource;
}

export interface GitExposureIssue {
  path: string;
  trackedInGit: boolean;
  ignoredByGitignore: boolean;
  severity: Severity;
  recommendation: string;
}

export interface HygieneScore {
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  summary: string;
}

export interface ScanOptions {
  cwd?: string;
  homeDir?: string;
  targets?: string[];
  sources?: AgentSource[];
  excludeSources?: AgentSource[];
  includeHome?: boolean;
  includeRepo?: boolean;
  agentsOnly?: boolean;
  repoOnly?: boolean;
  staged?: boolean;
  diffRef?: string;
  ignoreRules?: string[];
  rulesFile?: string;
  customRules?: SecretRule[];
  baselineFile?: string;
  noBaseline?: boolean;
  minSeverity?: Severity;
  maxFileSizeBytes?: number;
}

export interface HistoryScanOptions {
  cwd?: string;
  range?: string;
  since?: string;
  author?: string;
  grep?: string;
  pathSpec?: string;
  maxCommits?: number;
  sources?: AgentSource[];
  excludeSources?: AgentSource[];
  ignoreRules?: string[];
  rulesFile?: string;
  customRules?: SecretRule[];
  baselineFile?: string;
  noBaseline?: boolean;
  minSeverity?: Severity;
}

export interface ScanReport {
  version: string;
  scannedAt: string;
  filesScanned: number;
  filesSkipped: number;
  discoveredStores: Array<{ source: AgentSource; count: number }>;
  findings: Finding[];
  countsBySeverity: Record<Severity, number>;
  countsBySource: Partial<Record<AgentSource, number>>;
  gitIssues: GitExposureIssue[];
  baselineSuppressed?: number;
  hygiene: HygieneScore;
}

export interface CleanOptions {
  cwd?: string;
  homeDir?: string;
  targets?: string[];
  sources?: AgentSource[];
  excludeSources?: AgentSource[];
  agentsOnly?: boolean;
  repoOnly?: boolean;
  includeHome?: boolean;
  includeRepo?: boolean;
  write?: boolean;
  backup?: boolean;
  ignoreRules?: string[];
  rulesFile?: string;
  customRules?: SecretRule[];
}

export interface CleanFileResult {
  file: string;
  source: AgentSource;
  format: "json" | "jsonl" | "text";
  findingsRedacted: number;
  backupPath?: string;
  written: boolean;
  validJsonAfter: boolean;
}

export interface CleanReport {
  dryRun: boolean;
  totalFilesModified: number;
  totalRedactions: number;
  results: CleanFileResult[];
}

export interface GuardInstallOptions {
  cwd?: string;
  gitHook?: boolean;
  claudeHook?: boolean;
  gitignore?: boolean;
  commandPrefix?: string;
}

export interface GuardInstallResult {
  updatedGitignore: boolean;
  gitignoreAdditions: string[];
  installedGitHook: boolean;
  gitHookPath?: string;
  installedClaudeHook: boolean;
  claudeSettingsPath?: string;
}

export interface GuardUninstallOptions {
  cwd?: string;
  gitHook?: boolean;
  claudeHook?: boolean;
}

export interface GuardUninstallResult {
  removedGitHook: boolean;
  gitHookPath?: string;
  removedClaudeHook: boolean;
  claudeSettingsPath?: string;
}

export interface HookEvaluation {
  allowed: boolean;
  hookType: "PreToolUse" | "UserPromptSubmit" | "Unknown";
  toolName?: string;
  findings: Finding[];
  reason: string;
}

export type DoctorStatus = "ok" | "warning" | "error";

export interface DoctorCheck {
  id: string;
  name: string;
  status: DoctorStatus;
  detail: string;
  recommendation?: string;
}

export interface DoctorOptions {
  cwd?: string;
  homeDir?: string;
  statModeProvider?: (absPath: string) => number | undefined;
}

export interface DoctorReport {
  version: string;
  checkedAt: string;
  summary: {
    ok: number;
    warnings: number;
    errors: number;
  };
  checks: DoctorCheck[];
}

export interface InitOptions {
  cwd?: string;
  homeDir?: string;
  withRules?: boolean;
  withBaseline?: boolean;
  force?: boolean;
}

export interface InitResult {
  cwd: string;
  clawleakignorePath: string;
  createdClawleakignore: boolean;
  updatedClawleakignore: boolean;
  addedIgnoreEntries: string[];
  customRulesCreated: boolean;
  customRulesPath?: string;
  baselineWritten: boolean;
  baselinePath?: string;
  baselineEntries: number;
}
