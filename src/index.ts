export {
  type BaselineEntry,
  type BaselineFile,
  DEFAULT_BASELINE_FILENAME,
  filterFindingsByBaseline,
  loadBaseline,
  writeBaseline,
} from "./baseline.js";
export { cleanFiles, redactContent } from "./clean.js";
export {
  auditGitHygiene,
  classifyPathSource,
  discoverScanTargets,
  filterTargetsBySource,
  isAgentSourceIncluded,
  parseAgentSources,
  RECOMMENDED_GITIGNORE_ENTRIES,
  VALID_AGENT_SOURCES,
} from "./discovery.js";
export {
  filterDoctorChecks,
  formatDoctorReport,
  parseDoctorCheckList,
  runDoctor,
  shouldFailDoctor,
} from "./doctor.js";
export { isLikelyPlaceholder, maskSecret, secretFingerprint, shannonEntropy } from "./entropy.js";
export { evaluateHookPayload, installGuards, uninstallGuards } from "./guard.js";
export { scanGitHistory } from "./history.js";
export { DEFAULT_CLAWLEAKIGNORE_ENTRIES, formatInitReport, initWorkspace } from "./init.js";
export {
  formatBadgeJson,
  formatJsonReport,
  formatJunitReport,
  formatMarkdownReport,
  formatSarifReport,
  formatTextReport,
} from "./reporters.js";
export {
  BUILTIN_RULES,
  filterRules,
  type RuleFilterOptions,
  type RuleSortField,
  type RuleSortOrder,
  type RulesSummary,
  summarizeRules,
  VALID_RULE_CATEGORIES,
  VALID_RULE_ORDERS,
  VALID_RULE_SORTS,
} from "./rules.js";
export {
  collectLineMatches,
  computeHygieneScore,
  loadCustomRules,
  loadIgnoreConfig,
  scanText,
  scanWorkspace,
  TOOL_VERSION,
} from "./scanner.js";
export {
  SEVERITY_RANK,
  type AgentSource,
  type CleanFileResult,
  type CleanOptions,
  type CleanReport,
  type DoctorCheck,
  type DoctorOptions,
  type DoctorReport,
  type DoctorStatus,
  type Finding,
  type GitExposureIssue,
  type GuardInstallOptions,
  type GuardInstallResult,
  type GuardUninstallOptions,
  type GuardUninstallResult,
  type HistoryScanOptions,
  type HookEvaluation,
  type HygieneScore,
  type InitOptions,
  type InitResult,
  type OutputFormat,
  type RuleCategory,
  type ScanOptions,
  type ScanReport,
  type ScanTarget,
  type SecretRule,
  type Severity,
} from "./types.js";
