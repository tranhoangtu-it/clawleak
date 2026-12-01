import fs from "node:fs";
import path from "node:path";
import { writeBaseline } from "./baseline.js";
import { cleanFiles } from "./clean.js";
import { parseAgentSources } from "./discovery.js";
import {
  filterDoctorChecks,
  formatDoctorReport,
  parseDoctorCheckList,
  runDoctor,
  shouldFailDoctor,
} from "./doctor.js";
import { evaluateHookPayload, installGuards, uninstallGuards } from "./guard.js";
import { scanGitHistory } from "./history.js";
import { formatInitReport, initWorkspace } from "./init.js";
import {
  formatBadgeJson,
  formatJsonReport,
  formatJunitReport,
  formatMarkdownReport,
  formatSarifReport,
  formatTextReport,
} from "./reporters.js";
import {
  BUILTIN_RULES,
  type RuleSortField,
  type RuleSortOrder,
  VALID_RULE_CATEGORIES,
  VALID_RULE_ORDERS,
  VALID_RULE_SORTS,
  filterRules,
  summarizeRules,
} from "./rules.js";
import { TOOL_VERSION, loadCustomRules, scanWorkspace } from "./scanner.js";
import {
  type AgentSource,
  type OutputFormat,
  type RuleCategory,
  SEVERITY_RANK,
  type ScanReport,
  type SecretRule,
  type Severity,
} from "./types.js";

const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low"]);
const VALID_FORMATS = new Set<OutputFormat>(["text", "json", "sarif", "markdown", "junit"]);

function parseSeverity(val: string | undefined, flagName: string): Severity {
  if (!val || !VALID_SEVERITIES.has(val as Severity)) {
    throw new Error(
      `Invalid value '${val ?? ""}' for ${flagName}. Expected critical|high|medium|low.`,
    );
  }
  return val as Severity;
}

function parseBoundedIntFlag(
  val: string | undefined,
  flagName: string,
  max = 5000,
  min = 1,
): number {
  if (!val || !/^\d+$/.test(val)) {
    throw new Error(
      `Invalid value '${val ?? ""}' for ${flagName}. Expected integer ${min}..${max}.`,
    );
  }
  const n = Number.parseInt(val, 10);
  if (n < min || n > max) {
    throw new Error(`Invalid value '${val}' for ${flagName}. Expected integer ${min}..${max}.`);
  }
  return n;
}

function parseRuleCategory(val: string | undefined, flagName: string): RuleCategory {
  if (!val || !VALID_RULE_CATEGORIES.has(val as RuleCategory)) {
    throw new Error(
      `Invalid value '${val ?? ""}' for ${flagName}. Expected ai-llm|cloud-vcs|infra-auth|agent-config.`,
    );
  }
  return val as RuleCategory;
}

function parseRuleCategoryList(val: string | undefined, flagName: string): RuleCategory[] {
  const parts = (val ?? "")
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new Error(
      `Invalid value '${val ?? ""}' for ${flagName}. Expected comma-separated ai-llm|cloud-vcs|infra-auth|agent-config.`,
    );
  }
  return parts.map((part) => parseRuleCategory(part, flagName));
}

function parseEnumFlag<T extends string>(
  val: string | undefined,
  valid: ReadonlySet<T>,
  expected: string,
  flagName: string,
): T {
  if (!val || !valid.has(val as T)) {
    throw new Error(`Invalid value '${val ?? ""}' for ${flagName}. Expected ${expected}.`);
  }
  return val as T;
}

function parseDoctorThreshold(val: string | undefined, flagName: string): "warning" | "error" {
  if (val !== "warning" && val !== "error") {
    throw new Error(`Invalid value '${val ?? ""}' for ${flagName}. Expected warning|error.`);
  }
  return val;
}

function parseOutputFormat(val: string | undefined, flagName: string): OutputFormat {
  if (!val || !VALID_FORMATS.has(val as OutputFormat)) {
    throw new Error(
      `Invalid value '${val ?? ""}' for ${flagName}. Expected text|json|sarif|markdown|junit.`,
    );
  }
  return val as OutputFormat;
}

function readNextArg(argv: string[], index: number, flag: string): string {
  const val = argv[index + 1];
  if (!val || val.startsWith("-")) {
    throw new Error(`Missing value for flag ${flag}`);
  }
  return val;
}

function helpText(): string {
  return [
    `clawleak v${TOOL_VERSION} — Find, redact, and block leaked secrets in AI coding agents`,
    "",
    "Usage:",
    "  clawleak [scan] [paths...] [options]     Scan local AI agent stores & repo files",
    "  clawleak history [range] [options]       Scan git commit history diffs for leaked secrets",
    "  clawleak clean [paths...] [options]      Scrub secrets cleanly in JSON/JSONL/text",
    "  clawleak guard install [options]         Harden .gitignore + Git & Claude Code hooks",
    "  clawleak guard uninstall [options]       Remove clawleak hooks while keeping user hooks",
    "  clawleak guard check-stdin               Evaluate Claude Code hook stdin payload",
    "  clawleak doctor [options]                Audit hooks, .gitignore hygiene & key permissions",
    "  clawleak init [options]                  Bootstrap .clawleakignore and optional rules/baseline",
    "  clawleak rules [--category c] [--stats] List secret detection rules (built-in + custom)",
    "  clawleak badge [--json]                  Output shields.io hygiene score badge",
    "",
    "Scan & Output Options:",
    "  -t, --target <path>       Specific file or directory to scan (repeatable)",
    "      --cwd <dir>           Workspace directory to audit (default: process.cwd())",
    "      --home <dir>          Override home directory for agent stores",
    "      --agents-only         Audit/clean AI agent stores only (skip general repo source files)",
    "      --repo-only           Audit/clean workspace files only (skip ~/.claude, ~/.codex, ~/.gemini)",
    "      --source <src>        Filter scan/history/clean to agent/file source(s)",
    "      --exclude-source <s>  Exclude agent/file source(s) from scan/history/clean/badge",
    "      --staged              Scan Git staged files plus repo agent configs",
    "      --diff <ref>          Scan files added/modified relative to git ref (e.g. origin/main)",
    "      --max-commits <n>     Max commits to scan in 'history' mode (default: 50, 1..5000)",
    "      --since <when>        Filter 'history' commits newer than date/duration (e.g. '7 days ago')",
    "      --author <pattern>    Filter 'history' commits by author name or email pattern",
    "      --grep <pattern>      Filter 'history' commits by commit message pattern",
    "      --path <subpath>      Scope 'history' diff scanning to a specific file or subpath",
    "      --category <cat>      Filter 'rules' by category (ai-llm|cloud-vcs|infra-auth|agent-config)",
    "      --exclude-category <csv> Exclude 'rules' matching category(ies)",
    "      --severity <lvl>      Filter 'rules' by severity (critical|high|medium|low)",
    "      --provider <name>     Filter 'rules' by provider name substring (e.g. Slack)",
    "      --exclude-provider <csv> Exclude 'rules' matching provider name(s)",
    "      --sort <field>        Sort 'rules' by id|provider|severity|category",
    "      --order <dir>         Sort direction for 'rules' (asc|desc)",
    "      --limit <n>           Limit maximum number of 'rules' returned (1..5000)",
    "  -q, --search <query>      Filter 'rules' by keyword across id, provider, and description",
    "      --only-custom         Inspect only user-defined rules from .clawleak.rules.json / --rules",
    "      --stats               Summarize 'rules' totals by severity and category",
    "      --rules <file>        Load custom regex rules JSON (default: .clawleak.rules.json)",
    "      --baseline <file>     Suppress known findings in baseline JSON (.clawleak-baseline.json)",
    "      --write-baseline <f>  Save current findings snapshot into a baseline JSON file",
    "      --no-baseline         Ignore .clawleak-baseline.json auto-loading during scan",
    "      --min-severity <lvl>  Filter scan, history, badge, or 'rules' >= critical|high|medium|low",
    "      --min-score <0..100>  Exit 1 if hygiene score drops below threshold (scan/history/badge)",
    "      --fail-on <lvl>       Exit 1 on severity >= lvl (or warning|error for doctor)",
    "      --only-issues         Show only warning/error checks in 'doctor' output",
    "      --only-check <csv>    Include only specific check IDs in 'doctor' audit & exit code",
    "      --exclude-check <csv> Exclude specific check IDs from 'doctor' audit & exit code",
    "      --ignore-rule <id>    Ignore specific rule ID(s) across scan, history, clean, badge & rules (CSV or repeatable)",
    "      --format <fmt>        Output format: text|json|sarif|markdown|junit",
    "      --json                Output structured JSON report (secrets always masked)",
    "      --sarif               Output SARIF 2.1.0 for GitHub Code Scanning",
    "      --markdown            Output Markdown summary",
    "      --junit               Output JUnit XML report for CI test dashboards",
    "  -o, --output <file>       Write report output to a file",
    "      --no-color            Disable ANSI colors",
    "",
    "Init Options:",
    "      --with-rules          Generate starter .clawleak.rules.json template",
    "      --with-baseline       Generate initial .clawleak-baseline.json from repo scan",
    "      --force               Overwrite starter rules/baseline files when initializing",
    "",
    "Clean Options:",
    "      --write, --apply      Apply redactions in place (default is dry-run)",
    "      --check               Exit 1 if any secrets would be redacted (dry-run CI gate)",
    "      --no-backup           Skip writing .clawleak.bak backup files",
    "",
    "Guard Options:",
    "      --no-git-hook         Skip installing .git/hooks/pre-commit",
    "      --no-claude-hook      Skip installing .claude/settings.json PreToolUse hook",
    "      --no-gitignore        Skip updating .gitignore",
    "      --command-prefix <s>  Hook command prefix (default: npx --yes clawleak)",
    "  -h, --help                Show help",
    "  -v, --version             Show version",
    "",
  ].join("\n");
}

async function readStdin(): Promise<string> {
  if (process.stdin.isTTY) {
    return "";
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString("utf-8");
}

function writeOutput(text: string, outFile?: string): void {
  if (outFile) {
    const abs = path.resolve(outFile);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, text, "utf-8");
    return;
  }
  process.stdout.write(text);
}

interface ParsedCli {
  command:
    | "scan"
    | "history"
    | "clean"
    | "guard"
    | "doctor"
    | "init"
    | "rules"
    | "badge"
    | "help"
    | "version";
  subcommand?: string;
  positionals: string[];
  targets: string[];
  sources: AgentSource[];
  excludeSources: AgentSource[];
  cwd?: string;
  homeDir?: string;
  agentsOnly: boolean;
  repoOnly: boolean;
  staged: boolean;
  diffRef?: string;
  since?: string;
  author?: string;
  grep?: string;
  pathSpec?: string;
  maxCommits?: number;
  ruleCategory?: RuleCategory;
  excludeCategories: RuleCategory[];
  ruleSeverity?: Severity;
  ruleProvider?: string;
  excludeProvider?: string;
  ruleSort?: RuleSortField;
  ruleOrder?: RuleSortOrder;
  ruleLimit?: number;
  ruleQuery?: string;
  onlyCustom: boolean;
  onlyIssues: boolean;
  onlyChecks: string[];
  excludeChecks: string[];
  stats: boolean;
  json: boolean;
  sarif: boolean;
  markdown: boolean;
  junit: boolean;
  withRules: boolean;
  withBaseline: boolean;
  force: boolean;
  write: boolean;
  check: boolean;
  backup: boolean;
  noColor: boolean;
  gitHook: boolean;
  claudeHook: boolean;
  gitignore: boolean;
  commandPrefix?: string;
  output?: string;
  rulesFile?: string;
  baselineFile?: string;
  writeBaselineFile?: string;
  noBaseline: boolean;
  minSeverity?: Severity;
  minScore?: number;
  failOnRaw?: string;
  ignoreRules: string[];
}

function appendDoctorCheckIds(target: string[], raw: string | undefined): void {
  for (const id of parseDoctorCheckList(raw)) {
    if (!target.includes(id)) {
      target.push(id);
    }
  }
}

function parseArgs(argv: string[]): ParsedCli {
  const parsed: ParsedCli = {
    command: "scan",
    positionals: [],
    targets: [],
    sources: [],
    excludeSources: [],
    agentsOnly: false,
    repoOnly: false,
    staged: false,
    onlyCustom: false,
    onlyIssues: false,
    onlyChecks: [],
    excludeChecks: [],
    stats: false,
    json: false,
    sarif: false,
    markdown: false,
    junit: false,
    withRules: false,
    withBaseline: false,
    force: false,
    write: false,
    check: false,
    backup: true,
    noColor: false,
    gitHook: true,
    claudeHook: true,
    gitignore: true,
    noBaseline: false,
    excludeCategories: [],
    ignoreRules: [],
  };

  let i = 0;
  const first = argv[0];
  if (
    first === "scan" ||
    first === "history" ||
    first === "clean" ||
    first === "redact" ||
    first === "guard" ||
    first === "doctor" ||
    first === "init" ||
    first === "rules" ||
    first === "badge"
  ) {
    parsed.command = first === "redact" ? "clean" : first;
    i = 1;
    if (parsed.command === "guard" && argv[1] && !argv[1].startsWith("-")) {
      parsed.subcommand = argv[1];
      i = 2;
    }
  }

  for (; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg === "-h" || arg === "--help") {
      parsed.command = "help";
      return parsed;
    }
    if (arg === "-v" || arg === "--version") {
      parsed.command = "version";
      return parsed;
    }
    if (arg === "-t" || arg === "--target") {
      parsed.targets.push(readNextArg(argv, i, arg));
      i++;
    } else if (arg === "--cwd") {
      parsed.cwd = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--home") {
      parsed.homeDir = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "-o" || arg === "--output") {
      parsed.output = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--rules") {
      parsed.rulesFile = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--baseline") {
      parsed.baselineFile = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--write-baseline") {
      parsed.writeBaselineFile = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--no-baseline") {
      parsed.noBaseline = true;
    } else if (arg === "--min-severity") {
      parsed.minSeverity = parseSeverity(readNextArg(argv, i, arg), arg);
      i++;
    } else if (arg === "--min-score") {
      parsed.minScore = parseBoundedIntFlag(readNextArg(argv, i, arg), arg, 100, 0);
      i++;
    } else if (arg === "--fail-on") {
      parsed.failOnRaw = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--ignore-rule") {
      for (const id of readNextArg(argv, i, arg).split(",")) {
        const trimmed = id.trim();
        if (trimmed && !parsed.ignoreRules.includes(trimmed)) {
          parsed.ignoreRules.push(trimmed);
        }
      }
      i++;
    } else if (arg === "--command-prefix") {
      parsed.commandPrefix = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--agents-only") {
      parsed.agentsOnly = true;
    } else if (arg === "--repo-only") {
      parsed.repoOnly = true;
    } else if (arg === "--source" || arg === "--exclude-source") {
      const dest = arg === "--exclude-source" ? parsed.excludeSources : parsed.sources;
      for (const s of parseAgentSources(readNextArg(argv, i, arg), arg)) {
        if (!dest.includes(s)) {
          dest.push(s);
        }
      }
      i++;
    } else if (arg === "--staged") {
      parsed.staged = true;
    } else if (arg === "--diff") {
      parsed.diffRef = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--max-commits") {
      parsed.maxCommits = parseBoundedIntFlag(readNextArg(argv, i, arg), arg);
      i++;
    } else if (arg === "--since") {
      parsed.since = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--author") {
      parsed.author = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--grep") {
      parsed.grep = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--path") {
      parsed.pathSpec = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--category") {
      parsed.ruleCategory = parseRuleCategory(readNextArg(argv, i, arg), arg);
      i++;
    } else if (arg === "--exclude-category") {
      for (const cat of parseRuleCategoryList(readNextArg(argv, i, arg), arg)) {
        if (!parsed.excludeCategories.includes(cat)) {
          parsed.excludeCategories.push(cat);
        }
      }
      i++;
    } else if (arg === "--severity") {
      parsed.ruleSeverity = parseSeverity(readNextArg(argv, i, arg), arg);
      i++;
    } else if (arg === "--provider") {
      parsed.ruleProvider = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--exclude-provider") {
      parsed.excludeProvider = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--sort") {
      parsed.ruleSort = parseEnumFlag(
        readNextArg(argv, i, arg),
        VALID_RULE_SORTS,
        "id|provider|severity|category",
        arg,
      );
      i++;
    } else if (arg === "--order") {
      parsed.ruleOrder = parseEnumFlag(
        readNextArg(argv, i, arg),
        VALID_RULE_ORDERS,
        "asc|desc",
        arg,
      );
      i++;
    } else if (arg === "--limit") {
      parsed.ruleLimit = parseBoundedIntFlag(readNextArg(argv, i, arg), arg);
      i++;
    } else if (arg === "-q" || arg === "--search") {
      parsed.ruleQuery = readNextArg(argv, i, arg);
      i++;
    } else if (arg === "--only-custom") {
      parsed.onlyCustom = true;
    } else if (arg === "--only-issues") {
      parsed.onlyIssues = true;
    } else if (arg === "--only-check") {
      appendDoctorCheckIds(parsed.onlyChecks, readNextArg(argv, i, arg));
      i++;
    } else if (arg === "--exclude-check") {
      appendDoctorCheckIds(parsed.excludeChecks, readNextArg(argv, i, arg));
      i++;
    } else if (arg === "--stats") {
      parsed.stats = true;
    } else if (arg === "--format") {
      const fmt = parseOutputFormat(readNextArg(argv, i, arg), arg);
      parsed.json = fmt === "json";
      parsed.sarif = fmt === "sarif";
      parsed.markdown = fmt === "markdown";
      parsed.junit = fmt === "junit";
      i++;
    } else if (arg === "--with-rules") {
      parsed.withRules = true;
    } else if (arg === "--with-baseline") {
      parsed.withBaseline = true;
    } else if (arg === "--force") {
      parsed.force = true;
    } else if (arg === "--json") {
      parsed.json = true;
    } else if (arg === "--sarif") {
      parsed.sarif = true;
    } else if (arg === "--markdown") {
      parsed.markdown = true;
    } else if (arg === "--junit") {
      parsed.junit = true;
    } else if (arg === "--write" || arg === "--apply") {
      parsed.write = true;
    } else if (arg === "--check") {
      parsed.check = true;
    } else if (arg === "--dry-run") {
      parsed.write = false;
    } else if (arg === "--no-backup") {
      parsed.backup = false;
    } else if (arg === "--no-color") {
      parsed.noColor = true;
    } else if (arg === "--no-git-hook") {
      parsed.gitHook = false;
    } else if (arg === "--no-claude-hook") {
      parsed.claudeHook = false;
    } else if (arg === "--no-gitignore") {
      parsed.gitignore = false;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      parsed.positionals.push(arg);
    }
  }
  return parsed;
}

const GITHUB_REPO_URL = "https://github.com/tranhoangtu-it/clawleak";

function isTruthyEnv(val: string | undefined): boolean {
  if (!val) return false;
  const norm = val.trim().toLowerCase();
  return norm !== "" && norm !== "0" && norm !== "false";
}

function shouldShowStarTip(cli: ParsedCli): boolean {
  if (cli.output) return false;
  if (isTruthyEnv(process.env.CI) || isTruthyEnv(process.env.CLAWLEAK_NO_TIP)) {
    return false;
  }
  return Boolean(process.stdout.isTTY || isTruthyEnv(process.env.CLAWLEAK_FORCE_TIP));
}

function formatStarTip(useColor: boolean): string {
  const text = `Found clawleak useful? Star on GitHub: ${GITHUB_REPO_URL}`;
  return useColor ? `\n\x1b[2m${text}\x1b[0m\n` : `\n${text}\n`;
}

function renderAndFinishScanReport(
  report: ScanReport,
  cli: ParsedCli,
  cwd: string,
  customRules: SecretRule[],
  failOn: Severity | undefined,
): void {
  if (cli.writeBaselineFile) {
    const saved = writeBaseline(cwd, report, cli.writeBaselineFile);
    if (!cli.json && !cli.sarif && !cli.markdown && !cli.junit && !cli.output) {
      process.stderr.write(`Saved baseline to ${saved.path} (${saved.count} entry/entries).\n`);
    }
  }

  if (cli.sarif) {
    writeOutput(formatSarifReport(report, customRules), cli.output);
  } else if (cli.json) {
    writeOutput(formatJsonReport(report), cli.output);
  } else if (cli.markdown) {
    writeOutput(formatMarkdownReport(report), cli.output);
  } else if (cli.junit) {
    writeOutput(formatJunitReport(report), cli.output);
  } else {
    const useColor = !cli.noColor && Boolean(process.stdout.isTTY) && !cli.output;
    const tip = shouldShowStarTip(cli) ? formatStarTip(useColor) : "";
    writeOutput(`${formatTextReport(report, useColor)}${tip}`, cli.output);
  }

  if (failOn) {
    const threshold = SEVERITY_RANK[failOn];
    const breachedFindings = report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
    const breachedGit = report.gitIssues.some((g) => SEVERITY_RANK[g.severity] >= threshold);
    if (breachedFindings || breachedGit) {
      process.exitCode = 1;
    }
  }
  if (cli.minScore !== undefined && report.hygiene.score < cli.minScore) {
    process.exitCode = 1;
  }
}

async function main(): Promise<void> {
  const cli = parseArgs(process.argv.slice(2));
  if (cli.command === "help") {
    process.stdout.write(helpText());
    return;
  }
  if (cli.command === "version") {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return;
  }

  const combinedTargets = [...cli.targets, ...cli.positionals];

  if (
    cli.command !== "scan" &&
    cli.command !== "history" &&
    (cli.sarif || cli.markdown || cli.junit)
  ) {
    throw new Error(
      `SARIF, Markdown, and JUnit output are only supported by 'scan' and 'history'.`,
    );
  }

  if (cli.command === "init") {
    const res = initWorkspace({
      cwd: cli.cwd,
      homeDir: cli.homeDir,
      withRules: cli.withRules,
      withBaseline: cli.withBaseline,
      force: cli.force,
    });
    if (cli.json) {
      writeOutput(`${JSON.stringify(res, null, 2)}\n`, cli.output);
    } else {
      writeOutput(formatInitReport(res), cli.output);
    }
    return;
  }

  if (cli.command === "doctor") {
    const threshold = cli.failOnRaw ? parseDoctorThreshold(cli.failOnRaw, "--fail-on") : undefined;
    const report = runDoctor({ cwd: cli.cwd, homeDir: cli.homeDir });
    const scopedReport = filterDoctorChecks(report, false, cli.excludeChecks, cli.onlyChecks);
    const visibleReport = filterDoctorChecks(scopedReport, cli.onlyIssues);
    if (cli.json) {
      writeOutput(`${JSON.stringify(visibleReport, null, 2)}\n`, cli.output);
    } else {
      writeOutput(formatDoctorReport(visibleReport), cli.output);
    }
    if (shouldFailDoctor(scopedReport, threshold)) {
      process.exitCode = 1;
    }
    return;
  }

  if (cli.command === "rules") {
    const cwd = path.resolve(cli.cwd ?? process.cwd());
    const customRules = loadCustomRules(cwd, cli.rulesFile);
    const sourceRules = cli.onlyCustom ? customRules : [...BUILTIN_RULES, ...customRules];
    const allRules = filterRules(sourceRules, {
      category: cli.ruleCategory,
      excludeCategory: cli.excludeCategories.length > 0 ? cli.excludeCategories : undefined,
      severity: cli.ruleSeverity,
      minSeverity: cli.minSeverity,
      provider: cli.ruleProvider,
      excludeProvider: cli.excludeProvider,
      excludeIds: cli.ignoreRules.length > 0 ? cli.ignoreRules : undefined,
      sort: cli.ruleSort,
      order: cli.ruleOrder,
      limit: cli.ruleLimit,
      query: cli.ruleQuery,
    });
    if (cli.stats) {
      const summary = summarizeRules(allRules);
      if (cli.json) {
        writeOutput(`${JSON.stringify(summary, null, 2)}\n`, cli.output);
      } else {
        const lines = [
          `Rule coverage: ${summary.total} rule(s) across ${summary.providers} provider(s)`,
          `  Severity : critical=${summary.bySeverity.critical}, high=${summary.bySeverity.high}, medium=${summary.bySeverity.medium}, low=${summary.bySeverity.low}`,
          `  Category : ai-llm=${summary.byCategory["ai-llm"]}, cloud-vcs=${summary.byCategory["cloud-vcs"]}, infra-auth=${summary.byCategory["infra-auth"]}, agent-config=${summary.byCategory["agent-config"]}`,
        ];
        writeOutput(`${lines.join("\n")}\n`, cli.output);
      }
      return;
    }
    if (cli.json) {
      const payload = allRules.map((r) => ({
        id: r.id,
        name: r.name,
        provider: r.provider,
        severity: r.severity,
        category: r.category,
        redactionTag: r.redactionTag,
        description: r.description,
      }));
      writeOutput(
        `${JSON.stringify({ count: payload.length, rules: payload }, null, 2)}\n`,
        cli.output,
      );
    } else {
      const lines = allRules.map(
        (r) => `${r.severity.toUpperCase().padEnd(8)} ${r.id.padEnd(32)} [${r.provider}]`,
      );
      writeOutput(`Secret rules (${allRules.length}):\n${lines.join("\n")}\n`, cli.output);
    }
    return;
  }

  if (cli.command === "badge") {
    const report = scanWorkspace({
      cwd: cli.cwd,
      homeDir: cli.homeDir,
      targets: combinedTargets.length > 0 ? combinedTargets : undefined,
      sources: cli.sources.length > 0 ? cli.sources : undefined,
      excludeSources: cli.excludeSources.length > 0 ? cli.excludeSources : undefined,
      agentsOnly: cli.agentsOnly,
      repoOnly: cli.repoOnly,
      rulesFile: cli.rulesFile,
      baselineFile: cli.baselineFile,
      noBaseline: cli.noBaseline,
      minSeverity: cli.minSeverity,
      ignoreRules: cli.ignoreRules,
    });
    if (cli.json) {
      writeOutput(formatBadgeJson(report), cli.output);
    } else {
      const msg = encodeURIComponent(`${report.hygiene.score}/100 (${report.hygiene.grade})`);
      const badgeUrl = `https://img.shields.io/badge/clawleak_hygiene-${msg}-blue?style=flat-square`;
      writeOutput(
        `Hygiene Score: ${report.hygiene.score}/100 (Grade ${report.hygiene.grade})\n![clawleak](${badgeUrl})\n`,
        cli.output,
      );
    }
    if (cli.minScore !== undefined && report.hygiene.score < cli.minScore) {
      process.exitCode = 1;
    }
    return;
  }

  if (cli.command === "clean") {
    if (cli.check && cli.write) {
      throw new Error("Cannot combine --check with --write.");
    }
    const report = cleanFiles({
      cwd: cli.cwd,
      homeDir: cli.homeDir,
      targets: combinedTargets.length > 0 ? combinedTargets : undefined,
      sources: cli.sources.length > 0 ? cli.sources : undefined,
      excludeSources: cli.excludeSources.length > 0 ? cli.excludeSources : undefined,
      agentsOnly: cli.agentsOnly,
      repoOnly: cli.repoOnly,
      write: cli.write,
      backup: cli.backup,
      rulesFile: cli.rulesFile,
      ignoreRules: cli.ignoreRules,
    });
    if (cli.json) {
      writeOutput(`${JSON.stringify(report, null, 2)}\n`, cli.output);
    } else {
      const mode = report.dryRun ? "DRY-RUN (pass --write to apply)" : "APPLIED";
      const lines = [
        `clawleak clean [${mode}]: ${report.totalRedactions} secret(s) across ${report.totalFilesModified} file(s)`,
        ...report.results.map(
          (r) =>
            `  ${r.written ? "SCRUBBED" : "WOULD SCRUB"} [${r.format}] ${r.file} (${r.findingsRedacted} match${r.findingsRedacted === 1 ? "" : "es"}, validJSON=${r.validJsonAfter})`,
        ),
      ];
      const useColor = !cli.noColor && Boolean(process.stdout.isTTY) && !cli.output;
      const tip = shouldShowStarTip(cli) ? formatStarTip(useColor) : "";
      writeOutput(`${lines.join("\n")}\n${tip}`, cli.output);
    }
    if (cli.check && report.totalRedactions > 0) {
      process.exitCode = 1;
    }
    return;
  }

  if (cli.command === "guard") {
    const sub = cli.subcommand ?? "install";
    if (sub === "check-stdin") {
      const raw = await readStdin();
      const evaluation = evaluateHookPayload(raw);
      if (!evaluation.allowed) {
        if (cli.json) {
          process.stdout.write(`${JSON.stringify(evaluation, null, 2)}\n`);
        } else {
          process.stderr.write(`clawleak guard BLOCKED: ${evaluation.reason}\n`);
        }
        process.exitCode = 2;
        return;
      }
      if (cli.json) {
        process.stdout.write(`${JSON.stringify(evaluation, null, 2)}\n`);
      }
      return;
    }
    if (sub === "uninstall") {
      const res = uninstallGuards({
        cwd: cli.cwd,
        gitHook: cli.gitHook,
        claudeHook: cli.claudeHook,
      });
      if (cli.json) {
        writeOutput(`${JSON.stringify(res, null, 2)}\n`, cli.output);
      } else {
        const lines = [
          "clawleak guard uninstall complete:",
          `  git pre-commit hook : ${res.removedGitHook ? res.gitHookPath : "not present"}`,
          `  Claude PreToolUse   : ${res.removedClaudeHook ? res.claudeSettingsPath : "not present"}`,
        ];
        writeOutput(`${lines.join("\n")}\n`, cli.output);
      }
      return;
    }
    if (sub !== "install") {
      throw new Error(`Unknown guard subcommand '${sub}'. Expected install|uninstall|check-stdin.`);
    }
    const res = installGuards({
      cwd: cli.cwd,
      gitHook: cli.gitHook,
      claudeHook: cli.claudeHook,
      gitignore: cli.gitignore,
      commandPrefix: cli.commandPrefix,
    });
    if (cli.json) {
      writeOutput(`${JSON.stringify(res, null, 2)}\n`, cli.output);
    } else {
      const lines = [
        "clawleak guard install complete:",
        `  .gitignore updated  : ${res.updatedGitignore ? res.gitignoreAdditions.join(", ") : "already covered"}`,
        `  git pre-commit hook : ${res.installedGitHook ? res.gitHookPath : "skipped"}`,
        `  Claude PreToolUse   : ${res.installedClaudeHook ? res.claudeSettingsPath : "skipped"}`,
      ];
      const useColor = !cli.noColor && Boolean(process.stdout.isTTY) && !cli.output;
      const tip = shouldShowStarTip(cli) ? formatStarTip(useColor) : "";
      writeOutput(`${lines.join("\n")}\n${tip}`, cli.output);
    }
    return;
  }

  // Scan & History share reporting, baseline export, and fail-on logic
  const failOn = cli.failOnRaw ? parseSeverity(cli.failOnRaw, "--fail-on") : undefined;
  const cwd = path.resolve(cli.cwd ?? process.cwd());
  const customRules = loadCustomRules(cwd, cli.rulesFile);

  if (cli.command === "history") {
    if (cli.positionals.length > 1) {
      throw new Error("clawleak history accepts at most one optional revision range.");
    }
    const report = scanGitHistory({
      cwd: cli.cwd,
      range: cli.positionals[0],
      since: cli.since,
      author: cli.author,
      grep: cli.grep,
      pathSpec: cli.pathSpec,
      maxCommits: cli.maxCommits,
      sources: cli.sources.length > 0 ? cli.sources : undefined,
      excludeSources: cli.excludeSources.length > 0 ? cli.excludeSources : undefined,
      ignoreRules: cli.ignoreRules,
      rulesFile: cli.rulesFile,
      customRules,
      baselineFile: cli.writeBaselineFile ? undefined : cli.baselineFile,
      noBaseline: Boolean(cli.noBaseline || cli.writeBaselineFile),
      minSeverity: cli.minSeverity,
    });
    renderAndFinishScanReport(report, cli, cwd, customRules, failOn);
    return;
  }

  const report = scanWorkspace({
    cwd: cli.cwd,
    homeDir: cli.homeDir,
    targets: combinedTargets.length > 0 ? combinedTargets : undefined,
    sources: cli.sources.length > 0 ? cli.sources : undefined,
    excludeSources: cli.excludeSources.length > 0 ? cli.excludeSources : undefined,
    agentsOnly: cli.agentsOnly,
    repoOnly: cli.repoOnly,
    staged: cli.staged,
    diffRef: cli.diffRef,
    ignoreRules: cli.ignoreRules,
    rulesFile: cli.rulesFile,
    customRules,
    baselineFile: cli.writeBaselineFile ? undefined : cli.baselineFile,
    noBaseline: Boolean(cli.noBaseline || cli.writeBaselineFile),
    minSeverity: cli.minSeverity,
  });

  renderAndFinishScanReport(report, cli, cwd, customRules, failOn);
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`clawleak error: ${message}\n`);
  process.exitCode = 2;
});
