import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { evaluateHookPayload, installGuards, uninstallGuards } from "../src/index.js";

const tempDirs: string[] = [];

function makeRepo(withGit = true): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clawleak-guard-"));
  tempDirs.push(dir);
  if (withGit) {
    execFileSync("git", ["init"], { cwd: dir, stdio: "ignore" });
  }
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0, tempDirs.length)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const SYNTH_ANTHROPIC = ["sk-ant", "api03", "GuardUnitTestSecret0123456789ab"].join("-");

describe("guard hook evaluator & installer", () => {
  it("blocks Claude PreToolUse Bash inline credentials and sensitive file reads", () => {
    const inlineSecret = evaluateHookPayload(
      JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "PGPASSWORD=SecretDb999 psql -h prod.host" },
      }),
    );
    expect(inlineSecret.allowed).toBe(false);
    expect(inlineSecret.hookType).toBe("PreToolUse");
    expect(inlineSecret.findings).toHaveLength(1);

    for (const cmd of [
      "cat .env.production",
      "head ~/.aws/credentials",
      "less ~/.ssh/id_ed25519",
    ]) {
      const res = evaluateHookPayload(
        JSON.stringify({
          hook_event_name: "PreToolUse",
          tool_name: "Bash",
          tool_input: { command: cmd },
        }),
      );
      expect(res.allowed).toBe(false);
    }

    const writeLeak = evaluateHookPayload(
      JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: "Write",
        tool_input: { file_path: "a.ts", content: `export const k = "${SYNTH_ANTHROPIC}";` },
      }),
    );
    expect(writeLeak.allowed).toBe(false);
  });

  it("blocks direct Read of credential files while allowing code & .env.example", () => {
    const readAws = evaluateHookPayload(
      JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: "Read",
        tool_input: { file_path: "/home/dev/.aws/credentials" },
      }),
    );
    expect(readAws.allowed).toBe(false);

    const readExample = evaluateHookPayload(
      JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: "Read",
        tool_input: { file_path: ".env.example" },
      }),
    );
    expect(readExample.allowed).toBe(true);

    const readTs = evaluateHookPayload(
      JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: "Read",
        tool_input: { file_path: "src/env.ts" },
      }),
    );
    expect(readTs.allowed).toBe(true);
  });

  it("evaluates UserPromptSubmit and raw non-JSON stdin safely", () => {
    const leakyPrompt = evaluateHookPayload(
      JSON.stringify({
        hook_event_name: "UserPromptSubmit",
        prompt: `Debug why ${SYNTH_ANTHROPIC} failed`,
      }),
    );
    expect(leakyPrompt.allowed).toBe(false);
    expect(leakyPrompt.hookType).toBe("UserPromptSubmit");
    expect(leakyPrompt.reason).not.toContain(SYNTH_ANTHROPIC);

    const cleanPrompt = evaluateHookPayload(
      JSON.stringify({ hook_event_name: "UserPromptSubmit", prompt: "Explain React hooks" }),
    );
    expect(cleanPrompt.allowed).toBe(true);

    const empty = evaluateHookPayload("   ");
    expect(empty.allowed).toBe(true);

    const rawSecret = evaluateHookPayload(`ANTHROPIC_API_KEY=${SYNTH_ANTHROPIC}`);
    expect(rawSecret.allowed).toBe(false);
    expect(rawSecret.hookType).toBe("Unknown");
  });

  it("installs .gitignore, git pre-commit hook, and Claude settings.json idempotently", () => {
    const cwd = makeRepo(true);
    fs.writeFileSync(path.join(cwd, ".gitignore"), "node_modules/\n");

    const first = installGuards({ cwd, commandPrefix: "clawleak" });
    expect(first.updatedGitignore).toBe(true);
    expect(first.installedGitHook).toBe(true);
    expect(first.installedClaudeHook).toBe(true);

    const gi = fs.readFileSync(path.join(cwd, ".gitignore"), "utf-8");
    expect(gi).toContain(".claude/settings.local.json");
    expect(gi).toContain(".aider.chat.history.md");

    const hookText = fs.readFileSync(path.join(cwd, ".git", "hooks", "pre-commit"), "utf-8");
    expect(hookText).toContain("clawleak scan --staged --fail-on high");

    const settings = JSON.parse(
      fs.readFileSync(path.join(cwd, ".claude", "settings.json"), "utf-8"),
    ) as { hooks: { PreToolUse: unknown[] } };
    expect(settings.hooks.PreToolUse).toHaveLength(1);

    const second = installGuards({ cwd, commandPrefix: "clawleak" });
    expect(second.updatedGitignore).toBe(false);
    const settingsAfter = JSON.parse(
      fs.readFileSync(path.join(cwd, ".claude", "settings.json"), "utf-8"),
    ) as { hooks: { PreToolUse: unknown[] } };
    expect(settingsAfter.hooks.PreToolUse).toHaveLength(1);
  });

  it("skips git pre-commit cleanly outside git repos or when disabled", () => {
    const dir = makeRepo(false);
    const res = installGuards({ cwd: dir, gitignore: false, claudeHook: false });
    expect(res.updatedGitignore).toBe(false);
    expect(res.installedGitHook).toBe(false);
    expect(res.installedClaudeHook).toBe(false);
  });

  it("uninstalls clawleak hooks cleanly while preserving existing user hooks", () => {
    const cwd = makeRepo(true);
    const gitHook = path.join(cwd, ".git", "hooks", "pre-commit");
    fs.mkdirSync(path.dirname(gitHook), { recursive: true });
    fs.writeFileSync(gitHook, "#!/bin/sh\necho user-check\n");

    const claudeSettings = path.join(cwd, ".claude", "settings.json");
    fs.mkdirSync(path.dirname(claudeSettings), { recursive: true });
    fs.writeFileSync(
      claudeSettings,
      JSON.stringify({
        hooks: {
          PreToolUse: [{ matcher: "Write", hooks: [{ type: "command", command: "eslint --fix" }] }],
        },
      }),
    );

    installGuards({ cwd, gitignore: false, commandPrefix: "clawleak" });
    expect(fs.readFileSync(gitHook, "utf-8")).toContain("clawleak scan --staged");

    const removed = uninstallGuards({ cwd });
    expect(removed.removedGitHook).toBe(true);
    expect(removed.removedClaudeHook).toBe(true);
    expect(fs.readFileSync(gitHook, "utf-8")).toContain("echo user-check");
    expect(fs.readFileSync(gitHook, "utf-8")).not.toContain("clawleak");

    const parsedSettings = JSON.parse(fs.readFileSync(claudeSettings, "utf-8")) as {
      hooks: { PreToolUse: Array<{ matcher: string }> };
    };
    expect(parsedSettings.hooks.PreToolUse).toHaveLength(1);
    expect(parsedSettings.hooks.PreToolUse[0]?.matcher).toBe("Write");
  });
});
