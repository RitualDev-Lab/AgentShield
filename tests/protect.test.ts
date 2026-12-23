import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { describe } from "node:test";
import {
  DENY_POLICY_REL_PATH,
  evaluatePreToolUseHook,
  modifyDenyPolicy,
  runProtect,
} from "../src/protect.js";

const CLI_PATH = join(process.cwd(), "dist", "cli.js");

function makeWorkspace(withGit = false): string {
  const dir = mkdtempSync(join(tmpdir(), "agentshield-protect-"));
  writeFileSync(join(dir, ".gitignore"), "node_modules/\n", "utf8");
  writeFileSync(join(dir, "index.js"), 'console.log("hello");\n', "utf8");
  const stripeKey = ["sk_live_", "51ProtectTest", "SecretKey9999"].join("");
  writeFileSync(join(dir, ".env"), `STRIPE_SECRET_KEY=${stripeKey}\n`, "utf8");
  writeFileSync(
    join(dir, ".env.example"),
    `${["STRIPE_SECRET", "_KEY"].join("")}=<your_key_here>\n`,
    "utf8",
  );
  if (withGit) {
    execFileSync("git", ["init"], { cwd: dir, stdio: "ignore" });
  }
  return dir;
}

describe("Phase 1: agentshield protect & Hard Deny Wall", () => {
  test("protect creates .agentshield/deny.json, ignore files, IDE hooks, and git pre-commit hook", () => {
    const dir = makeWorkspace(true);
    try {
      const dry = runProtect({ cwd: dir, dryRun: true });
      assert.ok(dry.outcomes.every((o) => o.status === "would-update"));
      assert.strictEqual(existsSync(join(dir, DENY_POLICY_REL_PATH)), false);
      assert.strictEqual(existsSync(join(dir, ".claude", "settings.json")), false);

      const res = runProtect({ cwd: dir });
      assert.ok(
        res.outcomes.some((o) => o.target === DENY_POLICY_REL_PATH && o.status === "updated"),
      );
      assert.ok(existsSync(join(dir, DENY_POLICY_REL_PATH)));

      const gitignore = readFileSync(join(dir, ".gitignore"), "utf8");
      const claudeignore = readFileSync(join(dir, ".claudeignore"), "utf8");
      const cursorignore = readFileSync(join(dir, ".cursorignore"), "utf8");
      assert.ok(gitignore.includes("node_modules/"));
      assert.ok(gitignore.includes(".env"));
      assert.ok(gitignore.includes("!.env.example"));
      assert.ok(claudeignore.includes(".env"));
      assert.ok(cursorignore.includes(".env"));

      const claudeCfg = JSON.parse(readFileSync(join(dir, ".claude", "settings.json"), "utf8"));
      assert.strictEqual(claudeCfg.hooks.PreToolUse[0].matcher, "Read|Grep|Glob|Bash|Terminal");
      assert.ok(claudeCfg.hooks.PreToolUse[0].hooks[0].command.includes("hook pre-tool"));

      const cursorHooks = JSON.parse(readFileSync(join(dir, ".cursor", "hooks.json"), "utf8"));
      assert.ok(cursorHooks.hooks.preToolUse[0].command.includes("hook pre-tool"));
      assert.ok(cursorHooks.hooks.beforeReadFile[0].command.includes("hook pre-tool"));
      assert.ok(existsSync(join(dir, ".cursor", "rules.json")));

      const windsurfHooks = JSON.parse(readFileSync(join(dir, ".windsurf", "hooks.json"), "utf8"));
      assert.ok(windsurfHooks.hooks.pre_read_code[0].command.includes("hook pre-tool"));
      assert.ok(windsurfHooks.hooks.pre_run_command[0].command.includes("hook pre-tool"));
      assert.ok(existsSync(join(dir, ".windsurf", "rules", "agentshield-protect.md")));

      const preCommit = readFileSync(join(dir, ".git", "hooks", "pre-commit"), "utf8");
      assert.ok(preCommit.includes("AgentShield Pre-Commit Gate"));

      // Idempotent second run does not duplicate ignore blocks or hooks
      const second = runProtect({ cwd: dir });
      assert.strictEqual(
        readFileSync(join(dir, ".gitignore"), "utf8").split(".env.*").length - 1,
        1,
      );
      assert.ok(
        second.outcomes.some(
          (o) => o.target === ".claude/settings.json" && o.status === "unchanged",
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("PreToolUse guard hard-blocks Read, Grep, Glob, and Bash for denied paths/patterns while allowing safe files", () => {
    const dir = makeWorkspace(false);
    try {
      runProtect({ cwd: dir, skipGitHook: true });

      const readEnv = evaluatePreToolUseHook(
        { tool_name: "Read", tool_input: { file_path: join(dir, ".env") } },
        { cwd: dir },
      );
      assert.strictEqual(readEnv.blocked, true);
      assert.strictEqual(readEnv.reason, "Blocked by AgentShield: AI is not allowed to read .env.");

      const readPem = evaluatePreToolUseHook(
        { tool_name: "Read", tool_input: { file_path: "certs/server.pem" } },
        { cwd: dir },
      );
      assert.strictEqual(readPem.blocked, true);

      const readSsh = evaluatePreToolUseHook(
        { tool_name: "Read", tool_input: { file_path: "~/.ssh/id_rsa" } },
        { cwd: dir },
      );
      assert.strictEqual(readSsh.blocked, true);

      const grepSecret = evaluatePreToolUseHook(
        { tool_name: "Grep", tool_input: { pattern: "STRIPE_SECRET_KEY", path: "." } },
        { cwd: dir },
      );
      assert.strictEqual(grepSecret.blocked, true);

      const globEnv = evaluatePreToolUseHook(
        { tool_name: "Glob", tool_input: { pattern: "**/.env*", path: "." } },
        { cwd: dir },
      );
      assert.strictEqual(globEnv.blocked, true);

      const bashCatEnv = evaluatePreToolUseHook(
        { tool_name: "Bash", tool_input: { command: "cat .env" } },
        { cwd: dir },
      );
      assert.strictEqual(bashCatEnv.blocked, true);
      assert.strictEqual(
        bashCatEnv.reason,
        "Blocked by AgentShield: AI is not allowed to read .env.",
      );

      // Safe / explicitly allowed files pass cleanly
      const readExample = evaluatePreToolUseHook(
        { tool_name: "Read", tool_input: { file_path: ".env.example" } },
        { cwd: dir },
      );
      assert.strictEqual(readExample.blocked, false);

      const readSource = evaluatePreToolUseHook(
        { tool_name: "Read", tool_input: { file_path: "index.js" } },
        { cwd: dir },
      );
      assert.strictEqual(readSource.blocked, false);

      const bashSafe = evaluatePreToolUseHook(
        { tool_name: "Bash", tool_input: { command: "node index.js" } },
        { cwd: dir },
      );
      assert.strictEqual(bashSafe.blocked, false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("deny and allow customize .agentshield/deny.json and ignore files dynamically", () => {
    const dir = makeWorkspace(false);
    try {
      mkdirSync(join(dir, "config"), { recursive: true });
      writeFileSync(join(dir, "config", "secrets.txt"), "token=abc\n", "utf8");
      writeFileSync(join(dir, "dev.env"), "FOO=bar\n", "utf8");
      runProtect({ cwd: dir, skipGitHook: true });

      modifyDenyPolicy("deny", ["config/secrets.txt"], { cwd: dir });
      assert.ok(readFileSync(join(dir, ".claudeignore"), "utf8").includes("config/secrets.txt"));
      assert.strictEqual(
        evaluatePreToolUseHook(
          { tool_name: "Read", tool_input: { file_path: "config/secrets.txt" } },
          { cwd: dir },
        ).blocked,
        true,
      );
      assert.strictEqual(
        evaluatePreToolUseHook(
          { tool_name: "Bash", tool_input: { command: "cat config/secrets.txt" } },
          { cwd: dir },
        ).blocked,
        true,
      );

      modifyDenyPolicy("allow", ["dev.env"], { cwd: dir });
      assert.strictEqual(
        evaluatePreToolUseHook(
          { tool_name: "Read", tool_input: { file_path: "dev.env" } },
          { cwd: dir },
        ).blocked,
        false,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("CLI protect + hook pre-tool + exec --claude-hook exit with code 2 and return zero secret bytes", () => {
    const dir = makeWorkspace(false);
    try {
      const protectRun = spawnSync(process.execPath, [CLI_PATH, "protect"], {
        cwd: dir,
        encoding: "utf8",
      });
      assert.strictEqual(protectRun.status, 0);
      assert.ok(protectRun.stdout.includes("Hard Deny Wall enabled"));
      assert.ok(existsSync(join(dir, DENY_POLICY_REL_PATH)));

      const readRun = spawnSync(process.execPath, [CLI_PATH, "hook", "pre-tool"], {
        cwd: dir,
        input: JSON.stringify({ tool_name: "Read", tool_input: { file_path: ".env" } }),
        encoding: "utf8",
      });
      assert.strictEqual(readRun.status, 2);
      assert.strictEqual(readRun.stdout, "");
      assert.ok(readRun.stderr.includes("Blocked by AgentShield: AI is not allowed to read .env."));
      assert.ok(!readRun.stderr.includes("51ProtectTest"));

      const bashRun = spawnSync(process.execPath, [CLI_PATH, "exec", "--claude-hook"], {
        cwd: dir,
        input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "cat .env" } }),
        encoding: "utf8",
      });
      assert.strictEqual(bashRun.status, 2);
      assert.strictEqual(bashRun.stdout, "");
      assert.ok(bashRun.stderr.includes("Blocked by AgentShield: AI is not allowed to read .env."));
      assert.ok(!bashRun.stderr.includes("51ProtectTest"));

      const denyCli = spawnSync(process.execPath, [CLI_PATH, "deny", "private/*.json"], {
        cwd: dir,
        encoding: "utf8",
      });
      assert.strictEqual(denyCli.status, 0);

      const allowCli = spawnSync(process.execPath, [CLI_PATH, "allow", ".env.example"], {
        cwd: dir,
        encoding: "utf8",
      });
      assert.strictEqual(allowCli.status, 0);

      const allowedReadRun = spawnSync(process.execPath, [CLI_PATH, "hook", "pre-tool"], {
        cwd: dir,
        input: JSON.stringify({ tool_name: "Read", tool_input: { file_path: ".env.example" } }),
        encoding: "utf8",
      });
      assert.strictEqual(allowedReadRun.status, 0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
