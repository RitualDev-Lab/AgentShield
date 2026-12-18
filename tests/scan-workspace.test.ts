import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { describe } from "node:test";
import { AgentShieldEngine } from "../src/engine.js";
import { buildRemediationAdvice, scanWorkspaceTarget } from "../src/scan-workspace.js";

describe("Workspace Directory Scan, Deduplication & Remediation UX", () => {
  test("deduplicates Stripe live key in STRIPE_SECRET_KEY assignment without generic duplicate", () => {
    const engine = new AgentShieldEngine();
    const stripeKey = ["sk_live_", "51AbCdEfGhIj", "KlMnOpQrStUv", "WxYz123456"].join("");
    const res = engine.scanAndRedact(`STRIPE_SECRET_KEY=${stripeKey}`);

    assert.strictEqual(res.totalFound, 1);
    assert.strictEqual(res.findings[0].patternId, "stripe-secret-key");
    assert.strictEqual(res.findings[0].severity, "critical");
    assert.strictEqual(res.findings[0].line, 1);
    assert.strictEqual(res.findings[0].column, 19);
  });

  test("scans directory files individually with real file:line:col, safe preview, and skips lockfiles by default", () => {
    const dir = mkdtempSync(join(tmpdir(), "agentshield-scan-"));
    try {
      const stripeKey = ["sk_live_", "51AbCdEfGhIj", "KlMnOpQrStUv", "WxYz123456"].join("");
      const randomBlob = ["X9qKvL2zW8mP", "jR5yT1bNcE4x", "Z7hFpQ3sM6nV"].join("");

      writeFileSync(join(dir, "index.js"), "// clean index\nconsole.log('hello');\n".repeat(5));
      writeFileSync(join(dir, "my.env"), `STRIPE_SECRET_KEY=${stripeKey}\n`);
      writeFileSync(
        join(dir, "package-lock.json"),
        JSON.stringify({ name: "demo", integrityToken: randomBlob }),
      );

      const engine = new AgentShieldEngine();
      const res = scanWorkspaceTarget(engine, ".", { cwd: dir });

      assert.strictEqual(res.hasSecrets, true);
      assert.strictEqual(res.filesScanned, 2);
      assert.deepStrictEqual(res.skippedLockfiles, ["package-lock.json"]);
      assert.strictEqual(res.totalFound, 1);

      const f = res.findings[0];
      assert.strictEqual(f.file, "my.env");
      assert.strictEqual(f.line, 1);
      assert.strictEqual(f.column, 19);
      assert.ok(f.preview?.startsWith("STRIPE_SECRET_KEY=[AGENT_SHIELD:STRIPE_SECRET_KEY:"));
      assert.ok(!f.preview?.includes("51AbCdEf"));

      // --include-lockfiles opt-in scans package-lock.json
      const withLock = scanWorkspaceTarget(engine, ".", { cwd: dir, includeLockfiles: true });
      assert.strictEqual(withLock.filesScanned, 3);
      assert.strictEqual(withLock.skippedLockfiles.length, 0);
      assert.ok(withLock.findings.some((item) => item.file === "package-lock.json"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("builds tailored remediation advice and CLI prints my.env:1:19 + redacted context", () => {
    const dir = mkdtempSync(join(tmpdir(), "agentshield-cli-scan-"));
    try {
      const stripeKey = ["sk_live_", "51AbCdEfGhIj", "KlMnOpQrStUv", "WxYz123456"].join("");
      writeFileSync(join(dir, "index.js"), "console.log(1);\n".repeat(12));
      writeFileSync(join(dir, "my.env"), `STRIPE_SECRET_KEY=${stripeKey}\n`);
      writeFileSync(join(dir, "package-lock.json"), '{"lockfileVersion":3}\n');

      const advice = buildRemediationAdvice([
        {
          patternId: "stripe-secret-key",
          patternName: "Stripe Secret / Restricted Key",
          category: "saas",
          severity: "critical",
          raw: "[REDACTED]",
          redacted: ["[AGENT_SHIELD", "STRIPE_SECRET_KEY", "0123456789abcdef]"].join(":"),
          line: 1,
          column: 19,
          file: "my.env",
        },
      ]);
      assert.ok(advice.some((s) => s.includes("Stripe Dashboard")));
      assert.ok(advice.some((s) => s.includes(".gitignore")));
      assert.ok(advice.some((s) => s.includes("init-claude")));
      assert.ok(advice.some((s) => s.includes("redact my.env")));

      const cliPath = join(process.cwd(), "dist", "cli.js");
      const run = spawnSync(process.execPath, [cliPath, "scan", "."], {
        cwd: dir,
        encoding: "utf8",
      });
      assert.strictEqual(run.status, 1);
      assert.ok(run.stdout.includes("Found 1 exposed secret(s) in '.'"));
      assert.ok(run.stdout.includes("my.env:1:19  STRIPE_SECRET_KEY=[AGENT_SHIELD:STRIPE_SECRET_KEY:"));
      assert.ok(run.stdout.includes("Skipped 1 lockfile(s)"));
      assert.ok(run.stdout.includes("Next steps to protect your workspace:"));
      assert.ok(run.stdout.includes("Rotate the exposed Stripe key"));
      assert.ok(!run.stdout.includes("51AbCdEf"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
