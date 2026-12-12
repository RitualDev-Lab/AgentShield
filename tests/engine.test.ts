import assert from "node:assert/strict";
import test, { describe } from "node:test";
import { redactText } from "../src/core-redactor.js";
import { AgentShieldEngine } from "../src/engine.js";
import { calculateShannonEntropy } from "../src/entropy.js";

describe("AgentShield Detection & Redaction Engine", () => {
  const engine = new AgentShieldEngine();

  test("calculates Shannon entropy correctly", () => {
    // Low entropy
    const low = calculateShannonEntropy("aaaaaaaaaa");
    assert.strictEqual(low, 0);

    // High entropy random string
    const high = calculateShannonEntropy("d7F!9kP#mZ2$xL1@qW8*");
    assert.ok(high > 3.8);
  });

  test("detects and redacts OpenAI secret keys", () => {
    // Construct sample token dynamically to avoid triggering GitHub push protection
    const sampleToken = ["sk-proj-", "mockTestKey1234567890123456789012345678901234"].join("");
    const text = `Const key = '${sampleToken}';`;
    const result = engine.scanAndRedact(text);

    assert.strictEqual(result.hasSecrets, true);
    assert.strictEqual(result.totalFound, 1);
    assert.strictEqual(result.findings[0].patternId, "openai-api-key");
    assert.ok(result.sanitizedText.includes("[AGENT_SHIELD:OPENAI_API_KEY:"));
    assert.ok(!result.sanitizedText.includes("mockTestKey"));
  });

  test("detects and redacts Anthropic Claude keys", () => {
    const sampleToken = ["sk-ant-api03-", "mockClaudeTestKey123456789012345678901234567890"].join(
      "",
    );
    const text = `export ANTHROPIC_API_KEY='${sampleToken}'`;
    const result = engine.scanAndRedact(text);

    assert.strictEqual(result.hasSecrets, true);
    assert.strictEqual(result.findings[0].patternId, "anthropic-api-key");
    assert.ok(result.sanitizedText.includes("[AGENT_SHIELD:ANTHROPIC_API_KEY:"));
  });

  test("detects and redacts AWS access keys", () => {
    const sampleToken = ["AKIA", "9AF7XK2MP4VL8WQ1"].join("");
    const text = `AWS_ACCESS_KEY_ID=${sampleToken}`;
    const result = engine.scanAndRedact(text);

    assert.strictEqual(result.hasSecrets, true);
    assert.strictEqual(result.findings[0].patternId, "aws-access-key-id");
    assert.ok(!result.sanitizedText.includes("9AF7XK2MP4VL8WQ1"));
  });

  test("detects and redacts AWS AIDA-format access key IDs and IAM identifiers (GHSA-g3f4-67hg-mv9h)", () => {
    const aidaToken = ["AIDA", "1234567890ABCDEF"].join("");
    const text = `aws_iam_user_key = "${aidaToken}"`;
    const result = engine.scanAndRedact(text);

    assert.strictEqual(result.hasSecrets, true);
    assert.strictEqual(result.findings[0].patternId, "aws-access-key-id");
    assert.ok(!result.sanitizedText.includes("1234567890ABCDEF"));
    assert.ok(result.sanitizedText.includes("[AGENT_SHIELD:AWS_ACCESS_KEY_ID:"));

    // Verify other standard AWS IAM prefixes
    for (const prefix of ["ASIA", "AROA", "AGPA", "AIPA", "ABIA"]) {
      const token = [prefix, "1234567890ABCDEF"].join("");
      const scan = engine.scanAndRedact(`export AWS_KEY=${token}`);
      assert.strictEqual(scan.hasSecrets, true, `Failed to detect AWS prefix ${prefix}`);
      assert.strictEqual(scan.findings[0].patternId, "aws-access-key-id");
      assert.ok(!scan.sanitizedText.includes("1234567890ABCDEF"));
    }
  });

  test("detects and redacts Stripe live keys", () => {
    const sampleToken = ["sk_live_", "MockStripeKey1234567890123456789012345"].join("");
    const text = `stripe.init('${sampleToken}');`;
    const result = engine.scanAndRedact(text);

    assert.strictEqual(result.hasSecrets, true);
    assert.strictEqual(result.findings[0].patternId, "stripe-secret-key");
    assert.ok(!result.sanitizedText.includes("MockStripeKey"));
  });

  test("rehydrates redacted text back to original credentials", () => {
    const sampleToken = ["sk-proj-", "RehydrateSampleKey1234567890123456789012345"].join("");
    const original = `apiKey: ${sampleToken}`;
    const result = engine.scanAndRedact(original);

    assert.notStrictEqual(result.sanitizedText, original);
    const restored = engine.rehydrate(result.sanitizedText);
    assert.strictEqual(restored, original);
  });

  test("actively discovers unknown high-entropy passwords and tokens", () => {
    // Generate a standalone high-entropy token without any pattern keyword
    const highEntropyToken = ["X9qK", "vL2z", "W8mP", "jR5y", "T1bN", "cE4x", "Z7hF"].join("");
    const input = `const userSessionData = "${highEntropyToken}";`;
    const result = engine.scanAndRedact(input);

    assert.strictEqual(result.hasSecrets, true);
    assert.strictEqual(result.findings[0].patternId, "high-entropy-secret");
    assert.ok(result.sanitizedText.includes("[AGENT_SHIELD:HIGH_ENTROPY_SECRET:"));
    assert.ok(!result.sanitizedText.includes(highEntropyToken));
  });

  test("prevents collision when secrets share identical prefixes", () => {
    const sampleToken = ["sk-proj-", "1111111111111111111111111111111111111111"].join("");
    const secretA = `${sampleToken}AAAA`;
    const secretB = `${sampleToken}BBBB`;

    const resA = engine.scanAndRedact(`const keyA = "${secretA}";`);
    const resB = engine.scanAndRedact(`const keyB = "${secretB}";`);

    assert.strictEqual(resA.hasSecrets, true);
    assert.strictEqual(resB.hasSecrets, true);
    // Redaction tokens must be completely distinct because hashes are 16 hex characters
    assert.notStrictEqual(resA.findings[0].redacted, resB.findings[0].redacted);
  });

  // Synthetic bodies are assembled at runtime (fragments + repeat/slice) so no
  // contiguous secret-shaped literal ever lands in the repository.
  const bodyOf = (fragment: string, length: number): string =>
    fragment.repeat(Math.ceil(length / fragment.length)).slice(0, length);

  test("detects and redacts Cloudflare API tokens (prefixed formats)", () => {
    // Bare 40-char bodies are intentionally NOT flagged as Cloudflare: such a
    // branch collides with every other 40-char token shape (e.g. ghp_ + 36).
    const prefixed = ["cfut_", bodyOf("Ab3dEf7H", 48)].join("");
    const prefixedLong = ["cfk_", bodyOf("Ab3dEf7HxY9", 40)].join("");
    for (const sampleToken of [prefixed, prefixedLong]) {
      const text = `Authorization: Bearer ${sampleToken}`;
      const result = engine.scanAndRedact(text);
      assert.strictEqual(result.hasSecrets, true);
      assert.ok(result.findings.some((f) => f.patternId === "cloudflare-api-token"));
      assert.ok(!result.sanitizedText.includes(sampleToken));
      assert.ok(!redactText(text).sanitizedText.includes(sampleToken));
      assert.ok(redactText(text).findings.some((f) => f.ruleId === "cloudflare-api-token"));
    }
  });

  test("detects and redacts Vercel API tokens (prefixed formats)", () => {
    // Bare 24-char bodies are intentionally NOT flagged as Vercel: 24-char
    // substrings occur inside countless longer identifiers and tokens.
    const prefixed = ["vcp_", bodyOf("Ab3dEf7H", 24)].join("");
    const prefixedLong = ["vcp_", bodyOf("Ab3dEf7H_9", 56)].join("");
    for (const sampleToken of [prefixed, prefixedLong]) {
      const text = `VERCEL_TOKEN=${sampleToken}`;
      const result = engine.scanAndRedact(text);
      assert.strictEqual(result.hasSecrets, true);
      assert.ok(result.findings.some((f) => f.patternId === "vercel-api-token"));
      assert.ok(!result.sanitizedText.includes(sampleToken));
      assert.ok(!redactText(text).sanitizedText.includes(sampleToken));
      assert.ok(redactText(text).findings.some((f) => f.ruleId === "vercel-api-token"));
    }
  });

  test("detects and redacts Supabase sbp_ tokens and sb_secret_ service_role keys", () => {
    const personalAccess = ["sbp_", bodyOf("0123456789abcdef", 40)].join("");
    const personalAccessOAuth = ["sbp_", "oauth_", bodyOf("0123456789abcdef", 40)].join("");
    const secretKey = ["sb_secret_", bodyOf("Ab3dEf7H_9kLmN2pQ", 31)].join("");
    for (const sampleToken of [personalAccess, personalAccessOAuth]) {
      const text = `SUPABASE_ACCESS_TOKEN=${sampleToken}`;
      const result = engine.scanAndRedact(text);
      assert.ok(result.findings.some((f) => f.patternId === "supabase-personal-access-token"));
      assert.ok(!result.sanitizedText.includes(sampleToken));
      assert.ok(!redactText(text).sanitizedText.includes(sampleToken));
      assert.ok(
        redactText(text).findings.some((f) => f.ruleId === "supabase-personal-access-token"),
      );
    }
    const secretText = `SUPABASE_SERVICE_ROLE_KEY=${secretKey}`;
    const secretResult = engine.scanAndRedact(secretText);
    assert.ok(secretResult.findings.some((f) => f.patternId === "supabase-secret-key"));
    assert.ok(!secretResult.sanitizedText.includes(secretKey));
    assert.ok(!redactText(secretText).sanitizedText.includes(secretKey));
    assert.ok(redactText(secretText).findings.some((f) => f.ruleId === "supabase-secret-key"));
  });

  test("ignores standard UUIDs and git SHAs (no false positives)", () => {
    const gitSha = bodyOf("0123456789abcdef", 40);
    const uuid = ["123e4567", "e89b", "12d3", "a456", "426614174000"].join("-");
    const text = `commit ${gitSha} request_id ${uuid}`;
    const result = engine.scanAndRedact(text);
    assert.strictEqual(result.hasSecrets, false);
    assert.strictEqual(result.totalFound, 0);
    const coreResult = redactText(text);
    assert.strictEqual(coreResult.hasSecrets, false);
    assert.strictEqual(coreResult.totalFound, 0);
    assert.strictEqual(coreResult.sanitizedText, text);
  });
});
