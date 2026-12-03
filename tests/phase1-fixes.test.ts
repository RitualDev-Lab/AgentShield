import assert from "node:assert";
import { describe, it } from "node:test";
import { UNIGNORABLE_FILES_PATTERN } from "../src/ci.js";
import { CoreRedactor, redactStagedDiff } from "../src/core-redactor.js";
import { createAgentShieldMcpServer } from "../src/mcp-server.js";
import { SurrogateManager } from "../src/surrogate.js";

describe("AgentShield Phase 1 Security & Runtime Fixes", () => {
  const sampleKey = ["sk", "proj", "abcdefghijklmnopqrstuvwxyz123456"].join("-");
  const pemBegin = ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" ");
  const pemEnd = ["-----END RSA", "PRIVATE KEY-----"].join(" ");
  const pemBodyA = ["MIIEowIBAAKCAQEA", "t1234567890abcdefghijklmnopqrstuvwxyzABCDEF"].join("");
  const pemBodyB = ["SecretBodyLine2", "SecretBodyLine2", "SecretBodyLine2", "SecretBodyLine2"].join("");

  it("SurrogateManager redacts BUILTIN_PATTERNS secrets instead of literal 'undefined'", () => {
    const manager = new SurrogateManager();
    const text = `prefix undefined suffix ${sampleKey}`;
    const { sanitized, mappings } = manager.redactWithSurrogates(text);
    assert.ok(sanitized.includes("undefined"), "Literal 'undefined' should remain untouched");
    assert.ok(!sanitized.includes(sampleKey));
    assert.ok(mappings.length >= 1);
    assert.strictEqual(manager.restoreSurrogates(sanitized), text);
  });

  it("CoreRedactor redacts full PEM private key body and multiline staged diff blocks", () => {
    const pem = [pemBegin, pemBodyA, pemBodyB, pemEnd].join("\n");

    const redactor = new CoreRedactor();
    const res = redactor.scanAndRedact(pem);
    assert.strictEqual(res.hasSecrets, true);
    assert.ok(!res.sanitizedText.includes("SecretBodyLine2"));
    assert.ok(!res.sanitizedText.includes("MIIEowIBAAKCAQEA"));

    const diff = [
      "+++ b/keys/server.key",
      "@@ -0,0 +1,4 @@",
      `+${pemBegin}`,
      `+${pemBodyA}`,
      `+${pemBodyB}`,
      `+${pemEnd}`,
    ].join("\n");

    const diffRes = redactStagedDiff(diff);
    assert.strictEqual(diffRes.passed, false);
    assert.ok(!diffRes.sanitizedDiff.includes("SecretBodyLine2"));
    assert.ok(!diffRes.sanitizedDiff.includes("MIIEowIBAAKCAQEA"));
  });

  it("CoreRedactor fails closed when maxScanMs circuit-breaker trips", () => {
    const redactor = new CoreRedactor({ maxScanMs: 0 });
    const res = redactor.scanAndRedact(sampleKey);
    assert.strictEqual(res.circuitBreakerTripped, true);
    assert.strictEqual(res.hasSecrets, true);
    assert.ok(!res.sanitizedText.includes("sk-proj-"));
  });

  it("UNIGNORABLE_FILES_PATTERN protects nested .env files while allowing examples", () => {
    assert.strictEqual(UNIGNORABLE_FILES_PATTERN.test(".env"), true);
    assert.strictEqual(UNIGNORABLE_FILES_PATTERN.test("packages/api/.env"), true);
    assert.strictEqual(UNIGNORABLE_FILES_PATTERN.test("apps/web/.env.production"), true);
    assert.strictEqual(UNIGNORABLE_FILES_PATTERN.test("packages/api/.env.example"), false);
  });

  it("MCP server can be instantiated cleanly", () => {
    const server = createAgentShieldMcpServer();
    assert.ok(server);
  });
});
