import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runAgentShieldDemo } from "../src/demo.js";

describe("AgentShield Interactive 10-Second Demo", () => {
  it("blocks direct and obfuscated exfiltration attempts and redacts all simulated secrets", () => {
    const result = runAgentShieldDemo({ silent: true });
    assert.equal(result.directBlocked, true);
    assert.equal(result.evasionBlocked, true);
    assert.ok(result.redactedCount >= 5, `Expected >= 5 findings, got ${result.redactedCount}`);
    assert.ok(!result.sanitizedEnv.includes("VaultPass99!Prod2026"));
    assert.ok(!result.sanitizedEnv.includes("7K9X2M4R8Q6W1N3B"));
    assert.ok(result.sanitizedEnv.includes("STRIPE_SECRET_KEY=[AGENT_SHIELD:STRIPE_SECRET_KEY:"));
    assert.ok(result.complianceFrameworks.includes("soc2"));
    assert.ok(result.complianceFrameworks.includes("eu_ai_act"));
  });
});
