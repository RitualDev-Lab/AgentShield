import assert from "node:assert";
import { describe, it } from "node:test";
import { IndependentSecurityAudit, SECURITY_CLAIMS } from "../src/index.js";

describe("Phase 9 Independent Security Audit", () => {
  it("verifies all 12 claims with all 15 probes passing", () => {
    const audit = new IndependentSecurityAudit();
    const report = audit.run(1_700_000_000_000);
    assert.strictEqual(report.claims.length, 12);
    const totalProbes = report.claims.reduce((n, c) => n + c.probes.length, 0);
    assert.strictEqual(totalProbes, 15);
    assert.strictEqual(report.summary.probesTotal, 15);
    assert.strictEqual(report.summary.probesPassed, 15);
    assert.strictEqual(report.summary.failed, 0);
    assert.strictEqual(report.summary.verified, 12);
    for (const claim of report.claims) {
      assert.strictEqual(claim.verdict, "VERIFIED", `${claim.claimId} not verified`);
    }
  });

  it("claim register carries C1-C12 with threat and modules", () => {
    assert.strictEqual(SECURITY_CLAIMS.length, 12);
    assert.deepStrictEqual(
      SECURITY_CLAIMS.map((c) => c.claimId),
      ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11", "C12"],
    );
    for (const claim of SECURITY_CLAIMS) {
      assert.ok(claim.claim.length > 0);
      assert.ok(claim.threat.length > 0);
      assert.ok(claim.modules.length > 0);
    }
  });

  it("integrity hash verifies and detects tampering", () => {
    const audit = new IndependentSecurityAudit();
    const report = audit.run(1_700_000_000_000);
    assert.strictEqual(audit.verifyIntegrityHash(report), true);
    const tampered = structuredClone(report);
    tampered.summary.probesPassed = 0;
    assert.strictEqual(audit.verifyIntegrityHash(tampered), false);
  });

  it("formatReport renders every claim with its verdict", () => {
    const audit = new IndependentSecurityAudit();
    const text = audit.formatReport(audit.run(1_700_000_000_000));
    assert.match(text, /AgentShield Independent Security Audit/);
    assert.match(text, /Integrity hash \(sha256\): [0-9a-f]{64}/);
    assert.match(text, /15\/15 passed/);
    for (const claim of SECURITY_CLAIMS) {
      assert.ok(text.includes(`## ${claim.claimId} - ${claim.claim}`), `missing ${claim.claimId}`);
    }
  });
});
