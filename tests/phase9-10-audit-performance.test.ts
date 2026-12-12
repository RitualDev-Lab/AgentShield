import assert from "node:assert";
import { describe, it } from "node:test";
import {
  IndependentSecurityAudit,
  PerformanceReliabilityHarness,
  SECURITY_CLAIMS,
} from "../src/index.js";

describe("Phase 9 Independent Security Audit", () => {
  it("verifies all 12 claims adversarially (all VERIFIED on a healthy build)", () => {
    const audit = new IndependentSecurityAudit();
    const report = audit.run(1_700_000_000_000);
    assert.strictEqual(report.claims.length, 12);
    assert.strictEqual(report.summary.failed, 0, JSON.stringify(report.claims.filter((c) => c.verdict !== "VERIFIED"), null, 2));
    assert.strictEqual(report.summary.verified, 12);
    assert.strictEqual(report.summary.probesPassed, report.summary.probesTotal);
    assert.ok(report.summary.probesTotal >= 12);
  });

  it("integrity hash is recomputable and tampering is detected", () => {
    const audit = new IndependentSecurityAudit();
    const report = audit.run(1_700_000_000_000);
    assert.strictEqual(audit.verifyIntegrityHash(report), true);
    const tampered = structuredClone(report);
    tampered.summary.failed = 99;
    assert.strictEqual(audit.verifyIntegrityHash(tampered), false);
    const tampered2 = structuredClone(report);
    const firstClaim = tampered2.claims[0];
    const firstProbe = firstClaim?.probes[0];
    if (firstClaim && firstProbe) firstProbe.passed = false;
    assert.strictEqual(audit.verifyIntegrityHash(tampered2), false);
  });

  it("every claim names modules + threat; report renders readably", () => {
    for (const c of SECURITY_CLAIMS) {
      assert.ok(c.modules.length > 0, c.claimId);
      assert.ok(c.threat.length > 0, c.claimId);
    }
    const audit = new IndependentSecurityAudit();
    const text = audit.formatReport(audit.run(1_700_000_000_000));
    assert.match(text, /Independent Security Audit/);
    assert.match(text, /\[VERIFIED\]/);
    assert.match(text, /Integrity hash/);
  });

  it("audit is deterministic for the same inputs (hash stable modulo timing durations in details)", () => {
    const audit = new IndependentSecurityAudit();
    const a = audit.run(1_700_000_000_000);
    const b = audit.run(1_700_000_000_000);
    // Claim verdicts and probe pass/fail must be identical run-to-run.
    assert.deepStrictEqual(
      a.claims.map((c) => [c.claimId, c.verdict, c.probes.map((p) => p.passed)]),
      b.claims.map((c) => [c.claimId, c.verdict, c.probes.map((p) => p.passed)]),
    );
    assert.strictEqual(a.summary.probesPassed, b.summary.probesPassed);
  });
});

describe("Phase 10 Performance & Reliability", () => {
  it("benchmarks produce percentile stats for all hot paths", () => {
    const harness = new PerformanceReliabilityHarness();
    const result = harness.run({ iterations: 60, now: 1_700_000_000_000 });
    const names = result.suites.map((s) => s.name);
    for (const expected of ["scan+redact (mixed payload)", "permission evaluate (deny path)", "dlp classify", "audit record", "audit chain verify", "behavioral analyze"]) {
      assert.ok(names.some((n) => n.includes(expected.split(" (")[0] ?? expected)), `missing suite ${expected}; got ${names.join(", ")}`);
    }
    for (const s of result.suites) {
      assert.ok(s.stats.p50Ms <= s.stats.p95Ms, `${s.name} p50>p95`);
      assert.ok(s.stats.p95Ms <= s.stats.p99Ms, `${s.name} p95>p99`);
      assert.ok(s.stats.opsPerSecond > 0, `${s.name} ops`);
    }
    assert.strictEqual(result.scaling.length, 4);
  });

  it("all reliability probes pass (fault injection: empty, 1MiB, binary, deep tokens, retention, interleaving, bulk PII)", () => {
    const harness = new PerformanceReliabilityHarness();
    const result = harness.run({ iterations: 30, now: 1_700_000_000_000 });
    assert.strictEqual(result.reliability.failed, 0, result.reliability.probes.filter((p) => !p.passed).map((p) => `${p.probeId}: ${p.detail}`).join("; "));
    assert.strictEqual(result.reliability.passed, 7);
  });

  it("SLO gates pass on this machine class (structural + generous ceilings)", () => {
    const harness = new PerformanceReliabilityHarness();
    const result = harness.run({ iterations: 60, now: 1_700_000_000_000 });
    assert.strictEqual(result.slos.gates.length, 6);
    assert.strictEqual(result.slos.passed, true, result.slos.gates.filter((g) => !g.passed).map((g) => `${g.id} ${g.observed}`).join("; "));
  });

  it("report renders production-readiness summary", () => {
    const harness = new PerformanceReliabilityHarness();
    const text = harness.formatReport(harness.run({ iterations: 20, now: 1_700_000_000_000 }));
    assert.match(text, /Performance & Reliability Report/);
    assert.match(text, /SLO gates/);
    assert.match(text, /scan\+redact/);
  });
});
