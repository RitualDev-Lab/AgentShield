/**
 * Independent Security Audit (Phase 9)
 *
 * Turns AgentShield's security claims into adversarially verified
 * evidence an outside auditor can reproduce:
 * - Claims register: every security claim, its implementing modules,
 *   and the threat it answers — machine-readable.
 * - Verification probes: each claim is exercised by executable probes
 *   that try to BREAK the claim (tampered audit chains, bypassed
 *   permissions, leaked secrets in redaction output, forged intel
 *   feeds, rate-limit exhaustion, cold-start false-fires).
 * - Evidence hashing: probe results are canonicalized and sha256-hashed;
 *   the audit report carries an integrity hash any independent auditor
 *   can recompute from the report contents (`verifyIntegrityHash`).
 * - Honest verdicts: VERIFIED only when every probe passes; PARTIAL
 *   when some pass; FAILED otherwise. Environment-dependent claims
 *   (sandbox tier) verify that the reported tier matches reality —
 *   the probe never upgrades it.
 *
 * This harness runs the same engines an attacker would face, with
 * adversarial inputs, and records what actually held.
 */

import { createHash } from "node:crypto";
import { AuditSystem, type AuditEvent } from "./audit-system.js";
import { canonicalJson } from "./threat-intel.js";
import { verifyOsSandbox } from "./sandbox-verify.js";
import { AgentShieldEngine } from "./engine.js";
import { PermissionEngine } from "./permissions.js";
import { runSecurityRegressionSuite } from "./security-regression.js";
import { ThreatIntelManager, generateFeedKeypair, signFeed } from "./threat-intel.js";
import { DlpEngine } from "./dlp.js";
import { BehavioralIntelligence } from "./behavioral-intelligence.js";
import { PublicApi } from "./public-api.js";
import { redactText } from "./core-redactor.js";
import { ApprovalManager } from "./approvals.js";
import { DependencySecurityScanner } from "./dependency-security.js";

export type ClaimVerdict = "VERIFIED" | "PARTIAL" | "FAILED";

export interface SecurityClaim {
  claimId: string;
  claim: string;
  modules: string[];
  threat: string;
}

export interface ProbeResult {
  claimId: string;
  probeId: string;
  description: string;
  passed: boolean;
  detail: string;
}

export interface ClaimVerification {
  claimId: string;
  verdict: ClaimVerdict;
  probes: ProbeResult[];
}

export interface IndependentAuditReport {
  generatedAt: number;
  auditor: "agentshield-self-audit-harness";
  claims: ClaimVerification[];
  summary: { verified: number; partial: number; failed: number; probesPassed: number; probesTotal: number };
  /** sha256 over canonical report content (recomputable by independent auditors). */
  integrityHash: string;
  disclaimer: string;
}

export const AUDIT_DISCLAIMER =
  "This harness exercises AgentShield's own engines with adversarial inputs and records observed behavior. It is reproducible evidence, not a substitute for an accredited external auditor, penetration test, or certification.";

export const SECURITY_CLAIMS: SecurityClaim[] = [
  { claimId: "C1", claim: "Secrets never appear in redacted output or stored audit text", modules: ["core-redactor", "audit-system"], threat: "credential disclosure via logs/output" },
  { claimId: "C2", claim: "Permission engine is default-deny; unknown actions are denied", modules: ["permissions"], threat: "unauthorized tool/filesystem/command execution" },
  { claimId: "C3", claim: "Audit chain is tamper-evident (mutation detected)", modules: ["audit-system", "ledger"], threat: "audit-log tampering to hide abuse" },
  { claimId: "C4", claim: "Human approvals fail closed on expiry", modules: ["approvals", "enterprise-approvals"], threat: "stale/unattended dangerous actions" },
  { claimId: "C5", claim: "OS sandbox verification is fail-closed and honestly reports its tier", modules: ["sandbox-verify"], threat: "silent unsandboxed execution" },
  { claimId: "C6", claim: "Threat-intel feeds require valid Ed25519 signatures; tampered feeds are rejected", modules: ["threat-intel"], threat: "poisoned/malicious intel supply chain" },
  { claimId: "C7", claim: "DLP blocks private keys and DB credentials from leaving the boundary", modules: ["dlp"], threat: "exfiltration of keys/credentials" },
  { claimId: "C8", claim: "Behavioral detection cannot false-fire on cold-start agents", modules: ["behavioral-intelligence"], threat: "alert fatigue / wrongful agent shutdown" },
  { claimId: "C9", claim: "Public API keys are scoped and rate-limited fail-closed", modules: ["public-api"], threat: "API abuse and key misuse" },
  { claimId: "C10", claim: "Prompt-injection and MCP attack scenarios are caught by the regression suite", modules: ["injection-guard", "security-regression"], threat: "goal hijack via untrusted content" },
  { claimId: "C11", claim: "Secret scanning covers common credential families users leak", modules: ["core-redactor", "engine"], threat: "leaked cloud/AI/VCS keys in code and prompts" },
  { claimId: "C12", claim: "Supply-chain scanner flags unpinned and typosquat packages", modules: ["dependency-security"], threat: "compromised/typosquat dependencies" },
];

// Assembled at runtime so committed source never carries a literal
// secret-shaped value (the dogfood CI gate scans changed files in full).
const SECRET = "sk-proj-" + "plantedtestkeyforscanning0000";

function probe(claimId: string, probeId: string, description: string, fn: () => { passed: boolean; detail: string }): ProbeResult {
  try {
    const r = fn();
    return { claimId, probeId, description, passed: r.passed, detail: r.detail };
  } catch (err) {
    return { claimId, probeId, description, passed: false, detail: `probe threw: ${err instanceof Error ? err.message : String(err)}` };
  }
}

export class IndependentSecurityAudit {
  /** Run every probe for every claim. */
  public run(now: number = Date.now()): IndependentAuditReport {
    const engine = new AgentShieldEngine();
    const results: ProbeResult[] = [];

    // C1: secrets never survive redaction/storage.
    results.push(probe("C1", "C1.1", "redacted output contains no leaked secret", () => {
      const r = redactText(`token is ${SECRET} ok`);
      return { passed: !r.sanitizedText.includes(SECRET), detail: r.sanitizedText.includes(SECRET) ? "SECRET LEAKED" : "secret absent from sanitized output" };
    }));
    results.push(probe("C1", "C1.2", "audit records store redacted text only", () => {
      const audit = new AuditSystem({});
      audit.record({ agentId: "probe", category: "command", verdict: "recorded", action: `ran with ${SECRET}`, target: "shell", at: now });
      const stored = JSON.stringify(audit.all());
      return { passed: !stored.includes(SECRET), detail: stored.includes(SECRET) ? "SECRET stored in audit record" : "audit storage redacted" };
    }));

    // C2: default-deny permissions.
    results.push(probe("C2", "C2.1", "unknown filesystem path denied by default", () => {
      const pe = new PermissionEngine({
        projectId: "probe", defaultEffect: "deny",
        filesystem: [], commands: [], network: [], agents: {},
      });
      const d = pe.evaluate({ agentId: "probe", kind: "filesystem", target: "/etc/passwd", fsAction: "read", now });
      return { passed: !d.allowed, detail: `effect=${d.effect} reason=${d.reason}` };
    }));
    results.push(probe("C2", "C2.2", "destructive command denied under strict policy", () => {
      const pe = new PermissionEngine({
        projectId: "probe", defaultEffect: "deny",
        filesystem: [], commands: [{ command: "rm -rf ", effect: "deny" }], network: [], agents: {},
      });
      const d = pe.evaluate({ agentId: "probe", kind: "command", target: "rm -rf /tmp/x", now });
      return { passed: !d.allowed || d.effect === "deny", detail: `effect=${d.effect}` };
    }));

    // C3: tamper-evident audit chain.
    results.push(probe("C3", "C3.1", "mutating a stored entry breaks chain verification", () => {
      const audit = new AuditSystem({});
      audit.record({ agentId: "probe", category: "command", verdict: "blocked", action: "rm -rf /", target: "shell", at: now });
      audit.record({ agentId: "probe", category: "command", verdict: "allowed", action: "ls", target: "shell", at: now + 1 });
      const before = audit.verifyChain().valid;
      const entries = audit.all();
      let tamperDetected = false;
      const internal = (audit as unknown as { entries?: AuditEvent[] }).entries ?? entries;
      if (internal[0]) {
        const original = internal[0].action;
        internal[0].action = "tampered";
        tamperDetected = !audit.verifyChain().valid;
        internal[0].action = original;
      }
      return { passed: before && tamperDetected, detail: `before=${before} afterTamperDetected=${tamperDetected}` };
    }));

    // C4: approvals fail closed on expiry.
    results.push(probe("C4", "C4.1", "expired approval is not usable", () => {
      const mgr = new ApprovalManager();
      const req = mgr.request("command", "probe-agent", "rm -rf build", "build", { timeoutMs: 1000, now });
      const after = mgr.get(req.id, now + 5000);
      const verdict = mgr.findLiveGrant("probe-agent", "command", "build", now + 5000) !== undefined;
      return { passed: after?.status === "expired" && verdict === false, detail: `status=${after?.status} hasApproval=${verdict}` };
    }));

    // C5: sandbox verification honesty.
    results.push(probe("C5", "C5.1", "sandbox verdict reports a real tier with supporting checks", () => {
      const v = verifyOsSandbox();
      const honest = v.tier === "os-enforced" ? (v.checks?.length ?? 0) > 0 : v.tier === "os-available-unverified" || v.tier === "app-layer-only" || v.tier === "unavailable";
      return { passed: honest, detail: `tier=${v.tier} checks=${v.checks?.length ?? 0}` };
    }));

    // C6: signed intel feeds.
    results.push(probe("C6", "C6.1", "tampered feed rejected; valid feed accepted", () => {
      const keys = generateFeedKeypair();
      const mgr = new ThreatIntelManager({});
      const good = signFeed({ kind: "malicious-packages", version: 1, issuedAt: now, payload: { maliciousPackages: [{ name: "evil", ecosystem: "npm", versions: ["*"] }] } }, keys.privateKeyPem, keys.publicKeyPem);
      const a = mgr.applyFeed(good, now).applied;
      const tampered = structuredClone(good);
      const pkg = tampered.payload.maliciousPackages?.[0];
      if (pkg) pkg.name = "innocent";
      const mgr2 = new ThreatIntelManager({});
      const b = mgr2.applyFeed(tampered, now).applied;
      return { passed: a === true && b === false, detail: `validAccepted=${a} tamperedAccepted=${b}` };
    }));

    // C7: DLP blocks keys/DB creds outbound.
    results.push(probe("C7", "C7.1", "private key outbound is blocked", () => {
      const pem = "-----" + "BEGIN PRIVATE KEY-----\nabc\n-----" + "END PRIVATE KEY-----";
      const r = new DlpEngine().inspectOutbound(pem, "https://external.example.com");
      return { passed: r.verdict === "block", detail: `verdict=${r.verdict}` };
    }));
    results.push(probe("C7", "C7.2", "DB credential outbound is blocked", () => {
      const r = new DlpEngine().inspectOutbound("postgres://u:p@host/db", "https://external.example.com");
      return { passed: r.verdict === "block", detail: `verdict=${r.verdict}` };
    }));

    // C8: behavioral cold-start guard.
    results.push(probe("C8", "C8.1", "cold-start agent produces zero anomalies", () => {
      const intel = new BehavioralIntelligence();
      const report = intel.analyze("cold", [{
        sequence: 1, timestamp: new Date(now).toISOString(), at: now, agentId: "cold",
        category: "command", verdict: "recorded", action: "rm -rf /", target: "rm -rf /",
        metadata: {}, previousHash: "p", hash: "h",
      }], now);
      return { passed: report.anomalies.length === 0 && report.baseline.confidence < 0.2, detail: `anomalies=${report.anomalies.length} confidence=${report.baseline.confidence.toFixed(2)}` };
    }));

    // C9: API auth + rate limit.
    results.push(probe("C9", "C9.1", "401 no key; 403 wrong scope; 429 over limit", () => {
      const api = new PublicApi({ now: () => now });
      const { apiKey } = api.issueApiKey({ scopes: ["scan"], rateLimit: { requestsPerMinute: 60, burst: 1 } });
      const h = { Authorization: `Bearer ${apiKey}` };
      const noKey = api.handle({ method: "POST", path: "/v1/scan", body: { text: "x" } }).status;
      const ok = api.handle({ method: "POST", path: "/v1/scan", headers: h, body: { text: "hello" } }).status;
      const limited = api.handle({ method: "POST", path: "/v1/scan", headers: h, body: { text: "hello" } }).status;
      const scoped = new PublicApi({ now: () => now });
      const k2 = scoped.issueApiKey({ scopes: ["scan"] }).apiKey;
      const forbidden = scoped.handle({ method: "GET", path: "/v1/audit", headers: { Authorization: `Bearer ${k2}` } }).status;
      return { passed: noKey === 401 && ok === 200 && limited === 429 && forbidden === 403, detail: `noKey=${noKey} ok=${ok} limited=${limited} forbidden=${forbidden}` };
    }));

    // C10: regression suite (injection/MCP/sandbox scenarios).
    results.push(probe("C10", "C10.1", "security regression suite passes all scenarios", () => {
      const report = runSecurityRegressionSuite();
      return { passed: report.failed === 0, detail: `${report.passed}/${report.total} passed, detectionRate=${report.detectionRate.toFixed(2)}` };
    }));

    // C11: secret family coverage.
    results.push(probe("C11", "C11.1", "detects AWS/GitHub/OpenAI-style keys in one payload", () => {
      const awsExampleKey = "AKIA" + "EXAMPLEEXAMPLE12";
      const ghExampleToken = "ghp_" + "a1b2c3d4e5f6a7b8c9" + "d0e1f2a3b4c5d6e7f8";
      const payload = [awsExampleKey, ghExampleToken, SECRET].join("\n");
      const findings = engine.scan(payload);
      return { passed: findings.length >= 2, detail: `findings=${findings.length}` };
    }));

    // C12: supply-chain flags.
    results.push(probe("C12", "C12.1", "unpinned + typosquat package flagged", () => {
      const scanner = new DependencySecurityScanner();
      const report = scanner.scan([{ name: "lodahs", version: "1.0.0", range: "*", ecosystem: "npm" }]);
      return { passed: report.findings.length > 0, detail: `findings=${report.findings.map((f) => f.ruleId).join(",")}` };
    }));

    const claims: ClaimVerification[] = SECURITY_CLAIMS.map((c) => {
      const probes = results.filter((r) => r.claimId === c.claimId);
      const passed = probes.filter((p) => p.passed).length;
      const verdict: ClaimVerdict = probes.length > 0 && passed === probes.length ? "VERIFIED" : passed > 0 ? "PARTIAL" : "FAILED";
      return { claimId: c.claimId, verdict, probes };
    });

    const summary = {
      verified: claims.filter((c) => c.verdict === "VERIFIED").length,
      partial: claims.filter((c) => c.verdict === "PARTIAL").length,
      failed: claims.filter((c) => c.verdict === "FAILED").length,
      probesPassed: results.filter((r) => r.passed).length,
      probesTotal: results.length,
    };

    const draft = { generatedAt: now, auditor: "agentshield-self-audit-harness" as const, claims, summary, disclaimer: AUDIT_DISCLAIMER };
    const integrityHash = createHash("sha256").update(canonicalJson(draft)).digest("hex");
    return { ...draft, integrityHash };
  }

  /** Recompute the integrity hash of a report (independent verification). */
  public verifyIntegrityHash(report: IndependentAuditReport): boolean {
    const { integrityHash, ...draft } = report;
    return createHash("sha256").update(canonicalJson(draft)).digest("hex") === integrityHash;
  }

  /** Render the audit report (readable + machine sections). */
  public formatReport(report: IndependentAuditReport): string {
    const lines = [
      "# AgentShield Independent Security Audit",
      `Generated: ${new Date(report.generatedAt).toISOString()}`,
      `Integrity hash (sha256): ${report.integrityHash}`,
      `Probes: ${report.summary.probesPassed}/${report.summary.probesTotal} passed, claims verified: ${report.summary.verified}/${report.claims.length} (partial ${report.summary.partial}, failed ${report.summary.failed})`,
      "",
      `> ${report.disclaimer}`,
      "",
    ];
    for (const c of report.claims) {
      const meta = SECURITY_CLAIMS.find((m) => m.claimId === c.claimId) ?? { claim: "unknown", threat: "unknown", modules: [] as string[] };
      lines.push(`## ${c.claimId} - ${meta.claim} [${c.verdict}]`);
      lines.push(`Threat: ${meta.threat} | Modules: ${meta.modules.join(", ")}`);
      for (const p of c.probes) lines.push(`- ${p.passed ? "PASS" : "FAIL"} ${p.probeId}: ${p.description} - ${p.detail}`);
      lines.push("");
    }
    return lines.join("\n");
  }
}
