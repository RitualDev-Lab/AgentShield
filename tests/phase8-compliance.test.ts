import assert from "node:assert";
import { describe, it } from "node:test";
import {
  AgentIdentityRegistry,
  AgentSessionRegistry,
  ApprovalManager,
  AuditSystem,
  ComplianceReporter,
  EnterpriseApprovalManager,
  EnterpriseDashboard,
  EnterpriseOrgManager,
  EnterpriseGovernance,
  IncidentResponder,
  JitCredentialStore,
  PolicyManager,
  RiskEngine,
  ThreatDetector,
  ALL_FRAMEWORK_MAPPINGS,
  COMPLIANCE_DISCLAIMER,
  frameworkSummary,
  renderPolicyDocumentation,
} from "../src/index.js";

function setup() {
  const orgs = new EnterpriseOrgManager();
  const org = orgs.createOrganization("Acme Corp", {}, 1000);
  const team = orgs.createTeam(org.orgId, "platform", {}, 1000) as NonNullable<ReturnType<typeof orgs.createTeam>>;
  const inv = (email: string, roles: Array<"admin" | "security_auditor" | "developer">) =>
    orgs.acceptInvitation((orgs.inviteMember(org.orgId, email, "system", { roles, teamIds: [team.teamId], now: 1000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>).token, email.split("@")[0], 2000) as NonNullable<ReturnType<typeof orgs.acceptInvitation>>;
  const admin = inv("admin@acme.example", ["admin"]);
  const dev = inv("dev@acme.example", ["developer"]);
  const auditor = inv("auditor@acme.example", ["security_auditor"]);

  const identities = new AgentIdentityRegistry();
  const audit = new AuditSystem({});
  const detector = new ThreatDetector({});
  const risk = new RiskEngine({});
  const credentials = new JitCredentialStore(identities);
  const sessions = new AgentSessionRegistry(identities, credentials);
  const incidents = new IncidentResponder({ identities, sessions, credentials, audit });
  const baseApprovals = new ApprovalManager();
  const approvals = new EnterpriseApprovalManager(orgs, baseApprovals);
  const policies = new PolicyManager();
  const dashboard = new EnterpriseDashboard({ orgs, identities, audit, detector, risk, incidents, approvals, policies });
  const reporter = new ComplianceReporter({ orgs, dashboard, audit, risk, detector, policies, incidents });
  const governance = new EnterpriseGovernance(orgs, policies, approvals, identities);
  return { orgs, org, team, admin, dev, auditor, identities, audit, detector, risk, incidents, approvals, baseApprovals, policies, dashboard, reporter, governance };
}

describe("Phase 8.32 Compliance Mapping", () => {
  it("covers all six frameworks with honest statuses (implemented/partial/not-implemented)", () => {
    const summaries = frameworkSummary();
    assert.strictEqual(summaries.length, 6);
    const agentic = summaries.find((s) => s.framework === "owasp-agentic") as NonNullable<ReturnType<typeof summaries.find>>;
    assert.strictEqual(agentic.total, 15);
    assert.ok(agentic.implemented > 5);
    const llm = summaries.find((s) => s.framework === "owasp-llm") as NonNullable<ReturnType<typeof summaries.find>>;
    // LLM08 (vector) and LLM09 (misinformation) are honestly not-implemented.
    assert.strictEqual(llm.notImplemented, 2);
    for (const fw of ["nist-ai-rmf", "nist-csf", "soc2", "iso27001"] as const) {
      const s = summaries.find((x) => x.framework === fw) as NonNullable<ReturnType<typeof summaries.find>>;
      assert.ok(s.total > 0, fw);
      assert.ok(s.coveragePercent >= 50, `${fw} coverage ${s.coveragePercent}`);
    }
    // Every mapping names modules+evidence unless honestly not-implemented.
    for (const m of ALL_FRAMEWORK_MAPPINGS) {
      if (m.status !== "not-implemented") {
        assert.ok(m.modules.length > 0, `${m.framework}/${m.id} missing modules`);
        assert.ok(m.evidence.length > 0, `${m.framework}/${m.id} missing evidence`);
      }
    }
  });

  it("policy documentation renders the register with disclaimer + customer responsibilities", () => {
    const doc = renderPolicyDocumentation("owasp-agentic");
    assert.match(doc, /Agent Goal Hijack/);
    assert.match(doc, /do not make an organization compliant/);
    assert.match(doc, /Coverage summary/);
    assert.ok(doc.includes(COMPLIANCE_DISCLAIMER.slice(0, 40)));
  });
});

describe("Phase 8.33 Compliance Reporting", () => {
  it("organization/agent/policy/access/incident reports render with disclaimer", () => {
    const s = setup();
    const agent = s.identities.register({ name: "bot", ownerId: "admin@acme.example", active: true, now: 3000 });
    s.policies.createPolicy("baseline", { kind: "organization", scopeId: s.org.orgId, orgId: s.org.orgId }, { settings: { mode: "strict" } }, s.admin.memberId);

    const orgReport = s.reporter.organizationReport(s.org.orgId, 5000);
    assert.match(orgReport, /Organization Security Report/);
    assert.match(orgReport, /do not make an organization compliant/);
    assert.match(orgReport, /owasp-agentic/);

    assert.match(s.reporter.agentReport(5000), /Agent Security Report/);
    assert.match(s.reporter.policyComplianceReport(s.org.orgId, [], 5000), /Policy Compliance Report/);
    assert.match(s.reporter.accessControlReport(s.org.orgId, 5000), /admin@acme\.example/);
    assert.match(s.reporter.incidentReport(5000), /Incident Report/);
    void agent;
  });

  it("evidence bundle: collecte + verify; tampered artifact fails verification", () => {
    const s = setup();
    s.identities.register({ name: "bot", ownerId: "admin@acme.example", active: true, now: 3000 });
    const bundle = s.reporter.collectEvidence(s.org.orgId, { now: 5000 });
    assert.strictEqual(bundle.disclaimer, COMPLIANCE_DISCLAIMER);
    assert.ok(Object.keys(bundle.hashes).length >= 5);
    const ok = s.reporter.verifyEvidenceBundle(bundle);
    assert.strictEqual(ok.valid, true);

    // Tamper an artifact -> verification must fail closed.
    const tampered = structuredClone(bundle) as typeof bundle;
    const orgArtifact = tampered.artifacts.organization as { organization?: { score: number } };
    (orgArtifact.organization as { score: number }).score = 999;
    const bad = s.reporter.verifyEvidenceBundle(tampered);
    assert.strictEqual(bad.valid, false);
    assert.ok(bad.failures.some((f) => f.includes("organization")));
  });

  it("historical comparison reports deltas with narrative", () => {
    const s = setup();
    const cmp = s.reporter.compareSnapshots(
      { score: 60, criticalAlerts: 3, openIncidents: 2, blockedActions24h: 10, at: 1000 },
      { score: 82, criticalAlerts: 0, openIncidents: 0, blockedActions24h: 4, at: 2000 },
    );
    assert.strictEqual(cmp.scoreDelta, 22);
    assert.strictEqual(cmp.criticalDelta, -3);
    assert.match(cmp.narrative, /Score \+22/);
  });
});

describe("Phase 8.34 Enterprise Governance", () => {
  it("policy ownership: assign, unowned detection (fail-closed review)", () => {
    const s = setup();
    const policy = s.policies.createPolicy("baseline", { kind: "organization", scopeId: s.org.orgId, orgId: s.org.orgId }, { settings: {} }, s.admin.memberId) as NonNullable<ReturnType<typeof s.policies.createPolicy>>;
    assert.deepStrictEqual(s.governance.unownedPolicies(s.org.orgId), [policy.policyId]);
    assert.strictEqual(s.governance.assignPolicyOwner(policy.policyId, s.dev.memberId, s.admin.memberId, 4000), true);
    assert.deepStrictEqual(s.governance.unownedPolicies(s.org.orgId), []);
    // Revoking the owner makes the policy unowned again.
    s.orgs.revokeMember(s.dev.memberId, s.admin.memberId, "left", 5000);
    assert.deepStrictEqual(s.governance.unownedPolicies(s.org.orgId), [policy.policyId]);
    assert.ok(s.governance.adminLog(s.org.orgId).some((e) => e.event === "policy-owner-assigned"));
  });

  it("approval governance: quorum validation + decision stats", () => {
    const s = setup();
    assert.strictEqual(s.governance.setApprovalQuorum(s.team.teamId, 0, s.admin.memberId, s.org.orgId), false);
    assert.strictEqual(s.governance.setApprovalQuorum(s.team.teamId, 2, s.admin.memberId, s.org.orgId, 4000), true);

    const req = s.approvals.requestApproval("command", "deploy", "make deploy", { orgId: s.org.orgId, teamId: s.team.teamId, requesterMemberId: s.dev.memberId, now: 5000 });
    s.approvals.approve(req.approvalId, s.admin.memberId, 6000);
    s.approvals.approve(req.approvalId, s.auditor.memberId, 7000);
    const stats = s.governance.approvalStats(s.org.orgId);
    assert.strictEqual(stats.total, 1);
    assert.strictEqual(stats.approved, 1);
    assert.strictEqual(stats.medianDecisionMs, 2000);
  });

  it("access review campaign: certify keeps access; revoke cuts it immediately; overdue flags", () => {
    const s = setup();
    const campaign = s.governance.startAccessReview(s.org.orgId, s.admin.memberId, 1, 10_000) as NonNullable<ReturnType<typeof s.governance.startAccessReview>>;
    assert.ok(campaign);
    assert.strictEqual(s.governance.decideAccessReview(campaign.campaignId, s.dev.memberId, false, s.admin.memberId, 11_000), true);
    // Revocation is immediate and fail-closed.
    assert.strictEqual(s.orgs.can(s.dev.memberId, "approvals:request", 11_500), false);
    assert.strictEqual(s.governance.decideAccessReview(campaign.campaignId, s.auditor.memberId, true, s.admin.memberId, 12_000), true);

    // The admin is also a campaign member and never self-certifies, so
    // past the deadline the campaign is overdue with the admin pending.
    const overdue = s.governance.pendingAccessReviews(campaign.campaignId, 10_000 + 2 * 24 * 3600_000);
    assert.strictEqual(overdue.overdue, true);
    assert.ok(overdue.pending.includes(s.admin.memberId));
    const findings = s.governance.sweepFindings(s.org.orgId, campaign.campaignId, 10_000 + 2 * 24 * 3600_000);
    assert.ok(findings.some((f) => f.kind === "uncertified-access" && f.subject === s.admin.memberId));
  });

  it("permission review flags unused permissions", () => {
    const s = setup();
    const findings = s.governance.reviewPermissions(s.org.orgId, new Set(["policy:read"]), s.admin.memberId, 4000);
    assert.ok(findings.some((f) => f.kind === "unused-permission" && f.detail.includes("policy:deploy")));
    assert.ok(s.governance.adminLog(s.org.orgId).some((e) => e.event === "permission-review-completed"));
  });

  it("risk acceptance + exceptions: live grants authorize, expired/revoked do not", () => {
    const s = setup();
    const acc = s.governance.acceptRisk(s.org.orgId, "ctrl-CC6.1", "compensating control in place", s.admin.memberId, 1, 10_000) as NonNullable<ReturnType<typeof s.governance.acceptRisk>>;
    assert.ok(acc);
    assert.strictEqual(s.governance.hasActiveRiskAcceptance(s.org.orgId, "ctrl-CC6.1", 11_000), true);
    assert.strictEqual(s.governance.hasActiveRiskAcceptance(s.org.orgId, "ctrl-CC6.1", 10_000 + 2 * 24 * 3600_000), false);

    const ex = s.governance.grantException(s.org.orgId, "policy-egress", s.admin.memberId, "vendor migration window", 30, 10_000) as NonNullable<ReturnType<typeof s.governance.grantException>>;
    assert.ok(ex);
    assert.strictEqual(s.governance.hasActiveException(s.org.orgId, "policy-egress", 20_000), true);
    assert.strictEqual(s.governance.revokeException(ex.exceptionId, s.admin.memberId, 21_000), true);
    assert.strictEqual(s.governance.hasActiveException(s.org.orgId, "policy-egress", 22_000), false);

    const findings = s.governance.sweepFindings(s.org.orgId, undefined, 10_000 + 2 * 24 * 3600_000);
    assert.ok(findings.some((f) => f.kind === "expired-risk-acceptance" && f.subject === "ctrl-CC6.1"));
    assert.ok(s.governance.adminLog(s.org.orgId).some((e) => e.event === "risk-accepted"));
    assert.ok(s.governance.adminLog(s.org.orgId).some((e) => e.event === "exception-granted"));
  });

  it("orphaned agents: active agent with departed owner is flagged", () => {
    const s = setup();
    const agent = s.identities.register({ name: "orphan-bot", ownerId: "dev@acme.example", active: true, now: 3000 });
    assert.deepStrictEqual(s.governance.orphanedAgents(s.org.orgId), []);
    s.orgs.revokeMember(s.dev.memberId, s.admin.memberId, "left company", 4000);
    assert.deepStrictEqual(s.governance.orphanedAgents(s.org.orgId), [agent.agentId]);
    s.governance.recordAgentLifecycle(agent.agentId, s.org.orgId, s.admin.memberId, "suspend", "owner departed", 5000);
    assert.ok(s.governance.adminLog(s.org.orgId).some((e) => e.event === "agent-lifecycle"));
  });
});
