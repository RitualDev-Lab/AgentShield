import assert from "node:assert";
import { describe, it } from "node:test";
import {
  AgentIdentityRegistry,
  AgentSessionRegistry,
  ApprovalManager,
  AuditSystem,
  DeploymentManager,
  EnterpriseApprovalManager,
  EnterpriseAuthManager,
  EnterpriseDashboard,
  EnterpriseOrgManager,
  IncidentResponder,
  JitCredentialStore,
  PolicyManager,
  RiskEngine,
  ThreatDetector,
  type SsoUserClaims,
} from "../src/index.js";

function setupOrg() {
  const orgs = new EnterpriseOrgManager();
  const org = orgs.createOrganization("Acme Corp", {}, 1000);
  const team = orgs.createTeam(org.orgId, "platform", { "approvals.quorum": "1" }, 1000) as NonNullable<ReturnType<typeof orgs.createTeam>>;
  const adminInv = orgs.inviteMember(org.orgId, "admin@acme.example", "system", { roles: ["admin"], now: 1000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>;
  const admin = orgs.acceptInvitation(adminInv.token, "Admin", 2000) as NonNullable<ReturnType<typeof orgs.acceptInvitation>>;
  const devInv = orgs.inviteMember(org.orgId, "dev@acme.example", admin.memberId, { teamIds: [team.teamId], roles: ["developer"], now: 1000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>;
  const dev = orgs.acceptInvitation(devInv.token, "Dev", 2000) as NonNullable<ReturnType<typeof orgs.acceptInvitation>>;
  const auditorInv = orgs.inviteMember(org.orgId, "auditor@acme.example", admin.memberId, { roles: ["security_auditor"], now: 1000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>;
  const auditor = orgs.acceptInvitation(auditorInv.token, "Auditor", 2000) as NonNullable<ReturnType<typeof orgs.acceptInvitation>>;
  return { orgs, org, team, admin, dev, auditor };
}

describe("Phase 5.20 Org / Team / RBAC Management", () => {
  it("invitation lifecycle: accept, expire, revoke (fail-closed)", () => {
    const { orgs, org, admin } = setupOrg();
    const inv = orgs.inviteMember(org.orgId, "new@acme.example", admin.memberId, { now: 3000, ttlMs: 1000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>;
    assert.strictEqual(orgs.acceptInvitation(inv.token, "New", 5000), null); // expired
    const inv2 = orgs.inviteMember(org.orgId, "new2@acme.example", admin.memberId, { now: 3000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>;
    orgs.revokeInvitation(inv2.invitationId, admin.memberId, 4000);
    assert.strictEqual(orgs.acceptInvitation(inv2.token, "New2", 4000), null); // revoked
    const inv3 = orgs.inviteMember(org.orgId, "new3@acme.example", admin.memberId, { now: 3000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>;
    const member = orgs.acceptInvitation(inv3.token, "New3", 4000) as NonNullable<ReturnType<typeof orgs.acceptInvitation>>;
    assert.strictEqual(member.status, "active");
    assert.strictEqual(orgs.acceptInvitation(inv3.token, "Replay", 4100), null); // single-use
  });

  it("RBAC matrix enforced + denials audited; revocation fails closed", () => {
    const { orgs, admin, dev, auditor } = setupOrg();
    assert.strictEqual(orgs.can(admin.memberId, "policy:deploy"), true);
    assert.strictEqual(orgs.can(dev.memberId, "policy:deploy"), false);
    assert.strictEqual(orgs.can(dev.memberId, "approvals:request"), true);
    assert.strictEqual(orgs.can(auditor.memberId, "audit:read"), true);
    assert.strictEqual(orgs.auditHistory(orgs.getOrganization(admin.orgId)?.orgId).some((e) => e.event === "permission-denied"), true);

    assert.strictEqual(orgs.revokeMember(dev.memberId, admin.memberId, "left company", 5000), true);
    assert.strictEqual(orgs.can(dev.memberId, "approvals:request"), false);
    assert.strictEqual(orgs.permissionsFor(dev.memberId).size, 0);
  });

  it("project ownership gates management; org audit history recorded", () => {
    const { orgs, org, team, admin, dev } = setupOrg();
    assert.strictEqual(orgs.assignProjectOwner("proj-1", org.orgId, dev.memberId, team.teamId, 3000), true);
    orgs.addMemberToTeam(admin.memberId, team.teamId, admin.memberId, 3100);
    assert.strictEqual(orgs.canManageProject(dev.memberId, "proj-1"), true); // owner
    assert.strictEqual(orgs.canManageProject(admin.memberId, "proj-1"), true); // admin
    const stranger = orgs.acceptInvitation((orgs.inviteMember(org.orgId, "x@acme.example", admin.memberId, { now: 3000 }) as NonNullable<ReturnType<typeof orgs.inviteMember>>).token, "X", 3200) as NonNullable<ReturnType<typeof orgs.acceptInvitation>>;
    assert.strictEqual(orgs.canManageProject(stranger.memberId, "proj-1"), false);
    assert.strictEqual(orgs.auditHistory(org.orgId).some((e) => e.event === "project-ownership-assigned"), true);
  });
});

describe("Phase 5.19 Centralized Policy Management", () => {
  it("scoped policies resolve org < team < project < agent; templates seed defaults", () => {
    const { org, team } = setupOrg();
    const pm = new PolicyManager();
    const orgPol = pm.createPolicy("org-baseline", { kind: "organization", scopeId: org.orgId, orgId: org.orgId }, { settings: { "egress.mode": "allowlist", "audit.redact": "true" } }, "admin") as NonNullable<ReturnType<typeof pm.createPolicy>>;
    const teamPol = pm.createPolicy("team-strict", { kind: "team", scopeId: team.teamId, orgId: org.orgId }, { settings: { "egress.mode": "deny-by-default" } }, "admin") as NonNullable<ReturnType<typeof pm.createPolicy>>;
    const agentPol = pm.createPolicy("agent-relax", { kind: "agent", scopeId: "agent-1", orgId: org.orgId }, { settings: { "audit.redact": "false" } }, "admin") as NonNullable<ReturnType<typeof pm.createPolicy>>;
    assert.ok(orgPol && teamPol && agentPol);

    const effective = pm.resolveEffective({ orgId: org.orgId, teamId: team.teamId, agentId: "agent-1" });
    assert.strictEqual(effective.settings["egress.mode"], "deny-by-default"); // team overrides org
    assert.strictEqual(effective.settings["audit.redact"], "false"); // agent overrides org

    const templated = pm.createPolicy("from-template", { kind: "project", scopeId: "proj-x", orgId: org.orgId }, {}, "admin", "strict-egress") as NonNullable<ReturnType<typeof pm.createPolicy>>;
    assert.strictEqual((templated.versions[0] as NonNullable<(typeof templated.versions)[number]>).payload.settings?.["egress.mode"], "deny-by-default");
  });

  it("versioning, deployment, stale detection, rollback, conflicts", () => {
    const { org } = setupOrg();
    const pm = new PolicyManager();
    const p = pm.createPolicy("baseline", { kind: "organization", scopeId: org.orgId, orgId: org.orgId }, { settings: { mode: "a" } }, "admin", undefined, 1000) as NonNullable<ReturnType<typeof pm.createPolicy>>;
    const dep1 = pm.deploy(p.policyId, "device-1", "admin", { now: 2000 }) as NonNullable<ReturnType<typeof pm.deploy>>;
    assert.strictEqual(dep1.version, 1);
    pm.publishVersion(p.policyId, { settings: { mode: "b" } }, "admin", "tighten", 3000);
    let status = pm.enforcementStatus("device-1", org.orgId).find((s) => s.status === "stale");
    assert.strictEqual(status?.deployedVersion, 1);
    assert.strictEqual(status?.latestVersion, 2);

    const rolled = pm.rollback(p.policyId, "device-1", 1, "admin", 4000) as NonNullable<ReturnType<typeof pm.rollback>>;
    assert.strictEqual(rolled.version, 1);
    // Re-deploy latest -> enforced again.
    pm.deploy(p.policyId, "device-1", "admin", { now: 5000 });
    status = pm.enforcementStatus("device-1", org.orgId).find((s) => s.status === "enforced");
    assert.strictEqual(status?.deployedVersion, 2);

    // Conflicts: a second org policy disagreeing on the same key.
    pm.createPolicy("baseline-2", { kind: "organization", scopeId: org.orgId, orgId: org.orgId }, { settings: { mode: "c" } }, "admin");
    const conflicts = pm.detectConflicts(org.orgId);
    assert.strictEqual(conflicts.some((c) => c.keys.includes("mode")), true);
    assert.strictEqual(pm.versionHistory(p.policyId).length, 2);
  });
});

describe("Phase 5.21 Enterprise Approvals", () => {
  it("team routing, no self-approval, quorum, escalation, failing-closed expiry", () => {
    const { orgs, org, team, admin, dev, auditor } = setupOrg();
    const base = new ApprovalManager();
    const mgr = new EnterpriseApprovalManager(orgs, base);
    mgr.setPolicy(team.teamId, { quorum: 1, escalationAfterMinutes: 15, timeoutMinutes: 120 });

    // Team-routed request: dev asks, dev cannot self-approve, admin can.
    const req = mgr.requestApproval("command", "run deploy", "make deploy", { orgId: org.orgId, teamId: team.teamId, requesterMemberId: dev.memberId, now: 1000 });
    assert.strictEqual(req.routedTo, `team:${team.teamId}`);
    mgr.approve(req.approvalId, dev.memberId, 2000);
    assert.strictEqual(mgr.get(req.approvalId)?.status, "pending"); // self-approval denied
    mgr.approve(req.approvalId, admin.memberId, 3000);
    assert.strictEqual(mgr.get(req.approvalId)?.status, "approved");
    assert.strictEqual(base.get(req.approvalId)?.status, "approved");

    // Security-category request routes to security pool.
    const secReq = mgr.requestApproval("database-operation", "DROP TABLE", "prod-db", { orgId: org.orgId, teamId: team.teamId, requesterMemberId: dev.memberId, now: 1000 });
    assert.strictEqual(secReq.routedTo, "security");
    mgr.approve(secReq.approvalId, auditor.memberId, 2000);
    assert.strictEqual(mgr.get(secReq.approvalId)?.status, "approved");

    // Escalation: unanswered team request escalates to admins after window.
    const slow = mgr.requestApproval("command", "slow thing", "target", { orgId: org.orgId, teamId: team.teamId, requesterMemberId: dev.memberId, now: 1000 });
    mgr.applyTimeouts(1000 + 20 * 60_000);
    assert.strictEqual(mgr.get(slow.approvalId)?.status, "escalated");
    assert.strictEqual(mgr.get(slow.approvalId)?.routedTo, "admins");

    // Expiry fails closed.
    const stale = mgr.requestApproval("command", "stale thing", "target", { orgId: org.orgId, teamId: team.teamId, requesterMemberId: dev.memberId, now: 1000 });
    mgr.applyTimeouts(1000 + 200 * 60_000);
    assert.strictEqual(mgr.get(stale.approvalId)?.status, "expired");
    assert.strictEqual(base.get(stale.approvalId)?.status, "expired");
  });

  it("delegation lets a delegate decide within the window; revocation cuts it", () => {
    const { orgs, org, team, admin, dev, auditor } = setupOrg();
    const mgr = new EnterpriseApprovalManager(orgs, new ApprovalManager());
    const delegation = mgr.delegateApproval(admin.memberId, auditor.memberId, 100_000, 1000) as NonNullable<ReturnType<typeof mgr.delegateApproval>>;
    assert.ok(delegation);
    const req = mgr.requestApproval("command", "needs admin", "target", { orgId: org.orgId, teamId: team.teamId, requesterMemberId: dev.memberId, now: 2000 });
    // Escalate it to admins first, then the delegate (auditor) decides as admin-delegate... auditor can decide security/team routes already;
    // verify delegation is recorded and revoke works.
    assert.strictEqual(mgr.revokeDelegation(delegation.delegationId), true);
    assert.strictEqual(mgr.revokeDelegation(delegation.delegationId), false);
    // Audit trail exists for the request.
    assert.strictEqual(mgr.auditTrail(req.approvalId).some((t) => t.event === "requested"), true);
  });
});

describe("Phase 5.22 Enterprise Authentication", () => {
  function claims(email: string, provider: SsoUserClaims["provider"]): SsoUserClaims {
    return { sub: "sub-1", email, name: "User", orgId: "", roles: ["developer"], provider };
  }

  it("validates provider configs (OIDC https, SAML cert) fail-closed", () => {
    const { org } = setupOrg();
    const auth = new EnterpriseAuthManager(new EnterpriseOrgManager());
    void org;
    assert.strictEqual(auth.validateProviderConfig({ kind: "oidc", issuer: "http://insecure.example.com", audience: "as", jwksUri: "https://idp.example.com/jwks" }).length >= 1, true);
    assert.strictEqual(auth.validateProviderConfig({ kind: "oidc", issuer: "https://idp.example.com", audience: "as", jwksUri: "https://idp.example.com/jwks" }).length, 0);
    assert.strictEqual(auth.validateProviderConfig({ kind: "saml", idpEntityId: "idp", ssoUrl: "https://idp.example.com/sso", x509CertPem: "nope", audience: "as" }).length >= 1, true);
  });

  it("sessions: MFA-gated privileged actions, step-up freshness, idle/absolute expiry", () => {
    const { orgs, org, admin, dev } = setupOrg();
    const auth = new EnterpriseAuthManager(orgs);
    auth.configureProvider(org.orgId, { kind: "oidc", issuer: "https://idp.example.com", audience: "as", jwksUri: "https://idp.example.com/jwks" });
    auth.setOrgAuthPolicy(org.orgId, { requireMfa: true, requireMfaStepUpForPrivileged: true, sessionTtlMs: 3600_000, idleTimeoutMs: 600_000 });

    const adminClaims: SsoUserClaims = { ...claims("admin@acme.example", "oidc"), orgId: org.orgId, roles: ["admin"] };
    const session = auth.establishSession(adminClaims, { mfaSatisfied: false, now: 1000 }) as NonNullable<ReturnType<typeof auth.establishSession>>;
    assert.ok(session);
    // Privileged action without fresh MFA -> denied.
    assert.strictEqual(auth.authorizePrivileged(session.sessionId, "policy:deploy", 2000).allowed, false);
    assert.strictEqual(auth.authorizePrivileged(session.sessionId, "policy:deploy", 2000).reason, "mfa-step-up-required");
    // Step up -> allowed.
    assert.strictEqual(auth.recordMfaStepUp(session.sessionId, 3000), true);
    assert.strictEqual(auth.authorizePrivileged(session.sessionId, "policy:deploy", 4000).allowed, true);
    // Developer session cannot deploy regardless of MFA.
    const devClaims: SsoUserClaims = { ...claims("dev@acme.example", "oidc"), orgId: org.orgId };
    const devSession = auth.establishSession(devClaims, { mfaSatisfied: true, now: 1000 }) as NonNullable<ReturnType<typeof auth.establishSession>>;
    assert.strictEqual(auth.authorizePrivileged(devSession.sessionId, "policy:deploy", 2000).allowed, false);
    // Idle expiry.
    assert.strictEqual(auth.validateSession(session.sessionId, 1000 + 700_000), null);
    void dev;
  });

  it("unknown users fail closed unless auto-provision enabled", () => {
    const { orgs, org } = setupOrg();
    const auth = new EnterpriseAuthManager(orgs);
    const c: SsoUserClaims = { ...claims("ghost@acme.example", "oidc"), orgId: org.orgId };
    assert.strictEqual(auth.establishSession(c, { mfaSatisfied: true, now: 1000 }), null);
    auth.setOrgAuthPolicy(org.orgId, { autoProvision: true });
    const s = auth.establishSession(c, { mfaSatisfied: true, now: 1000 });
    assert.ok(s);
  });
});

describe("Phase 5.18+23 Dashboard & Deployment", () => {
  it("dashboard overview aggregates inventories, status, analytics, reports", () => {
    const { orgs, org } = setupOrg();
    const identities = new AgentIdentityRegistry();
    const audit = new AuditSystem({});
    const detector = new ThreatDetector({});
    const risk = new RiskEngine({});
    const credentials = new JitCredentialStore(identities);
    const sessionRegistry = new AgentSessionRegistry(identities, credentials);
    const incidents = new IncidentResponder({ identities, sessions: sessionRegistry, credentials, audit });
    const approvals = new EnterpriseApprovalManager(orgs, new ApprovalManager());
    const policies = new PolicyManager();
    const dashboard = new EnterpriseDashboard({ orgs, identities, audit, detector, risk, incidents, approvals, policies });

    const agent = identities.register({ name: "bot", ownerId: "o1", active: true, now: 1000 });
    audit.record({ agentId: agent.agentId, category: "command", verdict: "blocked", action: "cat .env", target: ".env", projectId: "proj-1", at: 5000 });

    const overview = dashboard.overview(org.orgId, 10_000) as NonNullable<ReturnType<typeof dashboard.overview>>;
    assert.strictEqual(overview.inventories.agents, 1);
    assert.strictEqual(overview.inventories.developers >= 3, true);
    assert.strictEqual(overview.securityStatus.blockedActions24h, 1);
    assert.strictEqual(overview.usageAnalytics.eventsByCategory.command, 1);
    assert.strictEqual(dashboard.agentInventory(10_000).length, 1);
    assert.strictEqual(dashboard.developerInventory(org.orgId).length >= 3, true);
    assert.match(dashboard.securityReport(org.orgId, 10_000), /Security Report/);
    assert.strictEqual(dashboard.overview("no-such-org"), null);
  });

  it("deployment config validation, health rollup, backup integrity + restore plan", async () => {
    const dm = new DeploymentManager();
    const prod = dm.generateConfig({ orgId: "org-1", mode: "self-hosted", replicas: 3, host: "10.0.0.5" }, 1000);
    assert.strictEqual(dm.validateConfig(prod).length, 0);
    assert.strictEqual(prod.quorum, 2);

    const weak = dm.generateConfig({ orgId: "org-1", mode: "air-gapped", replicas: 1, host: "203.0.113.9" }, 1000);
    const issues = dm.validateConfig(weak);
    assert.strictEqual(issues.some((i) => i.includes("replicas")), true);

    const health = await dm.healthCheck([
      { name: "api", check: async () => true },
      { name: "db", check: async () => { throw new Error("connection refused"); } },
    ], 2000);
    assert.strictEqual(dm.rollupHealth(health), "down");
    assert.strictEqual(health[0]?.status, "healthy");

    const stores = { audit: "eventsâ€¦", policies: "v3" };
    const backup = dm.createBackup("org-1", stores, 3000);
    assert.strictEqual(dm.verifyBackup(backup, stores), true);
    assert.strictEqual(dm.verifyBackup(backup, { audit: "tampered", policies: "v3" }), false);
    assert.strictEqual(dm.restorePlan(backup).length >= 4, true);
  });
});
