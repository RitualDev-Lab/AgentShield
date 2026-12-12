/**
 * Enterprise Governance (Phase 8 — Feature 34)
 *
 * The governance layer auditors and security leaders actually operate:
 * - Security policy ownership: every managed policy has a named owner
 *   (human member); unowned policies fail governance review.
 * - Approval governance: quorum policies per team/org, decision SLA
 *   statistics (median decision time, expiry rate) from the Phase 5
 *   centralized queue.
 * - Agent lifecycle governance: register -> activate -> suspend ->
 *   revoke transitions recorded with actor + reason; orphan detection
 *   (active agents whose owner left/revoked).
 * - Access review: certification campaigns — reviewers certify or
 *   revoke each member's roles/permissions; uncertified-by-deadline
 *   access is flagged (and revocable in one call).
 * - Permission review: per-agent effective permissions vs. observed
 *   usage (unused permissions flagged for removal).
 * - Risk acceptance records: signed, expiring acceptances of known
 *   risks (audit/control/finding) with approver + justification.
 * - Exception management: time-boxed policy exceptions with owner,
 *   scope, and expiry; expired exceptions auto-flag.
 * - Security administration logs: append-only governance audit trail
 *   (every governance action with actor, at, detail).
 *
 * Fail-closed: expired risk acceptances/exceptions never authorize;
 * uncertified access past deadline is reported as a finding.
 */

import { randomUUID } from "node:crypto";
import type { AgentIdentityRegistry } from "./agent-identity.js";
import type { EnterpriseApprovalManager } from "./enterprise-approvals.js";
import type { EnterpriseOrgManager } from "./enterprise-org.js";
import type { PolicyManager } from "./policy-management.js";
import type { OrgPermission } from "./enterprise-org.js";

export type GovernanceEventType =
  | "policy-owner-assigned"
  | "approval-policy-set"
  | "access-review-started"
  | "access-certified"
  | "access-revoked"
  | "permission-review-completed"
  | "risk-accepted"
  | "risk-acceptance-expired"
  | "exception-granted"
  | "exception-revoked"
  | "agent-lifecycle"
  | "governance-finding";

export interface GovernanceLogEntry {
  event: GovernanceEventType;
  orgId: string;
  actorMemberId: string;
  target?: string;
  at: number;
  detail?: string;
}

export interface RiskAcceptance {
  acceptanceId: string;
  orgId: string;
  /** What risk is being accepted (control/finding/agent id). */
  subject: string;
  justification: string;
  acceptedBy: string;
  acceptedAt: number;
  expiresAt: number;
  revoked: boolean;
}

export interface PolicyException {
  exceptionId: string;
  orgId: string;
  /** Policy id or control id being excepted. */
  subject: string;
  ownerMemberId: string;
  reason: string;
  grantedAt: number;
  expiresAt: number;
  revoked: boolean;
}

export interface AccessReviewCampaign {
  campaignId: string;
  orgId: string;
  reviewerMemberId: string;
  memberIds: string[];
  deadlineAt: number;
  /** memberId -> certified? (undefined = pending) */
  decisions: Map<string, boolean>;
  startedAt: number;
  completed: boolean;
}

export interface GovernanceFinding {
  kind: "unowned-policy" | "orphaned-agent" | "uncertified-access" | "unused-permission" | "expired-exception" | "expired-risk-acceptance";
  subject: string;
  detail: string;
}

const DAY_MS = 24 * 3600_000;

export class EnterpriseGovernance {
  private log: GovernanceLogEntry[] = [];
  private policyOwners = new Map<string, string>(); // policyId -> memberId
  private riskAcceptances = new Map<string, RiskAcceptance>();
  private exceptions = new Map<string, PolicyException>();
  private campaigns = new Map<string, AccessReviewCampaign>();

  constructor(
    private orgs: EnterpriseOrgManager,
    private policies: PolicyManager,
    private approvals: EnterpriseApprovalManager,
    private identities: AgentIdentityRegistry,
  ) {}

  private record(event: GovernanceEventType, orgId: string, actorMemberId: string, target?: string, detail?: string, now: number = Date.now()): void {
    this.log.push({ event, orgId, actorMemberId, target, at: now, detail });
  }

  // --- Security policy ownership ---

  public assignPolicyOwner(policyId: string, ownerMemberId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const policy = this.policies.get(policyId);
    const owner = this.orgs.getMember(ownerMemberId);
    if (!policy || !owner || owner.status !== "active" || owner.orgId !== policy.scope.orgId) return false;
    this.policyOwners.set(policyId, ownerMemberId);
    this.record("policy-owner-assigned", policy.scope.orgId, actorMemberId, policy.name, owner.email, now);
    return true;
  }

  public policyOwner(policyId: string): string | undefined {
    return this.policyOwners.get(policyId);
  }

  /** Policies with no owner, or whose owner is no longer active. */
  public unownedPolicies(orgId: string): string[] {
    return this.policies
      .listByScope(orgId)
      .filter((p) => {
        const ownerId = this.policyOwners.get(p.policyId);
        if (!ownerId) return true;
        const owner = this.orgs.getMember(ownerId);
        return !owner || owner.status !== "active";
      })
      .map((p) => p.policyId);
  }

  // --- Approval governance ---

  public setApprovalQuorum(teamOrOrgKey: string, quorum: number, actorMemberId: string, orgId: string, now: number = Date.now()): boolean {
    if (!Number.isInteger(quorum) || quorum < 1 || quorum > 10) return false;
    this.approvals.setPolicy(teamOrOrgKey, { quorum });
    this.record("approval-policy-set", orgId, actorMemberId, teamOrOrgKey, `quorum=${quorum}`, now);
    return true;
  }

  /** Decision statistics over the centralized queue (SLA evidence). */
  public approvalStats(orgId: string): { total: number; approved: number; rejected: number; expired: number; escalated: number; pending: number; medianDecisionMs: number | null } {
    const queue = this.approvals.queue({ orgId });
    const decided = queue.filter((r) => r.decidedAt !== undefined);
    const times = decided.map((r) => (r.decidedAt ?? r.createdAt) - r.createdAt).sort((a, b) => a - b);
    return {
      total: queue.length,
      approved: queue.filter((r) => r.status === "approved").length,
      rejected: queue.filter((r) => r.status === "rejected").length,
      expired: queue.filter((r) => r.status === "expired").length,
      escalated: queue.filter((r) => r.status === "escalated" || r.escalatedAt !== undefined).length,
      pending: queue.filter((r) => r.status === "pending" || r.status === "escalated").length,
      medianDecisionMs: times.length > 0 ? (times[Math.floor(times.length / 2)] ?? null) : null,
    };
  }

  // --- Agent lifecycle governance ---

  /** Record a lifecycle transition (registration/suspension/revocation already happens in the identity registry; governance logs the oversight action). */
  public recordAgentLifecycle(agentId: string, ownerOrgId: string, actorMemberId: string, action: "suspend" | "revoke" | "reactivate", reason: string, now: number = Date.now()): void {
    this.record("agent-lifecycle", ownerOrgId, actorMemberId, agentId, `${action}:${reason}`, now);
  }

  /** Active agents whose owner is missing/revoked in the org directory. */
  public orphanedAgents(orgId: string): string[] {
    const orphans: string[] = [];
    for (const agent of this.identities.list()) {
      if (agent.status !== "active") continue;
      const owner = this.orgs.findMemberByEmail(orgId, agent.ownerId);
      const byId = this.orgs.getMember(agent.ownerId);
      if (!owner && !byId) orphans.push(agent.agentId);
      else if ((owner ?? byId)?.status !== "active") orphans.push(agent.agentId);
    }
    return orphans;
  }

  // --- Access review campaigns ---

  public startAccessReview(orgId: string, reviewerMemberId: string, deadlineDays = 30, now: number = Date.now()): AccessReviewCampaign | null {
    const reviewer = this.orgs.getMember(reviewerMemberId);
    if (!reviewer || reviewer.status !== "active" || reviewer.orgId !== orgId) return null;
    if (!this.orgs.can(reviewerMemberId, "org:manage", now)) return null;
    const memberIds = this.orgs.listMembers(orgId).filter((m) => m.status === "active").map((m) => m.memberId);
    const campaign: AccessReviewCampaign = {
      campaignId: randomUUID(),
      orgId,
      reviewerMemberId,
      memberIds,
      deadlineAt: now + deadlineDays * DAY_MS,
      decisions: new Map(),
      startedAt: now,
      completed: false,
    };
    this.campaigns.set(campaign.campaignId, campaign);
    this.record("access-review-started", orgId, reviewerMemberId, campaign.campaignId, `${memberIds.length} members, due ${new Date(campaign.deadlineAt).toISOString()}`, now);
    return campaign;
  }

  /** Certify (true) or revoke (false) one member's access in a campaign. Revocation takes effect immediately. */
  public decideAccessReview(campaignId: string, memberId: string, certified: boolean, actorMemberId: string, now: number = Date.now()): boolean {
    const campaign = this.campaigns.get(campaignId);
    if (!campaign || campaign.completed || !campaign.memberIds.includes(memberId)) return false;
    campaign.decisions.set(memberId, certified);
    if (certified) {
      this.record("access-certified", campaign.orgId, actorMemberId, memberId, undefined, now);
    } else {
      this.orgs.revokeMember(memberId, actorMemberId, "access review: not certified", now);
      this.record("access-revoked", campaign.orgId, actorMemberId, memberId, "access review", now);
    }
    if (campaign.decisions.size === campaign.memberIds.length) campaign.completed = true;
    return true;
  }

  /** Members not yet decided (past deadline = finding). */
  public pendingAccessReviews(campaignId: string, now: number = Date.now()): { pending: string[]; overdue: boolean } {
    const campaign = this.campaigns.get(campaignId);
    if (!campaign) return { pending: [], overdue: false };
    return {
      pending: campaign.memberIds.filter((id) => !campaign.decisions.has(id)),
      overdue: now > campaign.deadlineAt && !campaign.completed,
    };
  }

  // --- Permission review ---

  /**
   * Flag permissions held but never exercised. `exercised` is the set of
   * permissions actually used (from audit/approval evidence upstream).
   */
  public reviewPermissions(orgId: string, exercised: Set<OrgPermission>, actorMemberId: string, now: number = Date.now()): GovernanceFinding[] {
    const findings: GovernanceFinding[] = [];
    for (const member of this.orgs.listMembers(orgId)) {
      if (member.status !== "active") continue;
      for (const perm of this.orgs.permissionsFor(member.memberId)) {
        if (!exercised.has(perm)) {
          findings.push({ kind: "unused-permission", subject: member.memberId, detail: `${member.email} holds '${perm}' but it was not exercised in the review window` });
        }
      }
    }
    this.record("permission-review-completed", orgId, actorMemberId, undefined, `${findings.length} unused-permission findings`, now);
    return findings;
  }

  // --- Risk acceptance records ---

  public acceptRisk(orgId: string, subject: string, justification: string, acceptedBy: string, expiresInDays = 90, now: number = Date.now()): RiskAcceptance | null {
    const acceptor = this.orgs.getMember(acceptedBy);
    if (!acceptor || acceptor.status !== "active" || acceptor.orgId !== orgId) return null;
    if (!this.orgs.can(acceptedBy, "org:manage", now)) return null;
    const acceptance: RiskAcceptance = {
      acceptanceId: randomUUID(),
      orgId,
      subject,
      justification,
      acceptedBy,
      acceptedAt: now,
      expiresAt: now + expiresInDays * DAY_MS,
      revoked: false,
    };
    this.riskAcceptances.set(acceptance.acceptanceId, acceptance);
    this.record("risk-accepted", orgId, acceptedBy, subject, justification, now);
    return acceptance;
  }

  public revokeRiskAcceptance(acceptanceId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const acc = this.riskAcceptances.get(acceptanceId);
    if (!acc || acc.revoked) return false;
    acc.revoked = true;
    this.record("risk-acceptance-expired", acc.orgId, actorMemberId, acc.subject, "revoked", now);
    return true;
  }

  /** True only for a live (unexpired, unrevoked) acceptance of the subject. */
  public hasActiveRiskAcceptance(orgId: string, subject: string, now: number = Date.now()): boolean {
    return [...this.riskAcceptances.values()].some((a) => a.orgId === orgId && a.subject === subject && !a.revoked && now <= a.expiresAt);
  }

  // --- Exception management ---

  public grantException(orgId: string, subject: string, ownerMemberId: string, reason: string, expiresInDays = 30, now: number = Date.now()): PolicyException | null {
    const owner = this.orgs.getMember(ownerMemberId);
    if (!owner || owner.status !== "active" || owner.orgId !== orgId) return null;
    const exception: PolicyException = {
      exceptionId: randomUUID(),
      orgId,
      subject,
      ownerMemberId,
      reason,
      grantedAt: now,
      expiresAt: now + expiresInDays * DAY_MS,
      revoked: false,
    };
    this.exceptions.set(exception.exceptionId, exception);
    this.record("exception-granted", orgId, ownerMemberId, subject, reason, now);
    return exception;
  }

  public revokeException(exceptionId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const ex = this.exceptions.get(exceptionId);
    if (!ex || ex.revoked) return false;
    ex.revoked = true;
    this.record("exception-revoked", ex.orgId, actorMemberId, ex.subject, undefined, now);
    return true;
  }

  /** True only for a live exception covering the subject. */
  public hasActiveException(orgId: string, subject: string, now: number = Date.now()): boolean {
    return [...this.exceptions.values()].some((e) => e.orgId === orgId && e.subject === subject && !e.revoked && now <= e.expiresAt);
  }

  // --- Governance findings (full sweep) ---

  public sweepFindings(orgId: string, accessCampaignId?: string, now: number = Date.now()): GovernanceFinding[] {
    const findings: GovernanceFinding[] = [];
    for (const policyId of this.unownedPolicies(orgId)) {
      findings.push({ kind: "unowned-policy", subject: policyId, detail: "managed policy has no active owner" });
    }
    for (const agentId of this.orphanedAgents(orgId)) {
      findings.push({ kind: "orphaned-agent", subject: agentId, detail: "active agent whose owner is missing or revoked" });
    }
    for (const ex of this.exceptions.values()) {
      if (ex.orgId === orgId && !ex.revoked && now > ex.expiresAt) {
        findings.push({ kind: "expired-exception", subject: ex.subject, detail: `exception expired ${new Date(ex.expiresAt).toISOString()}` });
      }
    }
    for (const acc of this.riskAcceptances.values()) {
      if (acc.orgId === orgId && !acc.revoked && now > acc.expiresAt) {
        findings.push({ kind: "expired-risk-acceptance", subject: acc.subject, detail: `risk acceptance expired ${new Date(acc.expiresAt).toISOString()}` });
      }
    }
    if (accessCampaignId) {
      const { pending, overdue } = this.pendingAccessReviews(accessCampaignId, now);
      if (overdue) {
        for (const memberId of pending) {
          findings.push({ kind: "uncertified-access", subject: memberId, detail: "access not certified by review deadline" });
        }
      }
    }
    for (const f of findings) this.record("governance-finding", orgId, "system", f.subject, f.kind, now);
    return findings;
  }

  /** Security administration log (optionally filtered). */
  public adminLog(orgId?: string): GovernanceLogEntry[] {
    return this.log.filter((e) => !orgId || e.orgId === orgId);
  }
}
