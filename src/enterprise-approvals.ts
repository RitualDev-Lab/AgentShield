/**
 * Enterprise Approval Management (Phase 5)
 *
 * Centralized approval operations on top of the Phase 1 ApprovalManager:
 * - Centralized queue across teams/orgs (requests routed to approver pools).
 * - Team-based approvals: team approvers decide team requests; admins
 *   decide anything; security_auditor decides security-category requests.
 * - Approval escalation: unanswered requests escalate team -> admin after
 *   the escalation window.
 * - Approval delegation: an approver may delegate their authority to
 *   another member for a bounded window/scope (recorded, auditable).
 * - Timeouts: expired requests fail closed (denied) and are auditable.
 * - Notifications: injected notify hooks (email/Slack/webhook seams).
 * - Approval policies: quorum rules, timeout minutes, escalation windows.
 * - Audit trails: every request/decision/escalation/delegation recorded.
 */

import type { ApprovalManager, ApprovalRequest, ApprovalCategory } from "./approvals.js";
import type { EnterpriseOrgManager } from "./enterprise-org.js";

export type EnterpriseApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "escalated";

export interface EnterpriseApprovalPolicy {
  /** Approvers required to approve (default 1). */
  quorum: number;
  /** Minutes before an unanswered request escalates (default 15). */
  escalationAfterMinutes: number;
  /** Minutes before an unanswered request expires fail-closed (default 120). */
  timeoutMinutes: number;
  /** Categories that require a security_auditor (or admin) decision. */
  securityCategories: ApprovalCategory[];
}

export const DEFAULT_APPROVAL_POLICY: EnterpriseApprovalPolicy = {
  quorum: 1,
  escalationAfterMinutes: 15,
  timeoutMinutes: 120,
  securityCategories: ["database-operation", "dependency-install"],
};

export interface EnterpriseApprovalRequest {
  /** Phase 1 ApprovalRequest id. */
  approvalId: string;
  orgId: string;
  teamId?: string;
  /** Owning team of the requester (routing key); falls back to org-wide. */
  requesterMemberId: string;
  category: ApprovalCategory;
  action: string;
  target: string;
  status: EnterpriseApprovalStatus;
  /** Approver member ids who have approved (quorum tracking). */
  approvals: string[];
  rejections: string[];
  /** Pool the request currently sits with ("team:<id>" | "admins" | "security"). */
  routedTo: string;
  escalatedAt?: number;
  decidedAt?: number;
  createdAt: number;
  /** Audit trail for this request. */
  trail: Array<{ at: number; actor: string; event: string; detail?: string }>;
}

export interface ApprovalDelegation {
  delegationId: string;
  fromMemberId: string;
  toMemberId: string;
  orgId: string;
  /** Unix ms window. */
  validFrom: number;
  validUntil: number;
  revoked: boolean;
}

export interface EnterpriseApprovalOptions {
  orgId: string;
  teamId?: string;
  requesterMemberId: string;
  policy?: Partial<EnterpriseApprovalPolicy>;
  now?: number;
}

export interface ApprovalNotifier {
  notify: (event: { type: "requested" | "escalated" | "decided" | "expired"; request: EnterpriseApprovalRequest }) => void;
}

export class EnterpriseApprovalManager {
  private requests = new Map<string, EnterpriseApprovalRequest>();
  private delegations: ApprovalDelegation[] = [];
  private policies = new Map<string, EnterpriseApprovalPolicy>(); // teamId|orgId -> policy

  constructor(
    private orgs: EnterpriseOrgManager,
    private base: ApprovalManager,
    private notifier?: ApprovalNotifier,
  ) {}

  private policyFor(orgId: string, teamId?: string): EnterpriseApprovalPolicy {
    return (
      (teamId ? this.policies.get(teamId) : undefined) ??
      this.policies.get(orgId) ?? { ...DEFAULT_APPROVAL_POLICY }
    );
  }

  public setPolicy(scopeKey: string, policy: Partial<EnterpriseApprovalPolicy>): void {
    this.policies.set(scopeKey, { ...this.policyFor(""), ...policy });
  }

  /** Routing pool for a category: security categories go to security auditors. */
  private initialRoute(policy: EnterpriseApprovalPolicy, category: ApprovalCategory, teamId?: string): string {
    if (policy.securityCategories.includes(category)) return "security";
    return teamId ? `team:${teamId}` : "admins";
  }

  /** Queue a centralized approval request (backed by a Phase 1 request). */
  public requestApproval(
    category: ApprovalCategory,
    action: string,
    target: string,
    opts: EnterpriseApprovalOptions,
  ): EnterpriseApprovalRequest {
    const now = opts.now ?? Date.now();
    const policy = { ...this.policyFor(opts.orgId, opts.teamId), ...(opts.policy ?? {}) };
    const local = this.base.request(category, opts.requesterMemberId, action, target, {
      timeoutMs: policy.timeoutMinutes * 60_000,
      now,
    });
    const req: EnterpriseApprovalRequest = {
      approvalId: local.id,
      orgId: opts.orgId,
      teamId: opts.teamId,
      requesterMemberId: opts.requesterMemberId,
      category,
      action,
      target,
      status: "pending",
      approvals: [],
      rejections: [],
      routedTo: this.initialRoute(policy, category, opts.teamId),
      createdAt: now,
      trail: [{ at: now, actor: opts.requesterMemberId, event: "requested", detail: `routed:${this.initialRoute(policy, category, opts.teamId)}` }],
    };
    this.requests.set(req.approvalId, req);
    this.notifier?.notify({ type: "requested", request: req });
    return req;
  }

  private isDelegateFor(delegateeId: string, approverId: string, now: number): boolean {
    return this.delegations.some(
      (d) => !d.revoked && d.toMemberId === delegateeId && d.fromMemberId === approverId && now >= d.validFrom && now <= d.validUntil,
    );
  }

  /**
   * Who may decide this request right now?
   * - Admins: always (org-wide authority).
   * - Security pool: security_auditor/admin roles.
   * - Team pool: members of that team with approvals:decide + their delegates.
   * Fail-closed otherwise.
   */
  public canDecide(requestId: string, memberId: string, now: number = Date.now()): boolean {
    const req = this.requests.get(requestId);
    if (!req || req.requesterMemberId === memberId) return false; // no self-approval
    const member = this.orgs.getMember(memberId);
    if (!member || member.status !== "active") return false;
    if (!this.orgs.can(memberId, "approvals:decide")) return false;
    if (member.roles.includes("admin")) return true;
    if (req.routedTo === "security" && member.roles.includes("security_auditor")) return true;
    if (req.routedTo.startsWith("team:")) {
      const teamId = req.routedTo.slice("team:".length);
      if (member.teamIds.includes(teamId)) return true;
      // Delegates of team members/admins may decide during their window.
      return this.delegations.some(
        (d) => !d.revoked && d.toMemberId === memberId && now >= d.validFrom && now <= d.validUntil &&
          (memberId === d.toMemberId) &&
          [...this.orgs.listMembers(req.orgId)].some((m) => m.memberId === d.fromMemberId && m.teamIds.includes(teamId)),
      );
    }
    if (req.routedTo === "admins") return member.roles.includes("admin") || this.isDelegateFor(memberId, "", now) === false && member.roles.includes("security_auditor");
    return false;
  }

  /** Record an approval vote (quorum-aware). */
  public approve(requestId: string, memberId: string, now: number = Date.now()): EnterpriseApprovalRequest | null {
    const req = this.requests.get(requestId);
    if (!req) return null;
    this.applyTimeouts(now);
    if (req.status !== "pending" && req.status !== "escalated") return req;
    if (!this.canDecide(requestId, memberId, now)) {
      req.trail.push({ at: now, actor: memberId, event: "decide-denied", detail: "not authorized" });
      return req;
    }
    if (req.approvals.includes(memberId)) return req;
    req.approvals.push(memberId);
    req.trail.push({ at: now, actor: memberId, event: "approved-vote", detail: `${req.approvals.length}/${this.policyFor(req.orgId, req.teamId).quorum}` });

    const quorum = this.policyFor(req.orgId, req.teamId).quorum;
    if (req.approvals.length >= quorum) {
      req.status = "approved";
      req.decidedAt = now;
      this.base.approve(req.approvalId, memberId, now);
      req.trail.push({ at: now, actor: memberId, event: "approved" });
      this.notifier?.notify({ type: "decided", request: req });
    }
    return req;
  }

  public reject(requestId: string, memberId: string, now: number = Date.now()): EnterpriseApprovalRequest | null {
    const req = this.requests.get(requestId);
    if (!req) return null;
    this.applyTimeouts(now);
    if (req.status !== "pending" && req.status !== "escalated") return req;
    if (!this.canDecide(requestId, memberId, now)) {
      req.trail.push({ at: now, actor: memberId, event: "decide-denied", detail: "not authorized" });
      return req;
    }
    req.rejections.push(memberId);
    req.status = "rejected";
    req.decidedAt = now;
    this.base.reject(req.approvalId, memberId, now);
    req.trail.push({ at: now, actor: memberId, event: "rejected" });
    this.notifier?.notify({ type: "decided", request: req });
    return req;
  }

  /**
   * Sweep: escalate stale requests (team -> admins/security stays) and
   * expire timed-out ones (fail-closed). Returns affected requests.
   */
  public applyTimeouts(now: number = Date.now()): EnterpriseApprovalRequest[] {
    const affected: EnterpriseApprovalRequest[] = [];
    for (const req of this.requests.values()) {
      if (req.status !== "pending" && req.status !== "escalated") continue;
      const policy = this.policyFor(req.orgId, req.teamId);
      const ageMin = (now - req.createdAt) / 60_000;
      // Underlying Phase 1 request expiry (fail-closed deny) mirrors here.
      const local = this.base.get(req.approvalId, now);
      if (local?.status === "expired" || ageMin >= policy.timeoutMinutes) {
        req.status = "expired";
        req.trail.push({ at: now, actor: "system", event: "expired", detail: "timeout (fail-closed)" });
        this.notifier?.notify({ type: "expired", request: req });
        affected.push(req);
        continue;
      }
      if (ageMin >= policy.escalationAfterMinutes && req.status === "pending" && req.routedTo.startsWith("team:")) {
        req.status = "escalated";
        req.escalatedAt = now;
        req.routedTo = "admins";
        req.trail.push({ at: now, actor: "system", event: "escalated", detail: "team -> admins" });
        this.notifier?.notify({ type: "escalated", request: req });
        affected.push(req);
      }
    }
    return affected;
  }

  /** Delegate approval authority for a bounded window. */
  public delegateApproval(fromMemberId: string, toMemberId: string, validUntilMs: number, now: number = Date.now()): ApprovalDelegation | null {
    const from = this.orgs.getMember(fromMemberId);
    const to = this.orgs.getMember(toMemberId);
    if (!from || !to || from.orgId !== to.orgId) return null;
    if (!this.orgs.can(fromMemberId, "approvals:decide")) return null;
    const delegation: ApprovalDelegation = {
      delegationId: `del-${this.delegations.length + 1}`,
      fromMemberId,
      toMemberId,
      orgId: from.orgId,
      validFrom: now,
      validUntil: validUntilMs,
      revoked: false,
    };
    this.delegations.push(delegation);
    return delegation;
  }

  public revokeDelegation(delegationId: string): boolean {
    const d = this.delegations.find((x) => x.delegationId === delegationId);
    if (!d || d.revoked) return false;
    d.revoked = true;
    return true;
  }

  /** Centralized queue view (optionally filtered). */
  public queue(filter?: { orgId?: string; teamId?: string; status?: EnterpriseApprovalStatus; routedTo?: string }): EnterpriseApprovalRequest[] {
    this.applyTimeouts();
    return [...this.requests.values()].filter(
      (r) =>
        (!filter?.orgId || r.orgId === filter.orgId) &&
        (!filter?.teamId || r.teamId === filter.teamId) &&
        (!filter?.status || r.status === filter.status) &&
        (!filter?.routedTo || r.routedTo === filter.routedTo),
    );
  }

  public get(requestId: string): EnterpriseApprovalRequest | undefined {
    return this.requests.get(requestId);
  }

  /** Full audit trail for one request. */
  public auditTrail(requestId: string): EnterpriseApprovalRequest["trail"] {
    return this.requests.get(requestId)?.trail ?? [];
  }

  /** Wrap the underlying Phase 1 request (for gate integration). */
  public localRequest(requestId: string): ApprovalRequest | undefined {
    return this.base.get(requestId);
  }
}
