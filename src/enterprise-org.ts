/**
 * Team and Organization Management (Phase 5)
 *
 * The people-side control plane:
 * - Organization registration + lifecycle (active/suspended).
 * - Team creation with per-team security settings.
 * - Developer invitations (tokened, expiring, single-use) -> membership.
 * - Role-based access control over the existing AgentShieldRole taxonomy
 *   (admin / security_auditor / developer) plus team-scoped permissions.
 * - Project ownership (assign/reassign owners; ownership gates edits).
 * - Access revocation: removing a member or revoking a role fails closed
 *   everywhere downstream (dashboard, approvals, policy deployment).
 * - Organization audit history: every management action is recorded.
 *
 * Fail-closed: unknown orgs/users, expired invites, and revoked access
 * never authorize anything.
 */

import { randomBytes, randomUUID } from "node:crypto";
import type { AgentShieldRole } from "./enterprise-sso.js";

export type OrgStatus = "active" | "suspended";
export type MemberStatus = "invited" | "active" | "suspended" | "revoked";
export type OrgPermission =
  | "org:manage"
  | "team:manage"
  | "policy:deploy"
  | "policy:read"
  | "approvals:decide"
  | "approvals:request"
  | "audit:read"
  | "incidents:respond"
  | "members:invite"
  | "members:revoke"
  | "projects:own";

export interface Organization {
  orgId: string;
  name: string;
  status: OrgStatus;
  createdAt: number;
  /** Org-wide default settings (session TTL expectations, MFA requirement, ...). */
  settings: Record<string, string>;
}

export interface Team {
  teamId: string;
  orgId: string;
  name: string;
  /** Team-level security settings (e.g. approval quorum, lockdown defaults). */
  settings: Record<string, string>;
  createdAt: number;
}

export interface OrgMember {
  memberId: string;
  orgId: string;
  email: string;
  displayName?: string;
  roles: AgentShieldRole[];
  teamIds: string[];
  status: MemberStatus;
  joinedAt?: number;
  /** MFA satisfied for current session privilege level (set by auth layer). */
  mfaSatisfied: boolean;
}

export interface MemberInvitation {
  invitationId: string;
  orgId: string;
  email: string;
  teamIds: string[];
  roles: AgentShieldRole[];
  token: string;
  invitedBy: string;
  createdAt: number;
  expiresAt: number;
  acceptedAt?: number;
  revoked: boolean;
}

export interface ProjectOwnership {
  projectId: string;
  orgId: string;
  ownerMemberId: string;
  ownerTeamId?: string;
}

export type OrgAuditEventType =
  | "org-created"
  | "org-suspended"
  | "org-reactivated"
  | "team-created"
  | "member-invited"
  | "invitation-accepted"
  | "invitation-revoked"
  | "member-suspended"
  | "member-reactivated"
  | "member-revoked"
  | "role-granted"
  | "role-revoked"
  | "project-ownership-assigned"
  | "settings-updated"
  | "permission-denied";

export interface OrgAuditEntry {
  event: OrgAuditEventType;
  orgId: string;
  actorMemberId?: string;
  target?: string;
  at: number;
  detail?: string;
}

/** Permission matrix per role (least-privilege defaults). */
const ROLE_PERMISSIONS: Record<AgentShieldRole, ReadonlySet<OrgPermission>> = {
  admin: new Set([
    "org:manage", "team:manage", "policy:deploy", "policy:read", "approvals:decide",
    "approvals:request", "audit:read", "incidents:respond", "members:invite",
    "members:revoke", "projects:own",
  ]),
  security_auditor: new Set(["policy:read", "approvals:decide", "audit:read", "incidents:respond", "approvals:request"]),
  developer: new Set(["policy:read", "approvals:request"]),
};

export class EnterpriseOrgManager {
  private orgs = new Map<string, Organization>();
  private teams = new Map<string, Team>();
  private members = new Map<string, OrgMember>();
  private invitations = new Map<string, MemberInvitation>();
  private projects = new Map<string, ProjectOwnership>();
  private auditLog: OrgAuditEntry[] = [];

  private record(event: OrgAuditEventType, orgId: string, actorMemberId?: string, target?: string, detail?: string, now: number = Date.now()): void {
    this.auditLog.push({ event, orgId, actorMemberId, target, at: now, detail });
  }

  // --- Organizations ---

  public createOrganization(name: string, settings: Record<string, string> = {}, now: number = Date.now()): Organization {
    const org: Organization = { orgId: randomUUID(), name, status: "active", createdAt: now, settings: { ...settings } };
    this.orgs.set(org.orgId, org);
    this.record("org-created", org.orgId, undefined, name, undefined, now);
    return org;
  }

  public getOrganization(orgId: string): Organization | undefined {
    return this.orgs.get(orgId);
  }

  public suspendOrganization(orgId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const org = this.orgs.get(orgId);
    if (!org) return false;
    org.status = "suspended";
    this.record("org-suspended", orgId, actorMemberId, org.name, undefined, now);
    return true;
  }

  public reactivateOrganization(orgId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const org = this.orgs.get(orgId);
    if (!org) return false;
    org.status = "active";
    this.record("org-reactivated", orgId, actorMemberId, org.name, undefined, now);
    return true;
  }

  public updateOrgSettings(orgId: string, actorMemberId: string, settings: Record<string, string>, now: number = Date.now()): boolean {
    const org = this.orgs.get(orgId);
    if (!org) return false;
    org.settings = { ...org.settings, ...settings };
    this.record("settings-updated", orgId, actorMemberId, "org", Object.keys(settings).join(","), now);
    return true;
  }

  // --- Teams ---

  public createTeam(orgId: string, name: string, settings: Record<string, string> = {}, now: number = Date.now()): Team | null {
    const org = this.orgs.get(orgId);
    if (!org || org.status !== "active") return null;
    const team: Team = { teamId: randomUUID(), orgId, name, settings: { ...settings }, createdAt: now };
    this.teams.set(team.teamId, team);
    this.record("team-created", orgId, undefined, name, undefined, now);
    return team;
  }

  public listTeams(orgId: string): Team[] {
    return [...this.teams.values()].filter((t) => t.orgId === orgId);
  }

  public updateTeamSettings(teamId: string, actorMemberId: string, settings: Record<string, string>, now: number = Date.now()): boolean {
    const team = this.teams.get(teamId);
    if (!team) return false;
    team.settings = { ...team.settings, ...settings };
    this.record("settings-updated", team.orgId, actorMemberId, team.name, Object.keys(settings).join(","), now);
    return true;
  }

  // --- Invitations & membership ---

  public inviteMember(
    orgId: string,
    email: string,
    invitedBy: string,
    opts: { teamIds?: string[]; roles?: AgentShieldRole[]; ttlMs?: number; now?: number } = {},
  ): MemberInvitation | null {
    const org = this.orgs.get(orgId);
    if (!org || org.status !== "active") return null;
    const now = opts.now ?? Date.now();
    const invitation: MemberInvitation = {
      invitationId: randomUUID(),
      orgId,
      email,
      teamIds: [...(opts.teamIds ?? [])],
      roles: [...(opts.roles ?? ["developer"])],
      token: randomBytes(24).toString("base64url"),
      invitedBy,
      createdAt: now,
      expiresAt: now + (opts.ttlMs ?? 7 * 24 * 3600_000),
      revoked: false,
    };
    this.invitations.set(invitation.invitationId, invitation);
    this.record("member-invited", orgId, invitedBy, email, undefined, now);
    return invitation;
  }

  /** Accept an invitation by token. Fail-closed on expired/revoked/used tokens. */
  public acceptInvitation(token: string, displayName?: string, now: number = Date.now()): OrgMember | null {
    for (const inv of this.invitations.values()) {
      if (inv.token !== token) continue;
      if (inv.revoked || inv.acceptedAt !== undefined || now > inv.expiresAt) return null;
      inv.acceptedAt = now;
      const member: OrgMember = {
        memberId: randomUUID(),
        orgId: inv.orgId,
        email: inv.email,
        displayName,
        roles: [...inv.roles],
        teamIds: [...inv.teamIds],
        status: "active",
        joinedAt: now,
        mfaSatisfied: false,
      };
      this.members.set(member.memberId, member);
      this.record("invitation-accepted", inv.orgId, member.memberId, inv.email, undefined, now);
      return member;
    }
    return null;
  }

  public revokeInvitation(invitationId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const inv = this.invitations.get(invitationId);
    if (!inv || inv.revoked) return false;
    inv.revoked = true;
    this.record("invitation-revoked", inv.orgId, actorMemberId, inv.email, undefined, now);
    return true;
  }

  public getMember(memberId: string): OrgMember | undefined {
    return this.members.get(memberId);
  }

  public findMemberByEmail(orgId: string, email: string): OrgMember | undefined {
    return [...this.members.values()].find((m) => m.orgId === orgId && m.email.toLowerCase() === email.toLowerCase());
  }

  public listMembers(orgId: string): OrgMember[] {
    return [...this.members.values()].filter((m) => m.orgId === orgId);
  }

  public addMemberToTeam(memberId: string, teamId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    const team = this.teams.get(teamId);
    if (!member || !team || member.orgId !== team.orgId || member.teamIds.includes(teamId)) return false;
    member.teamIds.push(teamId);
    this.record("team-created", member.orgId, actorMemberId, `${member.email} -> ${team.name}`, "team-join", now);
    return true;
  }

  // --- RBAC ---

  /** Effective permissions for a member (empty for unknown/revoked/suspended). */
  public permissionsFor(memberId: string): Set<OrgPermission> {
    const member = this.members.get(memberId);
    const out = new Set<OrgPermission>();
    if (!member || member.status !== "active") return out;
    const org = this.orgs.get(member.orgId);
    if (!org || org.status !== "active") return out;
    for (const role of member.roles) for (const p of ROLE_PERMISSIONS[role]) out.add(p);
    return out;
  }

  /**
   * Authorize an action. Denials are audit-recorded (permission-denied) so
   * probing is visible. Fail-closed everywhere.
   */
  public can(memberId: string, permission: OrgPermission, now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    const ok = this.permissionsFor(memberId).has(permission);
    if (!ok)
      this.record("permission-denied", member?.orgId ?? "unknown", memberId, permission, undefined, now);
    return ok;
  }

  public grantRole(memberId: string, role: AgentShieldRole, actorMemberId: string, now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    if (!member || member.roles.includes(role)) return false;
    member.roles.push(role);
    this.record("role-granted", member.orgId, actorMemberId, member.email, role, now);
    return true;
  }

  public revokeRole(memberId: string, role: AgentShieldRole, actorMemberId: string, now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    if (!member) return false;
    const before = member.roles.length;
    member.roles = member.roles.filter((r) => r !== role);
    if (member.roles.length === before) return false;
    this.record("role-revoked", member.orgId, actorMemberId, member.email, role, now);
    return true;
  }

  public setMfaSatisfied(memberId: string, satisfied: boolean): boolean {
    const member = this.members.get(memberId);
    if (!member) return false;
    member.mfaSatisfied = satisfied;
    return true;
  }

  // --- Member lifecycle / revocation ---

  public suspendMember(memberId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    if (!member || member.status === "revoked") return false;
    member.status = "suspended";
    member.mfaSatisfied = false;
    this.record("member-suspended", member.orgId, actorMemberId, member.email, undefined, now);
    return true;
  }

  public reactivateMember(memberId: string, actorMemberId: string, now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    if (!member || member.status !== "suspended") return false;
    member.status = "active";
    this.record("member-reactivated", member.orgId, actorMemberId, member.email, undefined, now);
    return true;
  }

  /** Revoke access permanently: permissions empty, MFA cleared. */
  public revokeMember(memberId: string, actorMemberId: string, reason = "revoked", now: number = Date.now()): boolean {
    const member = this.members.get(memberId);
    if (!member || member.status === "revoked") return false;
    member.status = "revoked";
    member.roles = [];
    member.mfaSatisfied = false;
    this.record("member-revoked", member.orgId, actorMemberId, member.email, reason, now);
    return true;
  }

  // --- Project ownership ---

  public assignProjectOwner(projectId: string, orgId: string, ownerMemberId: string, ownerTeamId: string | undefined, now: number = Date.now()): boolean {
    const member = this.members.get(ownerMemberId);
    if (!member || member.orgId !== orgId || member.status !== "active") return false;
    this.projects.set(projectId, { projectId, orgId, ownerMemberId, ownerTeamId });
    this.record("project-ownership-assigned", orgId, ownerMemberId, projectId, ownerTeamId, now);
    return true;
  }

  public projectOwner(projectId: string): ProjectOwnership | undefined {
    return this.projects.get(projectId);
  }

  /** True when the member owns the project or is in the owning team / is org admin. */
  public canManageProject(memberId: string, projectId: string): boolean {
    const member = this.members.get(memberId);
    const ownership = this.projects.get(projectId);
    if (!member || !ownership || member.status !== "active") return false;
    if (ownership.ownerMemberId === memberId) return true;
    if (ownership.ownerTeamId && member.teamIds.includes(ownership.ownerTeamId)) return true;
    if (member.roles.includes("admin")) return true;
    return false;
  }

  /** Organization audit history (optionally filtered by member). */
  public auditHistory(orgId?: string, memberId?: string): OrgAuditEntry[] {
    return this.auditLog.filter(
      (e) => (!orgId || e.orgId === orgId) && (!memberId || e.actorMemberId === memberId),
    );
  }
}
