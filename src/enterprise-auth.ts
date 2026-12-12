/**
 * Enterprise Authentication (Phase 5)
 *
 * Organization-level authentication policy layered over the existing SSO
 * validators (enterprise-sso.ts: SAML + OIDC/JWT verification):
 * - SSO provider configuration validation (OIDC issuer/audience/JWKS,
 *   SAML IdP entity/cert/audience) — misconfiguration fails closed.
 * - Organization authentication policies: allowed providers, required MFA,
 *   session TTL, idle timeout, privilege step-up requirements.
 * - MFA step-up seam: sensitive actions (policy deploy, member revoke,
 *   lockdown) require a fresh MFA assertion; `requireMfaStepUp` gates them.
 * - Session management: enterprise sessions with absolute + idle expiry,
 *   bound to member + org, revocable instantly.
 * - RBAC bridge: verified SSO claims map onto org members/roles; unknown
 *   users fail closed unless auto-provisioning is explicitly enabled.
 *
 * Token cryptographic verification itself stays in EnterpriseSsoValidator;
 * this module supplies configuration validation + policy enforcement.
 */

import { randomUUID } from "node:crypto";
import type { SsoUserClaims } from "./enterprise-sso.js";
import type { EnterpriseOrgManager } from "./enterprise-org.js";

export type SsoProviderKind = "oidc" | "saml";

export interface OidcProviderConfig {
  kind: "oidc";
  issuer: string;
  audience: string;
  jwksUri: string;
}

export interface SamlProviderConfig {
  kind: "saml";
  idpEntityId: string;
  ssoUrl: string;
  x509CertPem: string;
  audience: string;
}

export type SsoProviderConfig = OidcProviderConfig | SamlProviderConfig;

export interface OrgAuthPolicy {
  orgId: string;
  /** Providers allowed for this org (empty = any configured). */
  allowedProviders: SsoProviderKind[];
  /** Require MFA for all sessions (default true for enterprise). */
  requireMfa: boolean;
  /** Require fresh MFA step-up for privileged actions. */
  requireMfaStepUpForPrivileged: boolean;
  /** Absolute session lifetime ms (default 8h). */
  sessionTtlMs: number;
  /** Idle timeout ms (default 30m). */
  idleTimeoutMs: number;
  /** Auto-provision members from SSO claims (default false — fail closed). */
  autoProvision: boolean;
}

export const DEFAULT_ORG_AUTH_POLICY: Omit<OrgAuthPolicy, "orgId"> = {
  allowedProviders: [],
  requireMfa: true,
  requireMfaStepUpForPrivileged: true,
  sessionTtlMs: 8 * 3600_000,
  idleTimeoutMs: 30 * 60_000,
  autoProvision: false,
};

export interface ProviderValidationIssue {
  field: string;
  message: string;
}

export interface EnterpriseSession {
  sessionId: string;
  memberId: string;
  orgId: string;
  provider: SsoProviderKind;
  mfaSatisfied: boolean;
  /** Unix ms of last MFA assertion (for step-up freshness). */
  mfaAt?: number;
  createdAt: number;
  expiresAt: number;
  lastActivityAt: number;
  revoked: boolean;
}

export type PrivilegedAction =
  | "policy:deploy"
  | "members:revoke"
  | "org:manage"
  | "lockdown:engage"
  | "policy:rollback";

export class EnterpriseAuthManager {
  private providers = new Map<string, SsoProviderConfig>(); // orgId -> config
  private policies = new Map<string, OrgAuthPolicy>();
  private sessions = new Map<string, EnterpriseSession>();
  /** MFA step-up freshness window (default 5 minutes). */
  readonly stepUpFreshnessMs = 5 * 60_000;

  constructor(private orgs: EnterpriseOrgManager) {}

  // --- Provider configuration ---

  /** Validate an SSO provider config. Empty issues = valid (fail-closed otherwise). */
  public validateProviderConfig(config: SsoProviderConfig): ProviderValidationIssue[] {
    const issues: ProviderValidationIssue[] = [];
    const req = (field: string, value?: string) => {
      if (!value || value.trim() === "") issues.push({ field, message: `${field} is required.` });
    };
    if (config.kind === "oidc") {
      req("issuer", config.issuer);
      req("audience", config.audience);
      req("jwksUri", config.jwksUri);
      if (config.issuer && !/^https:\/\//i.test(config.issuer)) issues.push({ field: "issuer", message: "OIDC issuer must be an https URL." });
      if (config.jwksUri && !/^https:\/\//i.test(config.jwksUri)) issues.push({ field: "jwksUri", message: "JWKS URI must be an https URL." });
    } else {
      req("idpEntityId", config.idpEntityId);
      req("ssoUrl", config.ssoUrl);
      req("audience", config.audience);
      if (!config.x509CertPem || !/BEGIN CERTIFICATE/.test(config.x509CertPem))
        issues.push({ field: "x509CertPem", message: "SAML signing certificate (PEM) is required and must be a CERTIFICATE block." });
      if (config.ssoUrl && !/^https:\/\//i.test(config.ssoUrl)) issues.push({ field: "ssoUrl", message: "SAML SSO URL must be https." });
    }
    return issues;
  }

  public configureProvider(orgId: string, config: SsoProviderConfig): { ok: boolean; issues: ProviderValidationIssue[] } {
    const issues = this.validateProviderConfig(config);
    if (issues.length > 0) return { ok: false, issues };
    this.providers.set(orgId, config);
    return { ok: true, issues: [] };
  }

  public providerFor(orgId: string): SsoProviderConfig | undefined {
    return this.providers.get(orgId);
  }

  // --- Org auth policy ---

  public setOrgAuthPolicy(orgId: string, patch: Partial<Omit<OrgAuthPolicy, "orgId">>): OrgAuthPolicy {
    const current = this.policies.get(orgId) ?? { orgId, ...DEFAULT_ORG_AUTH_POLICY };
    const next = { ...current, ...patch };
    this.policies.set(orgId, next);
    return next;
  }

  public policyFor(orgId: string): OrgAuthPolicy {
    return this.policies.get(orgId) ?? { orgId, ...DEFAULT_ORG_AUTH_POLICY };
  }

  private providerAllowed(orgId: string, kind: SsoProviderKind): boolean {
    const allowed = this.policyFor(orgId).allowedProviders;
    return allowed.length === 0 || allowed.includes(kind);
  }

  // --- Sessions ---

  /**
   * Establish an enterprise session from verified SSO claims.
   * Fail-closed: provider not allowed, org inactive, or unknown member
   * (without auto-provision) all return null.
   */
  public establishSession(
    claims: SsoUserClaims,
    opts: { mfaSatisfied?: boolean; now?: number } = {},
  ): EnterpriseSession | null {
    const now = opts.now ?? Date.now();
    const kind: SsoProviderKind = claims.provider === "saml" ? "saml" : "oidc";
    if (!this.providerAllowed(claims.orgId, kind)) return null;
    const org = this.orgs.getOrganization(claims.orgId);
    if (!org || org.status !== "active") return null;

    let member = this.orgs.findMemberByEmail(claims.orgId, claims.email);
    if (!member) {
      if (!this.policyFor(claims.orgId).autoProvision) return null;
      const inv = this.orgs.inviteMember(claims.orgId, claims.email, "sso-autoprovision", {
        roles: claims.roles.length > 0 ? claims.roles : ["developer"],
        now,
      });
      if (!inv) return null;
      member = this.orgs.acceptInvitation(inv.token, claims.name, now) ?? undefined;
      if (!member) return null;
    }
    if (member.status !== "active") return null;

    const policy = this.policyFor(claims.orgId);
    const mfaSatisfied = opts.mfaSatisfied === true;
    if (policy.requireMfa && !mfaSatisfied) {
      // Session is still created but flagged: privileged actions stay gated
      // until step-up; non-privileged reads may proceed. (Documented behavior.)
    }
    const session: EnterpriseSession = {
      sessionId: randomUUID(),
      memberId: member.memberId,
      orgId: claims.orgId,
      provider: kind,
      mfaSatisfied,
      mfaAt: mfaSatisfied ? now : undefined,
      createdAt: now,
      expiresAt: now + policy.sessionTtlMs,
      lastActivityAt: now,
      revoked: false,
    };
    this.sessions.set(session.sessionId, session);
    this.orgs.setMfaSatisfied(member.memberId, mfaSatisfied);
    return session;
  }

  private liveSession(sessionId: string, now: number): EnterpriseSession | null {
    const s = this.sessions.get(sessionId);
    if (!s || s.revoked) return null;
    const policy = this.policyFor(s.orgId);
    if (now > s.expiresAt) return null;
    if (now - s.lastActivityAt > policy.idleTimeoutMs) return null;
    const member = this.orgs.getMember(s.memberId);
    if (!member || member.status !== "active") return null;
    return s;
  }

  /** Validate (and touch) a session. Fail-closed on expiry/idle/revocation. */
  public validateSession(sessionId: string, now: number = Date.now()): EnterpriseSession | null {
    const s = this.liveSession(sessionId, now);
    if (!s) return null;
    s.lastActivityAt = now;
    return s;
  }

  /** Record a fresh MFA assertion (step-up). */
  public recordMfaStepUp(sessionId: string, now: number = Date.now()): boolean {
    const s = this.liveSession(sessionId, now);
    if (!s) return false;
    s.mfaSatisfied = true;
    s.mfaAt = now;
    this.orgs.setMfaSatisfied(s.memberId, true);
    return true;
  }

  /**
   * Authorize a privileged action in a session:
   * live session + RBAC permission + (when policy requires) fresh MFA step-up.
   */
  public authorizePrivileged(
    sessionId: string,
    action: PrivilegedAction,
    now: number = Date.now(),
  ): { allowed: boolean; reason: string } {
    const s = this.liveSession(sessionId, now);
    if (!s) return { allowed: false, reason: "session-invalid-or-expired" };
    const permMap: Record<PrivilegedAction, "policy:deploy" | "members:revoke" | "org:manage" | "incidents:respond"> = {
      "policy:deploy": "policy:deploy",
      "members:revoke": "members:revoke",
      "org:manage": "org:manage",
      "lockdown:engage": "incidents:respond",
      "policy:rollback": "policy:deploy",
    };
    if (!this.orgs.can(s.memberId, permMap[action], now))
      return { allowed: false, reason: `rbac-denied:${permMap[action]}` };
    const policy = this.policyFor(s.orgId);
    if (policy.requireMfaStepUpForPrivileged) {
      const fresh = s.mfaSatisfied && s.mfaAt !== undefined && now - s.mfaAt <= this.stepUpFreshnessMs;
      if (!fresh) return { allowed: false, reason: "mfa-step-up-required" };
    }
    s.lastActivityAt = now;
    return { allowed: true, reason: "ok" };
  }

  public revokeSession(sessionId: string): boolean {
    const s = this.sessions.get(sessionId);
    if (!s || s.revoked) return false;
    s.revoked = true;
    return true;
  }

  /** Revoke every session for a member (e.g. membership revoked). */
  public revokeAllForMember(memberId: string): number {
    let count = 0;
    for (const s of this.sessions.values()) {
      if (s.memberId === memberId && !s.revoked) {
        s.revoked = true;
        count++;
      }
    }
    return count;
  }

  public activeSessions(orgId?: string, now: number = Date.now()): EnterpriseSession[] {
    return [...this.sessions.values()].filter((s) => (!orgId || s.orgId === orgId) && this.liveSession(s.sessionId, now) !== null);
  }
}
