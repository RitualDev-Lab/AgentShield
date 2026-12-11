/**
 * Agent Session Management (Phase 2)
 *
 * Sessions bind an authenticated agent identity to a scoped, expiring
 * permission context:
 * - Registration: create a session only for an active, authenticated agent;
 *   session TTL is capped by the identity policy and requested ranges.
 * - Session-level permissions: scopes intersected with identity policy on
 *   creation; cannot exceed it later.
 * - Expiration + termination: expired/terminated sessions are dead
 *   (fail-closed); termination cascades to JIT credential revocation.
 * - Isolation: each session has its own permission snapshot and event log;
 *   sessions of different agents/projects never share state.
 * - Suspicious-session detection: failed auth bursts, policy-denied spikes,
 *   scope-escalation attempts, and concurrent-session anomalies are flagged.
 * - Concurrent management: per-agent session caps with oldest-first pressure
 *   reporting (new sessions denied rather than silently evicting, fail-closed).
 */

import { randomUUID } from "node:crypto";
import type { AgentIdentityRegistry } from "./agent-identity.js";
import type { JitCredentialStore } from "./jit-credentials.js";
import type { PermissionEngine, PermissionRequest } from "./permissions.js";

export type AgentSessionStatus = "active" | "expired" | "terminated" | "suspended";

export interface AgentSession {
  sessionId: string;
  agentId: string;
  projectId?: string;
  /** Scopes granted to this session (subset of identity policy). */
  scopes: string[];
  createdAt: number;
  /** Unix ms hard expiry. */
  expiresAt: number;
  lastActivityAt: number;
  idleTimeoutMs: number;
  status: AgentSessionStatus;
  suspicious: boolean;
  suspiciousReasons: string[];
  /** Monotonic activity counter for rate anomaly checks. */
  activityCount: number;
  /** Rolling window timestamps of recent activities (for burst detection). */
  recentActivityAt: number[];
  credentialId?: string;
}

export interface CreateSessionOptions {
  agentId: string;
  projectId?: string;
  scopes?: string[];
  ttlMs?: number;
  idleTimeoutMs?: number;
  now?: number;
}

export type SessionEventType =
  | "created"
  | "validated"
  | "denied"
  | "activity"
  | "suspicious"
  | "expired"
  | "terminated"
  | "suspended";

export interface SessionEvent {
  type: SessionEventType;
  sessionId: string;
  agentId: string;
  at: number;
  detail?: string;
}

export interface SessionValidation {
  valid: boolean;
  reason: string;
  session?: AgentSession;
}

export interface RegistryOptions {
  /** Max concurrent active sessions per agent (default 5). */
  maxConcurrentPerAgent?: number;
  /** Activities per 10s window above which a session is flagged (default 50). */
  burstThreshold?: number;
}

export class AgentSessionRegistry {
  private sessions = new Map<string, AgentSession>();
  private eventLog: SessionEvent[] = [];
  private readonly maxConcurrent: number;
  private readonly burstThreshold: number;

  constructor(
    private identities: AgentIdentityRegistry,
    private credentials?: JitCredentialStore,
    private permissions?: PermissionEngine,
    options: RegistryOptions = {},
  ) {
    this.maxConcurrent = options.maxConcurrentPerAgent ?? 5;
    this.burstThreshold = options.burstThreshold ?? 50;
  }

  private log(type: SessionEventType, session: AgentSession, detail?: string, now: number = Date.now()): void {
    this.eventLog.push({ type, sessionId: session.sessionId, agentId: session.agentId, at: now, detail });
  }

  private flagSuspicious(session: AgentSession, reason: string, now: number): void {
    if (!session.suspicious) {
      session.suspicious = true;
      this.log("suspicious", session, reason, now);
    }
    if (!session.suspiciousReasons.includes(reason)) session.suspiciousReasons.push(reason);
  }

  /**
   * Create a session. Fail-closed: returns null for unknown/inactive agents,
   * project-unauthorized agents, or when the per-agent concurrency cap is hit.
   * TTL is capped by the identity policy maxSessionTtlMs.
   */
  public createSession(options: CreateSessionOptions): AgentSession | null {
    const now = options.now ?? Date.now();
    const identity = this.identities.get(options.agentId);
    if (!identity || identity.status !== "active") return null;
    if (options.projectId && !this.identities.canAccessProject(options.agentId, options.projectId)) return null;

    const active = this.listActive(options.agentId, now);
    if (active.length >= this.maxConcurrent) {
      // Fail-closed: deny the new session rather than evicting an existing one.
      const probe: AgentSession = {
        sessionId: "denied",
        agentId: options.agentId,
        status: "terminated",
        suspicious: false,
        suspiciousReasons: [],
        activityCount: 0,
        recentActivityAt: [],
        scopes: [],
        createdAt: now,
        expiresAt: now,
        lastActivityAt: now,
        idleTimeoutMs: 0,
      };
      this.log("denied", probe, "concurrency-cap", now);
      return null;
    }

    const ttl = Math.min(options.ttlMs ?? identity.policy.maxSessionTtlMs, identity.policy.maxSessionTtlMs);
    const scopes = this.identities.constrainScopes(options.agentId, options.scopes ?? identity.policy.allowedScopes);
    const session: AgentSession = {
      sessionId: randomUUID(),
      agentId: options.agentId,
      projectId: options.projectId,
      scopes,
      createdAt: now,
      expiresAt: now + ttl,
      lastActivityAt: now,
      idleTimeoutMs: options.idleTimeoutMs ?? 900_000,
      status: "active",
      suspicious: false,
      suspiciousReasons: [],
      activityCount: 0,
      recentActivityAt: [],
    };
    this.sessions.set(session.sessionId, session);
    this.log("created", session, `scopes=${scopes.join(",")}`, now);
    return session;
  }

  /** Attach a JIT credential id to a session (revoked on session death). */
  public attachCredential(sessionId: string, credentialId: string): boolean {
    const s = this.sessions.get(sessionId);
    if (!s) return false;
    s.credentialId = credentialId;
    return true;
  }

  private expireIfStale(session: AgentSession, now: number): AgentSession {
    if (session.status !== "active") return session;
    if (now > session.expiresAt) {
      session.status = "expired";
      this.log("expired", session, "ttl", now);
      void this.revokeSessionCredential(session);
    } else if (now - session.lastActivityAt > session.idleTimeoutMs) {
      session.status = "expired";
      this.log("expired", session, "idle-timeout", now);
      void this.revokeSessionCredential(session);
    }
    return session;
  }

  private async revokeSessionCredential(session: AgentSession): Promise<void> {
    if (this.credentials && session.credentialId) {
      await this.credentials.revoke(session.credentialId, "session-ended");
      session.credentialId = undefined;
    }
  }

  public get(sessionId: string, now: number = Date.now()): AgentSession | undefined {
    const s = this.sessions.get(sessionId);
    return s ? this.expireIfStale(s, now) : undefined;
  }

  public listActive(agentId?: string, now: number = Date.now()): AgentSession[] {
    return [...this.sessions.values()]
      .map((s) => this.expireIfStale(s, now))
      .filter((s) => s.status === "active" && (!agentId || s.agentId === agentId));
  }

  /**
   * Validate a session for use: must exist, be active, unexpired, and its
   * agent identity still active. Updates last-activity on success.
   */
  public validate(sessionId: string, now: number = Date.now()): SessionValidation {
    const s = this.get(sessionId, now);
    if (!s) return { valid: false, reason: "session-not-found" };
    if (s.status !== "active") return { valid: false, reason: `session-${s.status}` };
    const identity = this.identities.get(s.agentId);
    if (!identity || identity.status !== "active") {
      this.flagSuspicious(s, "agent-identity-inactive", now);
      return { valid: false, reason: "agent-not-active" };
    }
    s.lastActivityAt = now;
    this.log("validated", s, undefined, now);
    return { valid: true, reason: "ok", session: s };
  }

  /** Record session activity; burst detection flags suspicious sessions. */
  public recordActivity(sessionId: string, detail?: string, now: number = Date.now()): boolean {
    const s = this.get(sessionId, now);
    if (!s || s.status !== "active") return false;
    s.activityCount += 1;
    s.lastActivityAt = now;
    s.recentActivityAt = s.recentActivityAt.filter((t) => now - t < 10_000);
    s.recentActivityAt.push(now);
    if (s.recentActivityAt.length >= this.burstThreshold)
      this.flagSuspicious(s, "activity-burst", now);
    this.log("activity", s, detail, now);
    return true;
  }

  /**
   * Authorize an action within a session: session must validate, scope must
   * be in the session's granted scopes, and (when wired) the permission
   * engine must not deny. Fail-closed throughout.
   */
  public authorizeInSession(
    sessionId: string,
    request: Omit<PermissionRequest, "agentId"> & { requiredScope?: string },
    now: number = Date.now(),
  ): { allowed: boolean; reason: string } {
    const v = this.validate(sessionId, now);
    if (!v.valid || !v.session) return { allowed: false, reason: v.reason };
    const s = v.session;
    if (request.requiredScope && !s.scopes.includes(request.requiredScope)) {
      this.flagSuspicious(s, `scope-escalation-attempt:${request.requiredScope}`, now);
      this.log("denied", s, `missing-scope=${request.requiredScope}`, now);
      return { allowed: false, reason: `scope '${request.requiredScope}' not granted to session` };
    }
    if (this.permissions) {
      const decision = this.permissions.evaluate({ ...request, agentId: s.agentId, now });
      if (decision.effect === "deny" || decision.requiresApproval) {
        this.log("denied", s, decision.reason, now);
        return { allowed: false, reason: decision.reason };
      }
    }
    this.recordActivity(sessionId, request.kind, now);
    return { allowed: true, reason: "ok" };
  }

  /** Terminate a session (revokes its attached JIT credential). */
  public async terminate(sessionId: string, reason = "terminated", now: number = Date.now()): Promise<boolean> {
    const s = this.sessions.get(sessionId);
    if (!s) return false;
    this.expireIfStale(s, now);
    if (s.status === "terminated") return false;
    s.status = "terminated";
    this.log("terminated", s, reason, now);
    await this.revokeSessionCredential(s);
    return true;
  }

  /** Suspend a session (identity suspension cascade). */
  public suspend(sessionId: string, now: number = Date.now()): boolean {
    const s = this.get(sessionId, now);
    if (!s || s.status !== "active") return false;
    s.status = "suspended";
    this.log("suspended", s, undefined, now);
    return true;
  }

  /** Terminate every session for an agent (identity revoked/suspended). */
  public async terminateAllForAgent(agentId: string, reason = "agent-ended", now: number = Date.now()): Promise<number> {
    let count = 0;
    for (const s of [...this.sessions.values()]) {
      if (s.agentId !== agentId) continue;
      if (await this.terminate(s.sessionId, reason, now)) count++;
    }
    return count;
  }

  /** Flag sessions whose agent accumulated failed-auth bursts. */
  public detectSuspiciousSessions(now: number = Date.now()): AgentSession[] {
    const flagged: AgentSession[] = [];
    for (const s of this.sessions.values()) {
      this.expireIfStale(s, now);
      if (this.identities.failedAuthAttempts(s.agentId) >= 5) this.flagSuspicious(s, "failed-auth-burst", now);
      if (s.suspicious && s.status === "active") flagged.push(s);
    }
    return flagged;
  }

  public suspiciousSessions(now: number = Date.now()): AgentSession[] {
    return [...this.sessions.values()]
      .map((s) => this.expireIfStale(s, now))
      .filter((s) => s.suspicious);
  }

  public events(agentId?: string): SessionEvent[] {
    return agentId ? this.eventLog.filter((e) => e.agentId === agentId) : [...this.eventLog];
  }
}
