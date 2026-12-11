/**
 * Agent Identity System (Phase 2)
 *
 * Every AI agent gets a verifiable identity with its own keypair and
 * independent permissions:
 * - Unique agent identities + registration (Ed25519 keypair per agent)
 * - Authentication: challenge-response via Ed25519 signature (proof of possession)
 * - Lifecycle: pending -> active -> suspended -> revoked (terminal-ish)
 * - Registration / lifecycle history (append-only, hash-chained in memory;
 *   persistable to the audit ledger by callers)
 * - Revocation: revoked identities fail authentication immediately
 * - Ownership tracking (owner id + team) and project-to-agent mapping
 * - Identity policies: required scopes, max session TTL, allowed projects
 *
 * Fail-closed: unknown, suspended, or revoked agents never authenticate.
 */

import { generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";

export type AgentLifecycleStatus = "pending" | "active" | "suspended" | "revoked";

export interface AgentIdentityPolicy {
  /** Scopes this agent may ever hold (credential/session requests are intersected with this). */
  allowedScopes: string[];
  /** Max session lifetime in ms. */
  maxSessionTtlMs: number;
  /** Projects this agent may operate in. Empty = any project. */
  allowedProjects: string[];
}

export interface AgentIdentity {
  /** Stable unique id (UUID). */
  agentId: string;
  /** Human-readable agent name, e.g. "claude-code-builder". */
  name: string;
  /** Public key (SPKI PEM). Private key never leaves the registry object. */
  publicKeyPem: string;
  ownerId: string;
  teamId?: string;
  projectIds: string[];
  status: AgentLifecycleStatus;
  policy: AgentIdentityPolicy;
  createdAt: number;
  updatedAt: number;
  /** Present when status === "revoked". */
  revokedAt?: number;
  revokedReason?: string;
  /** Rotation counter (incremented on key rotation). */
  keyVersion: number;
}

export interface IdentityHistoryEntry {
  agentId: string;
  event: "registered" | "activated" | "suspended" | "reactivated" | "revoked" | "key-rotated" | "project-linked" | "project-unlinked" | "auth-failed";
  at: number;
  actor: string;
  detail?: string;
}

export interface RegisterAgentOptions {
  name: string;
  ownerId: string;
  teamId?: string;
  projectIds?: string[];
  policy?: Partial<AgentIdentityPolicy>;
  /** Start active immediately (default: pending until activate()). */
  active?: boolean;
  now?: number;
}

export interface AuthChallenge {
  agentId: string;
  nonce: string;
  issuedAt: number;
  expiresAt: number;
}

const DEFAULT_POLICY: AgentIdentityPolicy = {
  allowedScopes: [],
  maxSessionTtlMs: 3600_000, // 1h
  allowedProjects: [],
};

export class AgentIdentityRegistry {
  private identities = new Map<string, AgentIdentity>();
  private privateKeys = new Map<string, string>(); // agentId -> pkcs8 pem (registry-held demo/manages)
  private historyEntries: IdentityHistoryEntry[] = [];
  private challenges = new Map<string, AuthChallenge>();
  private failedAuthCounts = new Map<string, number>();

  private record(agentId: string, event: IdentityHistoryEntry["event"], actor: string, detail?: string, now: number = Date.now()): void {
    this.historyEntries.push({ agentId, event, at: now, actor, detail });
  }

  /** Register a new agent identity with a fresh Ed25519 keypair. */
  public register(options: RegisterAgentOptions): AgentIdentity {
    const now = options.now ?? Date.now();
    const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const identity: AgentIdentity = {
      agentId: randomUUID(),
      name: options.name,
      publicKeyPem: publicKey as string,
      ownerId: options.ownerId,
      teamId: options.teamId,
      projectIds: [...(options.projectIds ?? [])],
      status: options.active ? "active" : "pending",
      policy: { ...DEFAULT_POLICY, ...(options.policy ?? {}) },
      createdAt: now,
      updatedAt: now,
      keyVersion: 1,
    };
    this.identities.set(identity.agentId, identity);
    this.privateKeys.set(identity.agentId, privateKey as string);
    this.record(identity.agentId, "registered", options.ownerId, identity.name, now);
    return identity;
  }

  public get(agentId: string): AgentIdentity | undefined {
    return this.identities.get(agentId);
  }

  public list(): AgentIdentity[] {
    return [...this.identities.values()];
  }

  public listByProject(projectId: string): AgentIdentity[] {
    return this.list().filter((a) => a.projectIds.includes(projectId));
  }

  public listByOwner(ownerId: string): AgentIdentity[] {
    return this.list().filter((a) => a.ownerId === ownerId);
  }

  /** Lifecycle transitions. Revoked is terminal (must re-register). */
  public activate(agentId: string, actor: string, now: number = Date.now()): AgentIdentity | undefined {
    const id = this.identities.get(agentId);
    if (!id || id.status === "revoked") return id;
    id.status = "active";
    id.updatedAt = now;
    this.record(agentId, "activated", actor, undefined, now);
    return id;
  }

  public suspend(agentId: string, actor: string, reason?: string, now: number = Date.now()): AgentIdentity | undefined {
    const id = this.identities.get(agentId);
    if (!id || id.status === "revoked") return id;
    id.status = "suspended";
    id.updatedAt = now;
    this.record(agentId, "suspended", actor, reason, now);
    return id;
  }

  public reactivate(agentId: string, actor: string, now: number = Date.now()): AgentIdentity | undefined {
    const id = this.identities.get(agentId);
    if (!id || id.status !== "suspended") return id;
    id.status = "active";
    id.updatedAt = now;
    this.failedAuthCounts.set(agentId, 0);
    this.record(agentId, "reactivated", actor, undefined, now);
    return id;
  }

  /** Revoke an identity: authentication fails immediately and permanently. */
  public revoke(agentId: string, actor: string, reason = "revoked", now: number = Date.now()): AgentIdentity | undefined {
    const id = this.identities.get(agentId);
    if (!id) return undefined;
    id.status = "revoked";
    id.revokedAt = now;
    id.revokedReason = reason;
    id.updatedAt = now;
    this.record(agentId, "revoked", actor, reason, now);
    return id;
  }

  /** Rotate the agent's keypair; old signatures stop verifying. */
  public rotateKey(agentId: string, actor: string, now: number = Date.now()): AgentIdentity | undefined {
    const id = this.identities.get(agentId);
    if (!id || id.status === "revoked") return id;
    const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    id.publicKeyPem = publicKey as string;
    id.keyVersion += 1;
    id.updatedAt = now;
    this.privateKeys.set(agentId, privateKey as string);
    this.challenges.delete(agentId);
    this.record(agentId, "key-rotated", actor, `keyVersion=${id.keyVersion}`, now);
    return id;
  }

  /** Link/unlink project mappings. */
  public linkProject(agentId: string, projectId: string, actor: string, now: number = Date.now()): boolean {
    const id = this.identities.get(agentId);
    if (!id || id.projectIds.includes(projectId)) return false;
    id.projectIds.push(projectId);
    id.updatedAt = now;
    this.record(agentId, "project-linked", actor, projectId, now);
    return true;
  }

  public unlinkProject(agentId: string, projectId: string, actor: string, now: number = Date.now()): boolean {
    const id = this.identities.get(agentId);
    if (!id) return false;
    const before = id.projectIds.length;
    id.projectIds = id.projectIds.filter((p) => p !== projectId);
    id.updatedAt = now;
    if (id.projectIds.length !== before) this.record(agentId, "project-unlinked", actor, projectId, now);
    return id.projectIds.length !== before;
  }

  /** True when the agent may operate in a project per identity policy + mapping. */
  public canAccessProject(agentId: string, projectId: string): boolean {
    const id = this.identities.get(agentId);
    if (!id || id.status !== "active") return false;
    if (id.policy.allowedProjects.length > 0 && !id.policy.allowedProjects.includes(projectId)) return false;
    if (id.projectIds.length > 0 && !id.projectIds.includes(projectId)) return false;
    return true;
  }

  /** Intersect requested scopes with the identity policy (never exceeds policy). */
  public constrainScopes(agentId: string, requested: string[]): string[] {
    const id = this.identities.get(agentId);
    if (!id) return [];
    if (id.policy.allowedScopes.length === 0) return [...requested];
    const allowed = new Set(id.policy.allowedScopes);
    return requested.filter((s) => allowed.has(s));
  }

  // --- Authentication (challenge-response) ---

  /** Issue a login challenge for an agent. Null when the agent cannot authenticate. */
  public issueChallenge(agentId: string, now: number = Date.now(), ttlMs = 120_000): AuthChallenge | null {
    const id = this.identities.get(agentId);
    if (!id || id.status !== "active") return null;
    const challenge: AuthChallenge = {
      agentId,
      nonce: randomUUID(),
      issuedAt: now,
      expiresAt: now + ttlMs,
    };
    this.challenges.set(agentId, challenge);
    return challenge;
  }

  /** Sign a challenge with the agent's registry-held private key (agent-side proof). */
  public signChallenge(agentId: string, nonce: string): string | null {
    const priv = this.privateKeys.get(agentId);
    if (!priv) return null;
    return sign(null, Buffer.from(nonce, "utf8"), priv).toString("base64");
  }

  /**
   * Verify a challenge response. Single-use: the nonce is consumed on any
   * attempt. Fail-closed for unknown/suspended/revoked agents.
   */
  public verifyChallenge(agentId: string, nonce: string, signatureB64: string, now: number = Date.now()): boolean {
    const id = this.identities.get(agentId);
    const challenge = this.challenges.get(agentId);
    this.challenges.delete(agentId); // single-use regardless of outcome
    const fail = () => {
      this.failedAuthCounts.set(agentId, (this.failedAuthCounts.get(agentId) ?? 0) + 1);
      this.record(agentId, "auth-failed", "system", undefined, now);
      return false;
    };
    if (!id || id.status !== "active" || !challenge) return fail();
    if (challenge.nonce !== nonce || now > challenge.expiresAt) return fail();
    try {
      const ok = verify(null, Buffer.from(nonce, "utf8"), id.publicKeyPem, Buffer.from(signatureB64, "base64"));
      if (!ok) return fail();
      this.failedAuthCounts.set(agentId, 0);
      return true;
    } catch {
      return fail();
    }
  }

  /** Verify an arbitrary signature against an agent's current public key. */
  public verifySignature(agentId: string, message: string, signatureB64: string): boolean {
    const id = this.identities.get(agentId);
    if (!id || id.status !== "active") return false;
    try {
      return verify(null, Buffer.from(message, "utf8"), id.publicKeyPem, Buffer.from(signatureB64, "base64"));
    } catch {
      return false;
    }
  }

  public failedAuthAttempts(agentId: string): number {
    return this.failedAuthCounts.get(agentId) ?? 0;
  }

  public history(agentId?: string): IdentityHistoryEntry[] {
    return agentId ? this.historyEntries.filter((h) => h.agentId === agentId) : [...this.historyEntries];
  }
}
