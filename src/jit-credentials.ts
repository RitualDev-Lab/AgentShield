/**
 * Just-in-Time (JIT) Credentials (Phase 2)
 *
 * Short-lived, per-agent, scoped credentials that expire automatically:
 * - Issue: mint a credential bound to an agentId + scopes + TTL (fail-closed
 *   on unknown agents; scopes intersected with the identity policy).
 * - Secure injection: `materializeSecret()` hands the secret to the caller at
 *   use-time only; the store keeps an HMAC fingerprint, never plaintext.
 * - Expiration + automatic revocation on expiry/rotation/revocation.
 * - Rotation: issuing a replacement revokes the predecessor instantly.
 * - Usage tracking + audit trail of every issue/redeem/expire/revoke.
 * - Secret-manager seam: `ISecretManager` implemented over the existing
 *   `DistributedKeyBroker` (Vault/KMS/local) so real secrets can be fetched
 *   at redemption time instead of held in memory.
 *
 * Fail-closed: expired, revoked, rotated, or unknown credentials never redeem.
 */

import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { AgentIdentityRegistry } from "./agent-identity.js";
import type { DistributedKeyBroker } from "./distributed-key-broker.js";

export type JitCredentialStatus = "active" | "expired" | "revoked" | "rotated" | "exhausted";

export interface JitCredential {
  credentialId: string;
  agentId: string;
  /** Scopes granted (already intersected with the agent's identity policy). */
  scopes: string[];
  /** Owning project, when issued in a project context. */
  projectId?: string;
  status: JitCredentialStatus;
  issuedAt: number;
  /** Unix ms expiry — after this the credential is dead (auto-revoked). */
  expiresAt: number;
  /** Max redemptions (0 = unlimited until expiry). */
  maxUses: number;
  useCount: number;
  /** HMAC fingerprint of the secret (never the secret itself). */
  secretFingerprint: string;
  rotatedFrom?: string;
  revokedAt?: number;
  revokeReason?: string;
}

export interface JitIssueOptions {
  agentId: string;
  scopes: string[];
  projectId?: string;
  /** TTL in ms (default 15 min, capped by identity policy maxSessionTtlMs). */
  ttlMs?: number;
  maxUses?: number;
  now?: number;
}

export type JitAuditEventType = "issued" | "redeemed" | "expired" | "revoked" | "rotated" | "redeem-denied";

export interface JitAuditEntry {
  event: JitAuditEventType;
  credentialId: string;
  agentId: string;
  at: number;
  detail?: string;
}

/** Secret-manager seam: fetch the real secret value at redemption time. */
export interface ISecretManager {
  /** Mint (or fetch) the secret material for a credential fingerprint. */
  mintSecret(credential: JitCredential): Promise<string>;
  revokeSecret(credentialId: string): Promise<void>;
}

/** Default in-process secret manager: random secret per credential. */
export class InMemorySecretManager implements ISecretManager {
  private secrets = new Map<string, string>();

  public async mintSecret(credential: JitCredential): Promise<string> {
    const existing = this.secrets.get(credential.credentialId);
    if (existing) return existing;
    const secret = `asjit_${randomBytes(24).toString("base64url")}`;
    this.secrets.set(credential.credentialId, secret);
    return secret;
  }

  public async revokeSecret(credentialId: string): Promise<void> {
    this.secrets.delete(credentialId);
  }
}

/**
 * Secret manager backed by the existing DistributedKeyBroker
 * (HashiCorp Vault / AWS KMS / local air-gapped). Secrets are stored as
 * surrogates in the broker; redemption returns the broker's surrogate value.
 */
export class BrokerBackedSecretManager implements ISecretManager {
  constructor(private broker: DistributedKeyBroker) {}

  public async mintSecret(credential: JitCredential): Promise<string> {
    const mapping = await this.broker.getOrGenerateSurrogate(
      `jit:${credential.credentialId}:${credential.agentId}`,
      "generic",
    );
    return mapping.surrogateValue;
  }

  public async revokeSecret(_credentialId: string): Promise<void> {
    // Broker surrogates are append/versioned mappings; revocation is enforced
    // by the JIT store's status (fail-closed), so nothing to delete here.
  }
}

export class JitCredentialStore {
  private credentials = new Map<string, JitCredential>();
  private audit: JitAuditEntry[] = [];
  private fingerprintKey: Buffer;

  constructor(
    private registry: AgentIdentityRegistry,
    private secretManager: ISecretManager = new InMemorySecretManager(),
    fingerprintSecret = "agentshield-jit-fingerprint",
  ) {
    this.fingerprintKey = Buffer.from(fingerprintSecret, "utf8");
  }

  private fingerprint(credentialId: string, secret: string): string {
    return createHmac("sha256", this.fingerprintKey).update(`${credentialId}:${secret}`).digest("hex");
  }

  private record(event: JitAuditEventType, credential: JitCredential, detail?: string, now: number = Date.now()): void {
    this.audit.push({ event, credentialId: credential.credentialId, agentId: credential.agentId, at: now, detail });
  }

  /**
   * Issue a short-lived credential. Returns null (fail-closed) for unknown,
   * inactive, or project-unauthorized agents. TTL is capped by the agent's
   * identity policy; scopes are intersected with the policy.
   */
  public async issue(options: JitIssueOptions): Promise<{ credential: JitCredential; secret: string } | null> {
    const now = options.now ?? Date.now();
    const identity = this.registry.get(options.agentId);
    if (!identity || identity.status !== "active") return null;
    if (options.projectId && !this.registry.canAccessProject(options.agentId, options.projectId)) return null;

    const ttlCap = identity.policy.maxSessionTtlMs;
    const ttl = Math.min(options.ttlMs ?? 900_000, ttlCap);
    const scopes = this.registry.constrainScopes(options.agentId, options.scopes);

    const credential: JitCredential = {
      credentialId: randomUUID(),
      agentId: options.agentId,
      scopes,
      projectId: options.projectId,
      status: "active",
      issuedAt: now,
      expiresAt: now + ttl,
      maxUses: options.maxUses ?? 0,
      useCount: 0,
      secretFingerprint: "",
    };
    const secret = await this.secretManager.mintSecret(credential);
    credential.secretFingerprint = this.fingerprint(credential.credentialId, secret);
    this.credentials.set(credential.credentialId, credential);
    this.record("issued", credential, `scopes=${scopes.join(",")}`, now);
    return { credential, secret };
  }

  /**
   * Rotate: issue a replacement credential and immediately revoke the old
   * one. Returns null when the original cannot be rotated (dead/unknown).
   */
  public async rotate(
    credentialId: string,
    now: number = Date.now(),
  ): Promise<{ credential: JitCredential; secret: string } | null> {
    const old = this.credentials.get(credentialId);
    if (!old) return null;
    this.expireIfStale(old, now);
    if (old.status !== "active") return null;
    const issued = await this.issue({
      agentId: old.agentId,
      scopes: old.scopes,
      projectId: old.projectId,
      ttlMs: old.expiresAt - now,
      maxUses: old.maxUses,
      now,
    });
    if (!issued) return null;
    issued.credential.rotatedFrom = credentialId;
    old.status = "rotated";
    old.revokedAt = now;
    old.revokeReason = "rotated";
    this.record("rotated", old, `replaced-by=${issued.credential.credentialId}`, now);
    await this.secretManager.revokeSecret(credentialId);
    return issued;
  }

  /** Revoke a credential now (agent suspension/revocation cascades here). */
  public async revoke(credentialId: string, reason = "revoked", now: number = Date.now()): Promise<boolean> {
    const cred = this.credentials.get(credentialId);
    if (!cred) return false;
    this.expireIfStale(cred, now);
    if (cred.status !== "active") return false;
    cred.status = "revoked";
    cred.revokedAt = now;
    cred.revokeReason = reason;
    this.record("revoked", cred, reason, now);
    await this.secretManager.revokeSecret(credentialId);
    return true;
  }

  /** Revoke every live credential for an agent (e.g. identity revoked). */
  public async revokeAllForAgent(agentId: string, reason = "agent-revoked", now: number = Date.now()): Promise<number> {
    let count = 0;
    for (const cred of this.credentials.values()) {
      if (cred.agentId !== agentId) continue;
      if (await this.revoke(cred.credentialId, reason, now)) count++;
    }
    return count;
  }

  private expireIfStale(cred: JitCredential, now: number): JitCredential {
    if (cred.status === "active" && now > cred.expiresAt) {
      cred.status = "expired";
      this.record("expired", cred, undefined, now);
    }
    return cred;
  }

  public get(credentialId: string, now: number = Date.now()): JitCredential | undefined {
    const cred = this.credentials.get(credentialId);
    return cred ? this.expireIfStale(cred, now) : undefined;
  }

  public listForAgent(agentId: string, now: number = Date.now()): JitCredential[] {
    return [...this.credentials.values()]
      .filter((c) => c.agentId === agentId)
      .map((c) => this.expireIfStale(c, now));
  }

  /** True when a credential is live and covers the requested scope. */
  public isUsable(credentialId: string, requiredScope?: string, now: number = Date.now()): boolean {
    const cred = this.get(credentialId, now);
    if (!cred || cred.status !== "active") return false;
    if (requiredScope && !cred.scopes.includes(requiredScope)) return false;
    if (cred.maxUses > 0 && cred.useCount >= cred.maxUses) return false;
    return true;
  }

  /**
   * Redeem a credential: verify live + scope, count the use, and return the
   * secret material via the secret manager. Fail-closed on any dead state.
   * HMAC fingerprint is re-verified against the minted secret (rotation /
   * tamper tripwire).
   */
  public async redeem(
    credentialId: string,
    requiredScope?: string,
    now: number = Date.now(),
  ): Promise<string | null> {
    const cred = this.get(credentialId, now);
    if (!cred || cred.status !== "active") {
      if (cred) this.record("redeem-denied", cred, `status=${cred.status}`, now);
      return null;
    }
    if (requiredScope && !cred.scopes.includes(requiredScope)) {
      this.record("redeem-denied", cred, `missing-scope=${requiredScope}`, now);
      return null;
    }
    if (cred.maxUses > 0 && cred.useCount >= cred.maxUses) {
      cred.status = "exhausted";
      this.record("redeem-denied", cred, "max-uses-reached", now);
      return null;
    }
    // Identity must still be active at redemption time.
    const identity = this.registry.get(cred.agentId);
    if (!identity || identity.status !== "active") {
      this.record("redeem-denied", cred, "agent-not-active", now);
      return null;
    }
    const secret = await this.secretManager.mintSecret(cred);
    const presented = this.fingerprint(cred.credentialId, secret);
    const a = Buffer.from(presented);
    const b = Buffer.from(cred.secretFingerprint);
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      this.record("redeem-denied", cred, "fingerprint-mismatch", now);
      return null;
    }
    cred.useCount += 1;
    if (cred.maxUses > 0 && cred.useCount >= cred.maxUses) cred.status = "exhausted";
    this.record("redeemed", cred, requiredScope, now);
    return secret;
  }

  public auditTrail(agentId?: string): JitAuditEntry[] {
    return agentId ? this.audit.filter((a) => a.agentId === agentId) : [...this.audit];
  }
}
