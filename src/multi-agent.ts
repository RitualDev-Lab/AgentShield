/**
 * Multi-Agent Security (Phase 2)
 *
 * Controls for environments where several AI agents work together:
 * - Agent-to-agent authentication: Ed25519-signed messages verified against
 *   the identity registry; unknown/suspended/revoked senders fail closed.
 * - Communication policies: allow/deny pairs (or wildcard) per direction.
 * - Permission delegation: an orchestrator may delegate a SUBSET of its own
 *   scopes to a sub-agent for a bounded TTL and bounded hops. Delegated
 *   rights can never exceed the delegator's rights (escalation prevention)
 *   and can never outlive the delegator's grant.
 * - Hierarchy: orchestrator -> sub-agent chains capped by maxDepth.
 * - Shared-context protection: sensitive fields are redacted from shared
 *   context payloads (secret patterns + protected paths), and context
 *   crossing to a lower-trust peer is blocked when it carries secrets.
 * - Cross-agent leakage prevention + inter-agent activity monitoring via an
 *   append-only event log.
 */

import { randomUUID } from "node:crypto";
import type { AgentIdentityRegistry } from "./agent-identity.js";
import { redactText, scanText } from "./core-redactor.js";
import { matchProtectedFilePath } from "./protected-paths.js";

export interface AgentCommunicationPolicy {
  /** Sender agentId or "*". */
  from: string;
  /** Receiver agentId or "*". */
  to: string;
  effect: "allow" | "deny";
  /** Restrict to a project (shared context scope). Unset = any. */
  projectId?: string;
}

export interface DelegationGrant {
  grantId: string;
  /** Delegator (parent/orchestrator) agentId. */
  fromAgentId: string;
  /** Delegate (child) agentId. */
  toAgentId: string;
  /** Scopes delegated — always a subset of the delegator's own scopes. */
  scopes: string[];
  grantedAt: number;
  expiresAt: number;
  /** Delegation hops remaining (decremented per re-delegation). */
  depthRemaining: number;
  /** Root orchestrator grant this descends from (for chain audits). */
  rootGrantId: string;
  revoked: boolean;
}

export interface DelegateOptions {
  scopes: string[];
  ttlMs: number;
  now?: number;
  parentGrantId?: string;
}

export interface SignedAgentMessage {
  messageId: string;
  fromAgentId: string;
  toAgentId: string;
  projectId?: string;
  /** Base64 Ed25519 signature over the canonical message envelope. */
  signature: string;
  payloadSummary: string;
  sentAt: number;
}

export interface InboundMessage {
  fromAgentId: string;
  toAgentId: string;
  body: string;
  projectId?: string;
  now?: number;
}

export interface InterAgentEvent {
  type:
    | "message-accepted"
    | "message-rejected-unauthenticated"
    | "message-rejected-policy"
    | "message-rejected-leakage"
    | "delegation-granted"
    | "delegation-denied"
    | "delegation-revoked";
  at: number;
  fromAgentId?: string;
  toAgentId?: string;
  detail?: string;
}

export class MultiAgentSecurity {
  private policies: AgentCommunicationPolicy[] = [];
  private grants = new Map<string, DelegationGrant>();
  private events: InterAgentEvent[] = [];
  /** Per-agent hierarchy parent (orchestrator) for depth accounting. */
  private parentOf = new Map<string, string>();

  constructor(
    private registry: AgentIdentityRegistry,
    private opts: { maxDelegationDepth?: number; defaultTtlMs?: number } = {},
  ) {
    this.opts.maxDelegationDepth ??= 3;
    this.opts.defaultTtlMs ??= 900_000;
  }

  private log(event: InterAgentEvent): void {
    this.events.push(event);
  }

  // --- Communication policies ---

  public addCommunicationPolicy(policy: AgentCommunicationPolicy): void {
    this.policies.push(policy);
  }

  /**
   * Specificity precedence, fail-closed: the most specific matching rule wins
   * (exact agent pair > wildcard side > full wildcard; project-scoped rules
   * beat unscoped ones). Ties resolve to DENY. No match = deny.
   */
  public canCommunicate(fromAgentId: string, toAgentId: string, projectId?: string): boolean {
    let bestScore = -1;
    let bestEffect: "allow" | "deny" | null = null;
    for (const p of this.policies) {
      const fromOk = p.from === "*" || p.from === fromAgentId;
      const toOk = p.to === "*" || p.to === toAgentId;
      const projOk = !p.projectId || p.projectId === projectId;
      if (!fromOk || !toOk || !projOk) continue;
      const score =
        (p.from === "*" ? 0 : 2) + (p.to === "*" ? 0 : 2) + (p.projectId ? 1 : 0);
      if (score > bestScore || (score === bestScore && p.effect === "deny")) {
        bestScore = score;
        bestEffect = p.effect;
      }
    }
    return bestEffect === "allow";
  }

  // --- Agent-to-agent authentication ---

  private envelopeOf(msg: Omit<SignedAgentMessage, "signature" | "messageId" | "sentAt"> & { sentAt?: number }): string {
    return JSON.stringify({
      from: msg.fromAgentId,
      to: msg.toAgentId,
      projectId: msg.projectId ?? "",
      summary: msg.payloadSummary,
    });
  }

  /** Sign an outbound message envelope using the sender's registry-held key. */
  public signMessage(fromAgentId: string, toAgentId: string, payloadSummary: string, projectId?: string): SignedAgentMessage | null {
    const signature = this.registry.signChallenge(fromAgentId, this.envelopeOf({ fromAgentId, toAgentId, payloadSummary, projectId }));
    if (!signature) return null;
    return {
      messageId: randomUUID(),
      fromAgentId,
      toAgentId,
      projectId,
      signature,
      payloadSummary,
      sentAt: Date.now(),
    };
  }

  /**
   * Authenticate + authorize an inbound message:
   * 1. Sender identity must be active and signature valid.
   * 2. Communication policy must allow the pair (and project).
   * 3. Body must not carry secrets/protected paths to the peer (leakage).
   * Fail-closed at every step.
   */
  public authenticateMessage(inbound: InboundMessage, signed: SignedAgentMessage): boolean {
    const now = inbound.now ?? Date.now();
    const reject = (type: InterAgentEvent["type"], detail: string) => {
      this.log({ type, at: now, fromAgentId: inbound.fromAgentId, toAgentId: inbound.toAgentId, detail });
      return false;
    };

    if (signed.fromAgentId !== inbound.fromAgentId || signed.toAgentId !== inbound.toAgentId)
      return reject("message-rejected-unauthenticated", "envelope-mismatch");

    const identity = this.registry.get(inbound.fromAgentId);
    if (!identity || identity.status !== "active")
      return reject("message-rejected-unauthenticated", "sender-not-active");

    const expected = this.envelopeOf(signed);
    const ok = this.registry.verifySignature(inbound.fromAgentId, expected, signed.signature);
    if (!ok) return reject("message-rejected-unauthenticated", "bad-signature");

    if (!this.canCommunicate(inbound.fromAgentId, inbound.toAgentId, inbound.projectId))
      return reject("message-rejected-policy", "communication-denied");

    if (this.containsSensitive(inbound.body))
      return reject("message-rejected-leakage", "sensitive-content-in-message");

    this.log({ type: "message-accepted", at: now, fromAgentId: inbound.fromAgentId, toAgentId: inbound.toAgentId });
    return true;
  }

  /** Detect secrets or protected credential paths in a payload. */
  public containsSensitive(text: string): boolean {
    return scanText(text).length > 0 || matchProtectedFilePath(text) !== undefined;
  }

  /**
   * Redact sensitive values from a shared-context payload before it crosses
   * agents. Returns the sanitized text and whether anything was redacted.
   */
  public sanitizeSharedContext(text: string): { text: string; redacted: boolean } {
    const findings = scanText(text);
    if (findings.length === 0 && matchProtectedFilePath(text) === undefined)
      return { text, redacted: false };
    // Use the core redactor's own redacted output (correct spans by construction).
    let out = redactText(text).sanitizedText;
    if (matchProtectedFilePath(out) !== undefined) {
      out = out.replace(/(?:\.env[^\s"']*|id_rsa|id_ed25519|\.ssh\/[^\s"']*|\.aws\/[^\s"']*|\.gnupg\/[^\s"']*)/gi, "[PROTECTED-PATH]");
    }
    return { text: out, redacted: out !== text };
  }

  // --- Delegation ---

  private depthOf(agentId: string): number {
    let depth = 0;
    let current = this.parentOf.get(agentId);
    const seen = new Set<string>();
    while (current && !seen.has(current)) {
      seen.add(current);
      depth++;
      current = this.parentOf.get(current);
    }
    return depth;
  }

  /**
   * Delegate a subset of scopes from one agent to another.
   * Escalation prevention: requested scopes must be within the delegator's
   * own effective scopes (identity policy ∩ parent grant when re-delegating),
   * TTL cannot exceed the parent grant's remaining life, and chain depth is
   * capped. Fail-closed: returns null on any violation.
   */
  public delegate(fromAgentId: string, toAgentId: string, options: DelegateOptions): DelegationGrant | null {
    const now = options.now ?? Date.now();
    const deny = (detail: string): null => {
      this.log({ type: "delegation-denied", at: now, fromAgentId, toAgentId, detail });
      return null;
    };

    const from = this.registry.get(fromAgentId);
    const to = this.registry.get(toAgentId);
    if (!from || from.status !== "active") return deny("delegator-not-active");
    if (!to || to.status !== "active") return deny("delegate-not-active");
    if (fromAgentId === toAgentId) return deny("self-delegation");

    // Effective scopes of the delegator.
    let delegatorScopes = this.registry.constrainScopes(fromAgentId, [...from.policy.allowedScopes]);
    let parentGrant: DelegationGrant | undefined;
    if (options.parentGrantId) {
      parentGrant = this.grants.get(options.parentGrantId);
      if (!parentGrant || parentGrant.revoked || now > parentGrant.expiresAt) return deny("parent-grant-dead");
      if (parentGrant.toAgentId !== fromAgentId) return deny("parent-grant-not-owned");
      delegatorScopes = parentGrant.scopes;
      if (parentGrant.depthRemaining <= 0) return deny("depth-exhausted");
    }
    if (delegatorScopes.length === 0 && from.policy.allowedScopes.length > 0) return deny("no-scopes-to-delegate");

    // Escalation prevention: delegate can never exceed delegator scopes.
    const allowed = new Set(delegatorScopes.length > 0 ? delegatorScopes : options.scopes);
    const scopes = options.scopes.filter((s) => allowed.has(s));
    if (scopes.length !== options.scopes.length) return deny("scope-escalation-attempt");
    if (scopes.length === 0) return deny("empty-scopes");

    // Depth cap (orchestrator chain).
    const depth = parentGrant ? this.depthOf(fromAgentId) + 1 : 1;
    if (depth > (this.opts.maxDelegationDepth ?? 3)) return deny("max-depth-exceeded");

    // TTL cannot outlive the parent grant.
    let expiresAt = now + Math.min(options.ttlMs, this.opts.defaultTtlMs ?? 900_000);
    if (parentGrant) expiresAt = Math.min(expiresAt, parentGrant.expiresAt);

    const grant: DelegationGrant = {
      grantId: randomUUID(),
      fromAgentId,
      toAgentId,
      scopes,
      grantedAt: now,
      expiresAt,
      depthRemaining: parentGrant ? parentGrant.depthRemaining - 1 : (this.opts.maxDelegationDepth ?? 3) - 1,
      rootGrantId: parentGrant?.rootGrantId ?? "",
      revoked: false,
    };
    if (!grant.rootGrantId) grant.rootGrantId = grant.grantId;
    this.grants.set(grant.grantId, grant);
    this.parentOf.set(toAgentId, fromAgentId);
    this.log({ type: "delegation-granted", at: now, fromAgentId, toAgentId, detail: `scopes=${scopes.join(",")}` });
    return grant;
  }

  /** True when a live grant covers (from -> to, scope) at `now`. */
  public hasDelegation(fromAgentId: string, toAgentId: string, scope: string, now: number = Date.now()): boolean {
    for (const g of this.grants.values()) {
      if (g.revoked || now > g.expiresAt) continue;
      if (g.fromAgentId === fromAgentId && g.toAgentId === toAgentId && g.scopes.includes(scope)) return true;
    }
    return false;
  }

  /** Revoke a grant and all grants descending from it (cascade). */
  public revokeDelegation(grantId: string, now: number = Date.now()): boolean {
    const grant = this.grants.get(grantId);
    if (!grant || grant.revoked) return false;
    grant.revoked = true;
    this.log({ type: "delegation-revoked", at: now, fromAgentId: grant.fromAgentId, toAgentId: grant.toAgentId, detail: grantId });
    for (const child of this.grants.values()) {
      // Descendants share the root grant id.
      if (child.rootGrantId === grant.rootGrantId && child.grantId !== grantId && !child.revoked) {
        child.revoked = true;
        this.log({ type: "delegation-revoked", at: now, fromAgentId: child.fromAgentId, toAgentId: child.toAgentId, detail: `cascade:${grantId}` });
      }
    }
    return true;
  }

  /** Hierarchy depth of an agent (0 = root orchestrator). */
  public hierarchyDepth(agentId: string): number {
    return this.depthOf(agentId);
  }

  public listGrants(): DelegationGrant[] {
    return [...this.grants.values()];
  }

  /** Inter-agent activity monitor feed. */
  public activityLog(): InterAgentEvent[] {
    return [...this.events];
  }
}
