# AgentShield Phase 2 — Agent Identity and Access Management

Phase 2 gives every AI agent a verifiable identity with independent
permissions, short-lived credentials, controlled multi-agent interaction,
and managed sessions. All layers fail closed.

## 6. Agent identity — `src/agent-identity.ts`

`AgentIdentityRegistry` manages per-agent Ed25519 identities:

- **Registration** with a fresh keypair; unique UUID, owner/team tracking.
- **Authentication**: single-use challenge-response (`issueChallenge` /
  `signChallenge` / `verifyChallenge`); signatures verify against the
  registered public key (`verifySignature`).
- **Lifecycle**: `pending → active → suspended → active`, plus terminal
  `revoked` (revoked identities never authenticate again) and key rotation.
- **Policy**: allowed scopes, max session TTL, allowed projects — enforced
  via `constrainScopes()` and `canAccessProject()`.
- **History**: append-only registration/lifecycle/auth-failure log per agent.

## 7. JIT credentials — `src/jit-credentials.ts`

`JitCredentialStore` issues short-lived, scoped credentials:

- TTL capped by the identity policy; scopes intersected with the policy.
- **Secure injection**: the store keeps only an HMAC fingerprint; the real
  secret is materialized at redemption via an `ISecretManager` — in-memory
  by default, or broker-backed (`BrokerBackedSecretManager`) over the
  existing `DistributedKeyBroker` (Vault/KMS/local).
- **Rotation** revokes the predecessor instantly; **expiry** auto-revokes;
  `maxUses` exhausts; `revokeAllForAgent()` cascades on identity revocation.
- Full audit trail: issued / redeemed / expired / revoked / rotated /
  redeem-denied.
- Redemption re-checks identity liveness and the fingerprint (tamper
  tripwire), fail-closed throughout.

## 8. Multi-agent security — `src/multi-agent.ts`

`MultiAgentSecurity` controls agent-to-agent interaction:

- **Authentication**: Ed25519-signed message envelopes verified against the
  identity registry; tampered envelopes and inactive senders are rejected.
- **Communication policies**: specificity precedence (exact pair > wildcard),
  ties deny, no match denies.
- **Delegation**: orchestrators delegate a *subset* of their own scopes for
  a bounded TTL and bounded depth (default 3 hops). Scope-escalation
  attempts, over-TTL grants, and depth overflow are denied. Revocation
  cascades to all descendants.
- **Leakage prevention**: messages carrying secrets or protected credential
  paths are rejected; `sanitizeSharedContext()` redacts shared context
  before it crosses agents using the core redactor.
- **Monitoring**: append-only inter-agent activity log.

## 9. Sessions — `src/agent-sessions.ts`

`AgentSessionRegistry` binds authenticated agents to scoped sessions:

- Session creation requires an active identity and project authorization;
  TTL capped by identity policy; scopes intersected with policy.
- **Fail-closed concurrency cap** per agent (new sessions denied, never
  silently evicting).
- Expiry on TTL and idle timeout; termination revokes the attached JIT
  credential; `terminateAllForAgent()` cascades on identity revocation.
- `authorizeInSession()` combines session validation, scope checks, and
  the Phase 1 permission engine.
- **Suspicious-session detection**: activity bursts, scope-escalation
  attempts, failed-auth bursts, and inactive-identity use are flagged.
- Per-session isolation: independent permission snapshots and event logs.

Covered by `tests/phase2-identity.test.ts` (13 tests).
