import assert from "node:assert";
import { describe, it } from "node:test";
import {
  AgentIdentityRegistry,
  AgentSessionRegistry,
  BrokerBackedSecretManager,
  DistributedKeyBroker,
  JitCredentialStore,
  MultiAgentSecurity,
  PermissionEngine,
  type ProjectPermissionPolicy,
} from "../src/index.js";

function activeAgent(
  registry: AgentIdentityRegistry,
  name: string,
  opts: { scopes?: string[]; projects?: string[]; owner?: string } = {},
) {
  const agent = registry.register({
    name,
    ownerId: opts.owner ?? "owner-1",
    projectIds: opts.projects ?? ["proj-a"],
    active: true,
    policy: {
      allowedScopes: opts.scopes ?? ["read", "write", "deploy"],
      maxSessionTtlMs: 3600_000,
      allowedProjects: opts.projects ?? ["proj-a"],
    },
  });
  return agent;
}

describe("Phase 2.6 Agent Identity System", () => {
  it("registers unique identities with keypairs; pending agents cannot authenticate", () => {
    const registry = new AgentIdentityRegistry();
    const a = registry.register({ name: "pending-bot", ownerId: "o1" });
    const b = registry.register({ name: "pending-bot-2", ownerId: "o1" });
    assert.notStrictEqual(a.agentId, b.agentId);
    assert.match(a.publicKeyPem, /PUBLIC KEY/);
    assert.strictEqual(a.status, "pending");
    assert.strictEqual(registry.issueChallenge(a.agentId), null);

    registry.activate(a.agentId, "admin");
    const challenge = registry.issueChallenge(a.agentId);
    assert.ok(challenge);
    const sig = registry.signChallenge(a.agentId, challenge?.nonce as string) as string;
    assert.strictEqual(registry.verifyChallenge(a.agentId, challenge.nonce, sig), true);
    // Single-use: replaying the same nonce/signature fails.
    assert.strictEqual(registry.verifyChallenge(a.agentId, challenge.nonce, sig), false);
  });

  it("revocation and suspension fail closed; rotation invalidates old keys", () => {
    const registry = new AgentIdentityRegistry();
    const agent = activeAgent(registry, "bot");
    const ch = registry.issueChallenge(agent.agentId);
    assert.ok(ch);
    const sig = registry.signChallenge(agent.agentId, ch?.nonce as string) as string;
    registry.revoke(agent.agentId, "admin", "compromised");
    assert.strictEqual(registry.verifyChallenge(agent.agentId, ch.nonce, sig), false);
    assert.strictEqual(registry.issueChallenge(agent.agentId), null);
    assert.strictEqual(registry.activate(agent.agentId, "admin")?.status, "revoked"); // terminal

    const agent2 = activeAgent(registry, "bot2");
    const oldKey = agent2.publicKeyPem;
    registry.rotateKey(agent2.agentId, "admin");
    assert.notStrictEqual(registry.get(agent2.agentId)?.publicKeyPem, oldKey);
    assert.strictEqual(registry.get(agent2.agentId)?.keyVersion, 2);
  });

  it("ownership, project mapping, and policy constraints", () => {
    const registry = new AgentIdentityRegistry();
    const agent = activeAgent(registry, "bot", { scopes: ["read"], projects: ["proj-a"] });
    assert.strictEqual(registry.listByOwner("owner-1").length, 1);
    assert.strictEqual(registry.canAccessProject(agent.agentId, "proj-a"), true);
    assert.strictEqual(registry.canAccessProject(agent.agentId, "proj-other"), false);
    assert.deepStrictEqual(registry.constrainScopes(agent.agentId, ["read", "admin"]), ["read"]);
    registry.linkProject(agent.agentId, "proj-b", "admin");
    assert.strictEqual(registry.listByProject("proj-b").length, 1); // mapping recorded
    assert.strictEqual(registry.canAccessProject(agent.agentId, "proj-b"), false); // policy still restricts
    assert.strictEqual(registry.history(agent.agentId).some((h) => h.event === "project-linked"), true);
  });
});

describe("Phase 2.7 Just-in-Time Credentials", () => {
  it("issues short-lived scoped credentials; expiry and revocation fail closed", async () => {
    const registry = new AgentIdentityRegistry();
    const agent = activeAgent(registry, "bot");
    const store = new JitCredentialStore(registry);

    const issued = await store.issue({ agentId: agent.agentId, scopes: ["read", "admin"], now: 1000, ttlMs: 60_000 });
    assert.ok(issued);
    assert.deepStrictEqual((issued as NonNullable<typeof issued>).credential.scopes, ["read"]); // intersected with policy (admin dropped)
    assert.strictEqual((issued as NonNullable<typeof issued>).credential.expiresAt, 61_000);

    assert.ok(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 2000));
    assert.strictEqual(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "admin", 2000), null);
    assert.strictEqual(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 200_000), null); // expired
    assert.strictEqual(store.get((issued as NonNullable<typeof issued>).credential.credentialId, 200_000)?.status, "expired");

    const second = await store.issue({ agentId: agent.agentId, scopes: ["read"], now: 3000 });
    assert.ok(second);
    await store.revoke((second as NonNullable<typeof second>).credential.credentialId, "test", 4000);
    assert.strictEqual(await store.redeem((second as NonNullable<typeof second>).credential.credentialId, "read", 5000), null);
  });

  it("unknown/inactive agents cannot be issued credentials; rotation revokes predecessor", async () => {
    const registry = new AgentIdentityRegistry();
    const agent = activeAgent(registry, "bot");
    const store = new JitCredentialStore(registry);
    assert.strictEqual(await store.issue({ agentId: "nope", scopes: ["read"] }), null);

    const issued = await store.issue({ agentId: agent.agentId, scopes: ["read"], now: 1000, ttlMs: 60_000 });
    const rotated = await store.rotate((issued as NonNullable<typeof issued>).credential.credentialId, 2000);
    assert.ok(rotated);
    assert.strictEqual((rotated as NonNullable<typeof rotated>).credential.rotatedFrom, (issued as NonNullable<typeof issued>).credential.credentialId);
    assert.strictEqual(store.get((issued as NonNullable<typeof issued>).credential.credentialId, 3000)?.status, "rotated");
    assert.strictEqual(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 3000), null);
    assert.ok(await store.redeem((rotated as NonNullable<typeof rotated>).credential.credentialId, "read", 3000));
  });

  it("maxUses exhausts; broker-backed secret manager seam works; audit trail recorded", async () => {
    const registry = new AgentIdentityRegistry();
    const agent = activeAgent(registry, "bot");
    const broker = new DistributedKeyBroker({ backend: "local_airgapped" });
    const store = new JitCredentialStore(registry, new BrokerBackedSecretManager(broker));

    const issued = await store.issue({ agentId: agent.agentId, scopes: ["read"], now: 1000, maxUses: 2 });
    assert.ok(issued);
    assert.ok(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 2000));
    assert.ok(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 2000));
    assert.strictEqual(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 2000), null);
    assert.strictEqual(store.get((issued as NonNullable<typeof issued>).credential.credentialId, 2000)?.status, "exhausted");

    const trail = store.auditTrail(agent.agentId);
    assert.strictEqual(trail.some((a) => a.event === "issued"), true);
    assert.strictEqual(trail.some((a) => a.event === "redeemed"), true);

    // Revoking the identity blocks redemption even for a live credential.
    const second = await store.issue({ agentId: agent.agentId, scopes: ["read"], now: 1000 });
    registry.suspend(agent.agentId, "admin");
    assert.strictEqual(await store.redeem((second as NonNullable<typeof second>).credential.credentialId, "read", 2000), null);
    assert.strictEqual(await store.revokeAllForAgent(agent.agentId, "test", 3000), 1);
  });
});

describe("Phase 2.8 Multi-Agent Security", () => {
  function setup() {
    const registry = new AgentIdentityRegistry();
    const orch = activeAgent(registry, "orchestrator", { scopes: ["read", "write", "deploy"] });
    const sub = activeAgent(registry, "sub-agent", { scopes: ["read"] });
    const stranger = activeAgent(registry, "stranger", { scopes: [] });
    const multi = new MultiAgentSecurity(registry, { maxDelegationDepth: 3 });
    multi.addCommunicationPolicy({ from: "*", to: "*", effect: "deny" });
    multi.addCommunicationPolicy({ from: orch.agentId, to: sub.agentId, effect: "allow" });
    multi.addCommunicationPolicy({ from: sub.agentId, to: orch.agentId, effect: "allow" });
    return { registry, orch, sub, stranger, multi };
  }

  it("agent-to-agent auth: signed messages pass; unsigned/stranger/leaky fail closed", () => {
    const { multi, orch, sub, stranger } = setup();

    const signed = multi.signMessage(orch.agentId, sub.agentId, "do the task") as NonNullable<ReturnType<typeof multi.signMessage>>;
    assert.strictEqual(
      multi.authenticateMessage({ fromAgentId: orch.agentId, toAgentId: sub.agentId, body: "please fetch the file" }, signed),
      true,
    );

    // Tampered envelope (different recipient) fails signature check.
    const tampered: typeof signed = { ...signed, toAgentId: stranger.agentId };
    assert.strictEqual(
      multi.authenticateMessage({ fromAgentId: orch.agentId, toAgentId: stranger.agentId, body: "hi" }, tampered),
      false,
    );

    // No policy for stranger -> denied even with a valid signature.
    const strangerSigned = multi.signMessage(stranger.agentId, orch.agentId, "hello") as NonNullable<ReturnType<typeof multi.signMessage>>;
    assert.strictEqual(
      multi.authenticateMessage({ fromAgentId: stranger.agentId, toAgentId: orch.agentId, body: "hello" }, strangerSigned),
      false,
    );

    // Secret-bearing payload to a peer is leakage-blocked.
    const leaky = multi.signMessage(orch.agentId, sub.agentId, "here is the key") as NonNullable<ReturnType<typeof multi.signMessage>>;
    assert.strictEqual(
      multi.authenticateMessage(
        { fromAgentId: orch.agentId, toAgentId: sub.agentId, body: "the key is AKIAIOSFODNN7EXAMPLE" },
        leaky,
      ),
      false,
    );
    assert.strictEqual(multi.activityLog().some((e) => e.type === "message-rejected-leakage"), true);
  });

  it("delegation: subset only, TTL bounded, depth capped, cascade revoke", () => {
    const { multi, orch, sub, registry } = setup();
    const leaf = activeAgent(registry, "leaf-agent", { scopes: ["read"] });

    // Escalation attempt: "deploy" beyond sub's policy scopes? orch HAS deploy;
    // but granting admin (not in orch policy) must fail.
    assert.strictEqual(multi.delegate(orch.agentId, sub.agentId, { scopes: ["admin"], ttlMs: 60_000, now: 1000 }), null);

    const grant = multi.delegate(orch.agentId, sub.agentId, { scopes: ["read", "write"], ttlMs: 60_000, now: 1000 }) as NonNullable<ReturnType<typeof multi.delegate>>;
    assert.ok(grant);
    assert.strictEqual(multi.hasDelegation(orch.agentId, sub.agentId, "read", 2000), true);
    assert.strictEqual(multi.hasDelegation(orch.agentId, sub.agentId, "deploy", 2000), false);

    // Re-delegation from the sub-agent, bounded by parent TTL and scopes.
    const child = multi.delegate(sub.agentId, leaf.agentId, {
      scopes: ["read"],
      ttlMs: 999_999_999,
      now: 2000,
      parentGrantId: grant.grantId,
    }) as NonNullable<ReturnType<typeof multi.delegate>>;
    assert.ok(child);
    assert.strictEqual(child.expiresAt <= grant.expiresAt, true);
    assert.strictEqual(child.rootGrantId, grant.grantId);
    assert.strictEqual(multi.hierarchyDepth(leaf.agentId), 2);

    // Cascade revoke kills both.
    assert.strictEqual(multi.revokeDelegation(grant.grantId, 3000), true);
    assert.strictEqual(multi.hasDelegation(orch.agentId, sub.agentId, "read", 4000), false);
    assert.strictEqual(multi.hasDelegation(sub.agentId, leaf.agentId, "read", 4000), false);
  });

  it("shared context sanitization redacts secrets and protected paths", () => {
    const { multi } = setup();
    const clean = multi.sanitizeSharedContext("build passed, see src/index.ts");
    assert.strictEqual(clean.redacted, false);
    const dirty = multi.sanitizeSharedContext("token AKIAIOSFODNN7EXAMPLE in .env file");
    assert.strictEqual(dirty.redacted, true);
    assert.strictEqual(dirty.text.includes("AKIAIOSFODNN7EXAMPLE"), false);
  });
});

describe("Phase 2.9 Agent Session Management", () => {
  const POLICY: ProjectPermissionPolicy = {
    projectId: "phase2-test",
    defaultEffect: "deny",
    filesystem: [{ pattern: "src/**", effect: "allow", actions: ["read", "write"] }],
    commands: [{ command: "git status", effect: "allow" }],
    network: [],
    agents: {},
  };

  async function setup() {
    const registry = new AgentIdentityRegistry();
    const agent = activeAgent(registry, "bot", { scopes: ["read", "write"] });
    const store = new JitCredentialStore(registry);
    const permissions = new PermissionEngine(POLICY);
    const sessions = new AgentSessionRegistry(registry, store, permissions, {
      maxConcurrentPerAgent: 2,
      burstThreshold: 5,
    });
    return { registry, agent, store, sessions };
  }

  it("creates scoped sessions, validates, authorizes, terminates (fail-closed)", async () => {
    const { agent, sessions } = await setup();
    const session = sessions.createSession({ agentId: agent.agentId, projectId: "proj-a", scopes: ["read", "admin"], now: 1000 });
    assert.ok(session);
    assert.deepStrictEqual((session as NonNullable<typeof session>).scopes, ["read"]); // admin dropped by policy intersection

    assert.strictEqual(sessions.validate((session as NonNullable<typeof session>).sessionId, 2000).valid, true);
    assert.strictEqual(
      sessions.authorizeInSession((session as NonNullable<typeof session>).sessionId, { kind: "filesystem", target: "src/index.ts", fsAction: "write", requiredScope: "read" }, 3000).allowed,
      true,
    );
    // Scope escalation attempt denied + flagged.
    const esc = sessions.authorizeInSession((session as NonNullable<typeof session>).sessionId, { kind: "command", target: "git status", requiredScope: "admin" }, 4000);
    assert.strictEqual(esc.allowed, false);
    assert.strictEqual(sessions.get((session as NonNullable<typeof session>).sessionId, 4000)?.suspicious, true);

    assert.strictEqual(await sessions.terminate((session as NonNullable<typeof session>).sessionId, "done", 5000), true);
    assert.strictEqual(sessions.validate((session as NonNullable<typeof session>).sessionId, 6000).valid, false);
  });

  it("concurrency cap is fail-closed; expiry and idle timeout kill sessions", async () => {
    const { agent, sessions } = await setup();
    const s1 = sessions.createSession({ agentId: agent.agentId, now: 1000, ttlMs: 10_000 });
    const s2 = sessions.createSession({ agentId: agent.agentId, now: 1000, ttlMs: 10_000 });
    assert.ok(s1 && s2);
    assert.strictEqual(sessions.createSession({ agentId: agent.agentId, now: 1000 }), null); // cap=2

    assert.strictEqual(sessions.get((s1 as NonNullable<typeof s1>).sessionId, 50_000)?.status, "expired");

    const s3 = sessions.createSession({ agentId: agent.agentId, now: 1000, ttlMs: 3_600_000, idleTimeoutMs: 1000 });
    assert.ok(s3);
    assert.strictEqual(sessions.get((s3 as NonNullable<typeof s3>).sessionId, 5000)?.status, "expired"); // idle timeout
  });

  it("burst activity flags suspicious; terminateAllForAgent cascades", async () => {
    const { agent, sessions, registry } = await setup();
    const s = sessions.createSession({ agentId: agent.agentId, now: 1000 }) as NonNullable<ReturnType<typeof sessions.createSession>>;
    for (let i = 0; i < 6; i++) sessions.recordActivity(s.sessionId, "tick", 2000 + i);
    assert.strictEqual(sessions.suspiciousSessions(3000).some((x) => x.sessionId === s.sessionId), true);

    registry.revoke(agent.agentId, "admin", "compromised");
    assert.strictEqual(sessions.validate(s.sessionId, 9000).valid, false);
    assert.strictEqual(await sessions.terminateAllForAgent(agent.agentId, "identity-revoked", 9000), 1);
    assert.strictEqual(sessions.listActive(agent.agentId, 9000).length, 0);
  });

  it("session termination revokes attached JIT credential", async () => {
    const { agent, sessions, store } = await setup();
    const issued = await store.issue({ agentId: agent.agentId, scopes: ["read"], now: 1000 });
    const s = sessions.createSession({ agentId: agent.agentId, now: 1000 }) as NonNullable<ReturnType<typeof sessions.createSession>>;
    sessions.attachCredential(s.sessionId, (issued as NonNullable<typeof issued>).credential.credentialId);
    await sessions.terminate(s.sessionId, "end", 2000);
    assert.strictEqual(await store.redeem((issued as NonNullable<typeof issued>).credential.credentialId, "read", 3000), null);
  });
});
