/**
 * Centralized Policy Management (Phase 5)
 *
 * Manages security policies at four scopes with full lifecycle:
 * - Scopes: organization-wide, team, project, agent-specific. Resolution
 *   precedence (tightest wins): agent > project > team > organization.
 * - Policy templates: named starting points (strict/balanced/audit...).
 * - Versioning: every publish creates an immutable version; history kept.
 * - Deployment: publish -> deploy to a device/agent (recorded per target);
 *   sync status per target (deployed/pending/stale).
 * - Rollback: redeploy any prior version instantly.
 * - Conflict detection: overlapping scopes with contradictory settings are
 *   reported before deployment (deny-wins semantics surfaced explicitly).
 * - Enforcement status: which targets run which version, and whether the
 *   current effective policy matches the latest deployed version.
 *
 * Payloads wrap the existing FleetPolicy/RemotePolicyPayload shapes plus
 * Phase 1 permission rules, so deployed policies map directly onto the
 * enforcement engines.
 */

import { randomUUID } from "node:crypto";
import type { FleetPolicy } from "./control-plane.js";
import type { RemotePolicyPayload } from "./remote-policy.js";
import type { PermissionEffect, ProjectPermissionPolicy } from "./permissions.js";

export type PolicyScopeKind = "organization" | "team" | "project" | "agent";

export interface PolicyScope {
  kind: PolicyScopeKind;
  /** orgId for org scope; teamId/projectId/agentId for the others. */
  scopeId: string;
  orgId: string;
}

export interface ManagedPolicyPayload {
  fleet?: Partial<FleetPolicy>;
  remote?: Partial<RemotePolicyPayload>;
  /** Phase 1 permission rules (project scope). */
  permissions?: ProjectPermissionPolicy;
  /** Arbitrary enterprise settings (key -> string), e.g. approval timeouts. */
  settings?: Record<string, string>;
}

export interface PolicyVersion {
  versionId: string;
  policyId: string;
  version: number; // monotonic per policy
  payload: ManagedPolicyPayload;
  publishedBy: string;
  publishedAt: number;
  note?: string;
}

export interface ManagedPolicy {
  policyId: string;
  name: string;
  scope: PolicyScope;
  templateId?: string;
  versions: PolicyVersion[];
  currentVersion: number; // mirrors versions.length, kept explicit for status
  createdAt: number;
}

export interface PolicyDeployment {
  deploymentId: string;
  policyId: string;
  versionId: string;
  version: number;
  /** Device/agent identifier the policy was deployed to. */
  targetId: string;
  deployedAt: number;
  deployedBy: string;
}

export interface PolicyConflict {
  policies: string[]; // policy ids involved
  scopeOverlap: string;
  keys: string[]; // setting keys that disagree
  message: string;
}

export interface EffectivePolicy {
  /** Merged settings (org -> team -> project -> agent precedence). */
  settings: Record<string, string>;
  fleet?: Partial<FleetPolicy>;
  remote?: Partial<RemotePolicyPayload>;
  permissions?: ProjectPermissionPolicy;
  sources: Array<{ policyId: string; version: number; scope: PolicyScopeKind }>;
}

export interface EnforcementStatus {
  targetId: string;
  deployedVersion: number | null;
  latestVersion: number | null;
  status: "enforced" | "stale" | "never-deployed" | "unknown-target";
  lastDeployedAt?: number;
}

/** Built-in policy templates. */
export const POLICY_TEMPLATES: Record<string, { description: string; payload: ManagedPolicyPayload }> = {
  "strict-egress": {
    description: "Block unauthenticated egress; kernel sandbox enforced; quarantine on canary trip.",
    payload: {
      fleet: { enforceKernelSandbox: true, blockUnauthenticatedEgress: true, quarantineOnCanaryTrip: true },
      settings: { "egress.mode": "deny-by-default" },
    },
  },
  balanced: {
    description: "Balanced defaults: sandbox on, egress allowlist, audit redaction.",
    payload: {
      fleet: { enforceKernelSandbox: true, blockUnauthenticatedEgress: false, quarantineOnCanaryTrip: false },
      settings: { "egress.mode": "allowlist", "audit.redact": "true" },
    },
  },
  audit: {
    description: "Audit-only: record everything, block nothing (rollout observation).",
    payload: {
      fleet: { enforceKernelSandbox: false, blockUnauthenticatedEgress: false, quarantineOnCanaryTrip: false },
      settings: { "enforcement.mode": "audit-only" },
    },
  },
};

const SCOPE_PRECEDENCE: Record<PolicyScopeKind, number> = {
  organization: 0,
  team: 1,
  project: 2,
  agent: 3,
};

export class PolicyManager {
  private policies = new Map<string, ManagedPolicy>();
  private deployments: PolicyDeployment[] = [];
  private deploymentByTarget = new Map<string, PolicyDeployment>();

  /** Create a policy (optionally from a template), publishing version 1. */
  public createPolicy(
    name: string,
    scope: PolicyScope,
    payload: ManagedPolicyPayload,
    publishedBy: string,
    templateId?: string,
    now: number = Date.now(),
  ): ManagedPolicy | null {
    const templatePayload = templateId ? POLICY_TEMPLATES[templateId]?.payload : undefined;
    if (templateId && !templatePayload) return null;
    const policy: ManagedPolicy = {
      policyId: randomUUID(),
      name,
      scope,
      templateId,
      versions: [],
      currentVersion: 0,
      createdAt: now,
    };
    const merged: ManagedPolicyPayload = {
      fleet: { ...(templatePayload?.fleet ?? {}), ...(payload.fleet ?? {}) },
      remote: { ...(templatePayload?.remote ?? {}), ...(payload.remote ?? {}) },
      permissions: payload.permissions ?? templatePayload?.permissions,
      settings: { ...(templatePayload?.settings ?? {}), ...(payload.settings ?? {}) },
    };
    policy.versions.push({
      versionId: randomUUID(),
      policyId: policy.policyId,
      version: 1,
      payload: merged,
      publishedBy,
      publishedAt: now,
    });
    policy.currentVersion = 1;
    this.policies.set(policy.policyId, policy);
    return policy;
  }

  public get(policyId: string): ManagedPolicy | undefined {
    return this.policies.get(policyId);
  }

  public listByScope(orgId: string, kind?: PolicyScopeKind): ManagedPolicy[] {
    return [...this.policies.values()].filter(
      (p) => p.scope.orgId === orgId && (!kind || p.scope.kind === kind),
    );
  }

  /** Publish a new immutable version (deep-merged over the current payload). */
  public publishVersion(
    policyId: string,
    patch: ManagedPolicyPayload,
    publishedBy: string,
    note?: string,
    now: number = Date.now(),
  ): PolicyVersion | null {
    const policy = this.policies.get(policyId);
    if (!policy) return null;
    const latestVersion = policy.versions[policy.versions.length - 1];
    if (!latestVersion) return null;
    const current = latestVersion.payload;
    const merged: ManagedPolicyPayload = {
      fleet: { ...(current.fleet ?? {}), ...(patch.fleet ?? {}) },
      remote: { ...(current.remote ?? {}), ...(patch.remote ?? {}) },
      permissions: patch.permissions ?? current.permissions,
      settings: { ...(current.settings ?? {}), ...(patch.settings ?? {}) },
    };
    const version: PolicyVersion = {
      versionId: randomUUID(),
      policyId,
      version: policy.currentVersion + 1,
      payload: merged,
      publishedBy,
      publishedAt: now,
      note,
    };
    policy.versions.push(version);
    policy.currentVersion = version.version;
    return version;
  }

  public versionHistory(policyId: string): PolicyVersion[] {
    return this.policies.get(policyId)?.versions ?? [];
  }

  /** Deploy a version (default: latest) to a target device/agent. */
  public deploy(
    policyId: string,
    targetId: string,
    deployedBy: string,
    opts: { version?: number; now?: number } = {},
  ): PolicyDeployment | null {
    const policy = this.policies.get(policyId);
    if (!policy) return null;
    const version = opts.version ?? policy.currentVersion;
    const found = policy.versions.find((v) => v.version === version);
    if (!found) return null;
    const deployment: PolicyDeployment = {
      deploymentId: randomUUID(),
      policyId,
      versionId: found.versionId,
      version,
      targetId,
      deployedAt: opts.now ?? Date.now(),
      deployedBy,
    };
    this.deployments.push(deployment);
    this.deploymentByTarget.set(`${policyId}:${targetId}`, deployment);
    return deployment;
  }

  /** Roll back a policy on a target to a prior version (redeploy it). */
  public rollback(policyId: string, targetId: string, toVersion: number, deployedBy: string, now: number = Date.now()): PolicyDeployment | null {
    const policy = this.policies.get(policyId);
    if (!policy) return null;
    if (toVersion < 1 || toVersion > policy.currentVersion) return null;
    return this.deploy(policyId, targetId, deployedBy, { version: toVersion, now });
  }

  /** Enforcement status for a target across all policies in its org chain. */
  public enforcementStatus(targetId: string, orgId: string): EnforcementStatus[] {
    const out: EnforcementStatus[] = [];
    // Latest deployment per policy for this target determines status.
    const latestByPolicy = new Map<string, PolicyDeployment>();
    for (const d of this.deployments) {
      if (d.targetId !== targetId) continue;
      const existing = latestByPolicy.get(d.policyId);
      if (!existing || d.deployedAt > existing.deployedAt) latestByPolicy.set(d.policyId, d);
    }
    for (const policy of this.listByScope(orgId)) {
      const dep = latestByPolicy.get(policy.policyId);
      if (!dep) {
        out.push({ targetId, deployedVersion: null, latestVersion: policy.currentVersion, status: "never-deployed" });
      } else if (dep.version < policy.currentVersion) {
        out.push({ targetId, deployedVersion: dep.version, latestVersion: policy.currentVersion, status: "stale", lastDeployedAt: dep.deployedAt });
      } else {
        out.push({ targetId, deployedVersion: dep.version, latestVersion: policy.currentVersion, status: "enforced", lastDeployedAt: dep.deployedAt });
      }
    }
    return out;
  }

  /** Deployment log (optionally filtered). */
  public deploymentLog(policyId?: string, targetId?: string): PolicyDeployment[] {
    return this.deployments.filter(
      (d) => (!policyId || d.policyId === policyId) && (!targetId || d.targetId === targetId),
    );
  }

  /**
   * Resolve the effective policy for an agent chain:
   * organization -> team(s) -> project -> agent, later scopes override.
   */
  public resolveEffective(chain: {
    orgId: string;
    teamId?: string;
    projectId?: string;
    agentId?: string;
  }): EffectivePolicy {
    const matching = [...this.policies.values()]
      .filter((p) => p.scope.orgId === chain.orgId)
      .filter((p) => {
        if (p.scope.kind === "organization") return p.scope.scopeId === chain.orgId || p.scope.scopeId === "*";
        if (p.scope.kind === "team") return chain.teamId !== undefined && p.scope.scopeId === chain.teamId;
        if (p.scope.kind === "project") return chain.projectId !== undefined && p.scope.scopeId === chain.projectId;
        if (p.scope.kind === "agent") return chain.agentId !== undefined && p.scope.scopeId === chain.agentId;
        return false;
      })
      .sort((a, b) => SCOPE_PRECEDENCE[a.scope.kind] - SCOPE_PRECEDENCE[b.scope.kind]);

    const settings: Record<string, string> = {};
    let fleet: Partial<FleetPolicy> | undefined;
    let remote: Partial<RemotePolicyPayload> | undefined;
    let permissions: ProjectPermissionPolicy | undefined;
    const sources: EffectivePolicy["sources"] = [];
    for (const p of matching) {
      const latest = p.versions[p.versions.length - 1];
      if (!latest) continue;
      const payload = latest.payload;
      Object.assign(settings, payload.settings ?? {});
      if (payload.fleet) fleet = { ...(fleet ?? {}), ...payload.fleet };
      if (payload.remote) remote = { ...(remote ?? {}), ...payload.remote };
      if (payload.permissions) permissions = payload.permissions;
      sources.push({ policyId: p.policyId, version: p.currentVersion, scope: p.scope.kind });
    }
    return { settings, fleet, remote, permissions, sources };
  }

  /**
   * Detect conflicts: policies whose scopes overlap on the same chain
   * (e.g. two project policies, or org vs project) setting the same key to
   * different values. Deny-flavored fleet flags flipping is called out.
   */
  public detectConflicts(orgId: string): PolicyConflict[] {
    const conflicts: PolicyConflict[] = [];
    const orgPolicies = this.listByScope(orgId);
    // Group by scope kind + scopeId overlap (same target chain).
    for (let i = 0; i < orgPolicies.length; i++) {
      for (let j = i + 1; j < orgPolicies.length; j++) {
        const a = orgPolicies[i];
        const b = orgPolicies[j];
        if (!a || !b) continue;
        // Overlap when same kind+id, or one is org-wide covering the other's chain.
        const overlaps =
          (a.scope.kind === b.scope.kind && a.scope.scopeId === b.scope.scopeId) ||
          a.scope.kind === "organization" ||
          b.scope.kind === "organization";
        if (!overlaps) continue;
        const latestA = a.versions[a.versions.length - 1];
        const latestB = b.versions[b.versions.length - 1];
        if (!latestA || !latestB) continue;
        const pa = latestA.payload;
        const pb = latestB.payload;
        const keys: string[] = [];
        for (const k of Object.keys(pa.settings ?? {})) {
          if (pb.settings && k in pb.settings && pb.settings[k] !== pa.settings?.[k]) keys.push(k);
        }
        const fleetKeys = ["enforceKernelSandbox", "blockUnauthenticatedEgress", "quarantineOnCanaryTrip"] as const;
        for (const k of fleetKeys) {
          if (pa.fleet?.[k] !== undefined && pb.fleet?.[k] !== undefined && pa.fleet[k] !== pb.fleet[k]) keys.push(`fleet.${k}`);
        }
        if (keys.length > 0) {
          conflicts.push({
            policies: [a.policyId, b.policyId],
            scopeOverlap: `${a.scope.kind}:${a.scope.scopeId} vs ${b.scope.kind}:${b.scope.scopeId}`,
            keys,
            message: `Policies '${a.name}' and '${b.name}' disagree on: ${keys.join(", ")} (tighter scope wins at resolution).`,
          });
        }
      }
    }
    return conflicts;
  }

  /** Convenience: strictest-effect helper for conflict display (deny wins). */
  public static strictest(a: PermissionEffect, b: PermissionEffect): PermissionEffect {
    const rank: Record<PermissionEffect, number> = { deny: 2, "requires-approval": 1, allow: 0 };
    return rank[a] >= rank[b] ? a : b;
  }
}
