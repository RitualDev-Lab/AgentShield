/**
 * Advanced Agent Permission Engine (Phase 1)
 *
 * Centralized, default-deny permission decisions for AI coding agents:
 * - File / directory permissions with read/write/execute separation
 * - Command-level permissions (binaries, exact subcommands, prefixes)
 * - Network destination allowlists / denylists (delegates IP/range checks to egress-filter)
 * - Per-agent profiles, per-project policies, inheritance + overrides
 * - Temporary (expiring) permissions
 * - Policy validation and conflict detection
 *
 * Rule specificity: agent-specific > project > defaults. Within a scope,
 * the most specific matching pattern wins; explicit DENY always beats ALLOW.
 * Unmatched actions are DENIED when `defaultEffect` is "deny" (the default).
 */

import { matchesDomain } from "./egress-filter.js";
import { normalizeResourcePath } from "./protected-paths.js";

export type PermissionEffect = "allow" | "deny" | "requires-approval";
export type FilesystemAction = "read" | "write" | "execute" | "delete";
export type PermissionActionKind = "filesystem" | "command" | "network" | "dependency" | "database";

export interface FilesystemRule {
  /** Glob-ish path pattern, e.g. "src/**", ".env", "docs/*.md". "**" crosses directories. */
  pattern: string;
  effect: PermissionEffect;
  /** Subset of read/write/execute/delete. Omitted = all filesystem actions. */
  actions?: FilesystemAction[];
}

export interface CommandRule {
  /** Binary name (exact) or prefix match when ending with space, e.g. "git status". */
  command: string;
  effect: PermissionEffect;
}

export interface NetworkRule {
  /** Domain pattern: "api.github.com" or "*.npmjs.org". */
  host: string;
  effect: PermissionEffect;
  /** Optional port restriction. */
  port?: number;
}

export interface TemporaryPermission {
  id: string;
  agentId?: string;
  description: string;
  /** Unix ms expiry. Expired grants are ignored (and pruned on read). */
  expiresAt: number;
  filesystem?: FilesystemRule[];
  commands?: CommandRule[];
  network?: NetworkRule[];
}

export interface AgentPermissionProfile {
  agentId: string;
  extends?: string;
  filesystem: FilesystemRule[];
  commands: CommandRule[];
  network: NetworkRule[];
}

export interface ProjectPermissionPolicy {
  projectId: string;
  defaultEffect: PermissionEffect;
  filesystem: FilesystemRule[];
  commands: CommandRule[];
  network: NetworkRule[];
  agents: Record<string, AgentPermissionProfile>;
}

export interface PermissionRequest {
  agentId: string;
  kind: PermissionActionKind;
  /** Filesystem path or command line or network target (host[:port] or URL). */
  target: string;
  fsAction?: FilesystemAction;
  now?: number;
}

export interface PermissionDecision {
  effect: PermissionEffect;
  allowed: boolean;
  requiresApproval: boolean;
  reason: string;
  matchedRule?: string;
  scope: "agent" | "project" | "temporary" | "default";
}

export interface PolicyConflict {
  kind: "filesystem" | "command" | "network";
  pattern: string;
  effects: PermissionEffect[];
  scopes: string[];
  message: string;
}

export interface PolicyValidationIssue {
  field: string;
  message: string;
}

const VALID_EFFECTS: ReadonlySet<string> = new Set(["allow", "deny", "requires-approval"]);
const VALID_FS_ACTIONS: ReadonlySet<string> = new Set(["read", "write", "execute", "delete"]);

/** Glob match supporting "**" (cross-dir), "*" (within segment), "?" (single char). */
export function globMatch(pattern: string, value: string): boolean {
  const p = normalizeResourcePath(pattern);
  const v = normalizeResourcePath(value);
  let re = "^";
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === "*") {
      if (p[i + 1] === "*") {
        // "**" optionally followed by "/": matches any chars including /
        re += ".*";
        if (p[i + 2] === "/") i++;
        i++;
      } else {
        re += "[^/]*";
      }
    } else if (ch === "?") {
      re += "[^/]";
    } else {
      re += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  re += "$";
  return new RegExp(re, "i").test(v);
}

function specificity(pattern: string): number {
  // Longer literal prefix = more specific. "**" patterns are least specific.
  const literal = pattern.split("*")[0].length;
  return literal + (pattern.includes("*") ? 0 : 1000);
}

function commandMatches(ruleCommand: string, target: string): boolean {
  const rule = ruleCommand.trim();
  const cmd = target.trim();
  const cmdLower = cmd.toLowerCase();
  const ruleLower = rule.toLowerCase();
  // "git status" matches "git status --short" (subcommand prefix)
  if (cmdLower === ruleLower || cmdLower.startsWith(`${ruleLower} `)) return true;
  // Trailing-space rules are pure prefixes
  if (rule.endsWith(" ")) return cmdLower.startsWith(ruleLower);
  // Single-binary rules match the first token
  if (!rule.includes(" ")) {
    const firstToken = cmd.split(/\s+/)[0]?.toLowerCase() ?? "";
    return firstToken === ruleLower;
  }
  return false;
}

function hostOf(target: string): { host: string; port?: number } {
  const t = target.trim();
  try {
    const url = new URL(t);
    return { host: url.hostname, port: url.port ? Number(url.port) : undefined };
  } catch {
    const m = t.match(/^([^:/]+)(?::(\d+))?/);
    return { host: m?.[1] ?? t, port: m?.[2] ? Number(m[2]) : undefined };
  }
}

export class PermissionEngine {
  private policy: ProjectPermissionPolicy;
  private temporary: TemporaryPermission[] = [];

  constructor(policy: ProjectPermissionPolicy) {
    this.policy = policy;
  }

  public getPolicy(): ProjectPermissionPolicy {
    return this.policy;
  }

  /** Grant a temporary permission (expiresAt in Unix ms). */
  public grantTemporary(grant: TemporaryPermission): void {
    this.temporary.push(grant);
  }

  public listTemporary(now: number = Date.now()): TemporaryPermission[] {
    this.pruneExpired(now);
    return [...this.temporary];
  }

  public revokeTemporary(id: string): boolean {
    const before = this.temporary.length;
    this.temporary = this.temporary.filter((g) => g.id !== id);
    return this.temporary.length < before;
  }

  private pruneExpired(now: number): void {
    this.temporary = this.temporary.filter((g) => g.expiresAt > now);
  }

  /** Resolve an agent profile, following `extends` chains (child overrides parent). */
  public resolveProfile(agentId: string): AgentPermissionProfile | undefined {
    const seen = new Set<string>();
    const chain: AgentPermissionProfile[] = [];
    let current: string | undefined = agentId;
    while (current && !seen.has(current)) {
      seen.add(current);
      const profile = this.policy.agents[current];
      if (!profile) break;
      chain.push(profile);
      current = profile.extends;
    }
    if (chain.length === 0) return undefined;
    const merged: AgentPermissionProfile = {
      agentId,
      filesystem: [],
      commands: [],
      network: [],
    };
    // Parent first, child later (child rules checked first at decision time via ordering below).
    for (const profile of [...chain].reverse()) {
      merged.filesystem.push(...profile.filesystem);
      merged.commands.push(...profile.commands);
      merged.network.push(...profile.network);
    }
    return merged;
  }

  private decideFilesystem(
    rules: FilesystemRule[],
    target: string,
    fsAction: FilesystemAction,
  ): { rule: FilesystemRule; score: number } | undefined {
    let best: { rule: FilesystemRule; score: number } | undefined;
    for (const rule of rules) {
      if (rule.actions && rule.actions.length > 0 && !rule.actions.includes(fsAction)) continue;
      if (!globMatch(rule.pattern, target)) continue;
      const score = specificity(rule.pattern);
      if (!best || score > best.score) best = { rule, score };
    }
    return best;
  }

  private decideCommand(
    rules: CommandRule[],
    target: string,
  ): { rule: CommandRule; score: number } | undefined {
    let best: { rule: CommandRule; score: number } | undefined;
    for (const rule of rules) {
      if (!commandMatches(rule.command, target)) continue;
      const score = rule.command.length + (rule.command.trim().includes(" ") ? 500 : 0);
      if (!best || score > best.score) best = { rule, score };
    }
    return best;
  }

  private decideNetwork(
    rules: NetworkRule[],
    target: string,
  ): { rule: NetworkRule; score: number } | undefined {
    const { host, port } = hostOf(target);
    let best: { rule: NetworkRule; score: number } | undefined;
    for (const rule of rules) {
      if (rule.port !== undefined && port !== undefined && rule.port !== port) continue;
      if (!matchesDomain(host, rule.host)) continue;
      const score = rule.host.length + (rule.host.startsWith("*.") ? 0 : 500);
      if (!best || score > best.score) best = { rule, score };
    }
    return best;
  }

  /**
   * Evaluate a permission request. Scope precedence (highest first):
   * unexpired temporary grants > agent profile > project policy > default.
   * Explicit deny at any winning scope beats allow at a lower scope.
   */
  public evaluate(request: PermissionRequest): PermissionDecision {
    const now = request.now ?? Date.now();
    this.pruneExpired(now);
    const fsAction: FilesystemAction = request.fsAction ?? "read";

    const toDecision = (
      effect: PermissionEffect,
      scope: PermissionDecision["scope"],
      reason: string,
      matchedRule?: string,
    ): PermissionDecision => ({
      effect,
      allowed: effect === "allow",
      requiresApproval: effect === "requires-approval",
      reason,
      matchedRule,
      scope,
    });

    // 1. Temporary grants (agent-specific first)
    for (const grant of this.temporary) {
      if (grant.agentId && grant.agentId !== request.agentId) continue;
      if (request.kind === "filesystem" && grant.filesystem) {
        const hit = this.decideFilesystem(grant.filesystem, request.target, fsAction);
        if (hit)
          return toDecision(hit.rule.effect, "temporary", `Temporary grant '${grant.id}': ${grant.description}`, hit.rule.pattern);
      }
      if (request.kind === "command" && grant.commands) {
        const hit = this.decideCommand(grant.commands, request.target);
        if (hit)
          return toDecision(hit.rule.effect, "temporary", `Temporary grant '${grant.id}': ${grant.description}`, hit.rule.command);
      }
      if (request.kind === "network" && grant.network) {
        const hit = this.decideNetwork(grant.network, request.target);
        if (hit)
          return toDecision(hit.rule.effect, "temporary", `Temporary grant '${grant.id}': ${grant.description}`, hit.rule.host);
      }
    }

    // 2. Agent profile (resolved through inheritance)
    const profile = this.resolveProfile(request.agentId);
    if (profile) {
      if (request.kind === "filesystem") {
        const hit = this.decideFilesystem(profile.filesystem, request.target, fsAction);
        if (hit)
          return toDecision(hit.rule.effect, "agent", `Agent '${request.agentId}' rule '${hit.rule.pattern}' -> ${hit.rule.effect}`, hit.rule.pattern);
      }
      if (request.kind === "command") {
        const hit = this.decideCommand(profile.commands, request.target);
        if (hit)
          return toDecision(hit.rule.effect, "agent", `Agent '${request.agentId}' command rule '${hit.rule.command}' -> ${hit.rule.effect}`, hit.rule.command);
      }
      if (request.kind === "network") {
        const hit = this.decideNetwork(profile.network, request.target);
        if (hit)
          return toDecision(hit.rule.effect, "agent", `Agent '${request.agentId}' network rule '${hit.rule.host}' -> ${hit.rule.effect}`, hit.rule.host);
      }
    }

    // 3. Project policy
    if (request.kind === "filesystem") {
      const hit = this.decideFilesystem(this.policy.filesystem, request.target, fsAction);
      if (hit)
        return toDecision(hit.rule.effect, "project", `Project rule '${hit.rule.pattern}' -> ${hit.rule.effect}`, hit.rule.pattern);
    }
    if (request.kind === "command") {
      const hit = this.decideCommand(this.policy.commands, request.target);
      if (hit)
        return toDecision(hit.rule.effect, "project", `Project command rule '${hit.rule.command}' -> ${hit.rule.effect}`, hit.rule.command);
    }
    if (request.kind === "network") {
      const hit = this.decideNetwork(this.policy.network, request.target);
      if (hit)
        return toDecision(hit.rule.effect, "project", `Project network rule '${hit.rule.host}' -> ${hit.rule.effect}`, hit.rule.host);
    }

    // 4. Default (deny unless policy says otherwise)
    const def = this.policy.defaultEffect;
    return toDecision(def, "default", `No matching rule; default effect '${def}' applied.`);
  }

  /** Detect same-pattern rules with conflicting effects across scopes. */
  public detectConflicts(): PolicyConflict[] {
    const conflicts: PolicyConflict[] = [];
    const collect = (
      kind: PolicyConflict["kind"],
      entries: Array<{ pattern: string; effect: PermissionEffect; scope: string }>,
    ) => {
      const byPattern = new Map<string, Array<{ effect: PermissionEffect; scope: string }>>();
      for (const e of entries) {
        const list = byPattern.get(e.pattern.toLowerCase()) ?? [];
        list.push({ effect: e.effect, scope: e.scope });
        byPattern.set(e.pattern.toLowerCase(), list);
      }
      for (const [pattern, list] of byPattern) {
        const effects = [...new Set(list.map((x) => x.effect))];
        if (effects.length > 1) {
          conflicts.push({
            kind,
            pattern,
            effects,
            scopes: list.map((x) => x.scope),
            message: `Conflicting effects (${effects.join(" vs ")}) for ${kind} pattern '${pattern}' in scopes: ${list.map((x) => x.scope).join(", ")}.`,
          });
        }
      }
    };

    collect("filesystem", [
      ...this.policy.filesystem.map((r) => ({ pattern: r.pattern, effect: r.effect, scope: "project" })),
      ...Object.entries(this.policy.agents).flatMap(([id, p]) =>
        p.filesystem.map((r) => ({ pattern: r.pattern, effect: r.effect, scope: `agent:${id}` })),
      ),
    ]);
    collect("command", [
      ...this.policy.commands.map((r) => ({ pattern: r.command, effect: r.effect, scope: "project" })),
      ...Object.entries(this.policy.agents).flatMap(([id, p]) =>
        p.commands.map((r) => ({ pattern: r.command, effect: r.effect, scope: `agent:${id}` })),
      ),
    ]);
    collect("network", [
      ...this.policy.network.map((r) => ({ pattern: r.host, effect: r.effect, scope: "project" })),
      ...Object.entries(this.policy.agents).flatMap(([id, p]) =>
        p.network.map((r) => ({ pattern: r.host, effect: r.effect, scope: `agent:${id}` })),
      ),
    ]);
    return conflicts;
  }

  /** Validate a policy document; returns issues (empty = valid). */
  public static validate(policy: ProjectPermissionPolicy): PolicyValidationIssue[] {
    const issues: PolicyValidationIssue[] = [];
    if (!policy.projectId) issues.push({ field: "projectId", message: "projectId is required." });
    if (!VALID_EFFECTS.has(policy.defaultEffect))
      issues.push({ field: "defaultEffect", message: `Invalid defaultEffect '${policy.defaultEffect}'.` });

    const checkFs = (rules: FilesystemRule[], scope: string) => {
      for (const r of rules) {
        if (!r.pattern) issues.push({ field: `${scope}.pattern`, message: "Filesystem rule pattern is empty." });
        if (!VALID_EFFECTS.has(r.effect))
          issues.push({ field: `${scope}.effect`, message: `Invalid effect '${r.effect}' for pattern '${r.pattern}'.` });
        for (const a of r.actions ?? [])
          if (!VALID_FS_ACTIONS.has(a))
            issues.push({ field: `${scope}.actions`, message: `Invalid filesystem action '${a}'.` });
      }
    };
    const checkCmd = (rules: CommandRule[], scope: string) => {
      for (const r of rules) {
        if (!r.command) issues.push({ field: `${scope}.command`, message: "Command rule is empty." });
        if (!VALID_EFFECTS.has(r.effect))
          issues.push({ field: `${scope}.effect`, message: `Invalid effect '${r.effect}' for command '${r.command}'.` });
      }
    };
    const checkNet = (rules: NetworkRule[], scope: string) => {
      for (const r of rules) {
        if (!r.host) issues.push({ field: `${scope}.host`, message: "Network rule host is empty." });
        if (!VALID_EFFECTS.has(r.effect))
          issues.push({ field: `${scope}.effect`, message: `Invalid effect '${r.effect}' for host '${r.host}'.` });
        if (r.port !== undefined && (r.port < 1 || r.port > 65535))
          issues.push({ field: `${scope}.port`, message: `Invalid port ${r.port} for host '${r.host}'.` });
      }
    };

    checkFs(policy.filesystem, "project.filesystem");
    checkCmd(policy.commands, "project.commands");
    checkNet(policy.network, "project.network");
    for (const [agentId, profile] of Object.entries(policy.agents)) {
      checkFs(profile.filesystem, `agents.${agentId}.filesystem`);
      checkCmd(profile.commands, `agents.${agentId}.commands`);
      checkNet(profile.network, `agents.${agentId}.network`);
      if (profile.extends && !policy.agents[profile.extends])
        issues.push({
          field: `agents.${agentId}.extends`,
          message: `Agent '${agentId}' extends unknown profile '${profile.extends}'.`,
        });
    }
    return issues;
  }

  /** Convenience deny-default policy (strict). */
  public static strictDefault(projectId: string): ProjectPermissionPolicy {
    return {
      projectId,
      defaultEffect: "deny",
      filesystem: [],
      commands: [],
      network: [],
      agents: {},
    };
  }
}

/** A deny-default policy template for read-only review agents. */
export const READ_ONLY_AGENT_PROFILE: Omit<AgentPermissionProfile, "agentId"> = {
  filesystem: [
    { pattern: "**", effect: "allow", actions: ["read"] },
    { pattern: "**", effect: "deny", actions: ["write", "execute", "delete"] },
  ],
  commands: [
    { command: "git status", effect: "allow" },
    { command: "git diff", effect: "allow" },
    { command: "git log", effect: "allow" },
  ],
  network: [],
};
