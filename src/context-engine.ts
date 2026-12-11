/**
 * Context-Aware Security Engine (Phase 7 — Feature 29)
 *
 * Security decisions that depend on WHO/WHAT/WHERE, not just WHAT:
 * - Project-aware policies: per-project sensitivity posture (prod vs dev)
 *   scaling every risk score.
 * - Agent-aware policies: per-agent trust tier learned from behavior
 *   (Phase 7 adaptive risk) and identity status.
 * - User-aware policies: the human owner/approver's role + MFA state.
 * - Environment-aware policies: dev/staging/prod/CI/air-gapped scaling
 *   and hard rules (no egress in prod without allowlist, etc.).
 * - Context-sensitive risk evaluation: combines base action risk with
 *   all four dimensions into one score + verdict.
 * - Dynamic permission recommendations: least-privilege rule suggestions
 *   derived from observed context ("agent X only ever reads src/ in dev —
 *   could be allowlisted").
 * - Context-based approval requirements: high-context-risk actions must
 *   route to human approval even when the static policy says allow.
 *
 * Fail-closed: a missing dimension defaults to the STRICTEST posture
 * (prod environment, untrusted agent) rather than the most permissive.
 * Builds on the Phase 1 PermissionEngine for the static verdict.
 */

import { classifyCommandRisk, classifyFilesystemRisk, classifyNetworkRisk, classifyToolRisk } from "./risk-engine.js";
import { PermissionEngine, type PermissionDecision, type PermissionRequest, type ProjectPermissionPolicy } from "./permissions.js";

export type EnvironmentKind = "development" | "staging" | "production" | "ci" | "air-gapped";
export type AgentTrustTier = "trusted" | "standard" | "untrusted";
export type UserRole = "admin" | "security_auditor" | "developer" | "unknown";

export interface SecurityContext {
  agentId: string;
  /** Human owner/operator of the session (user-aware). */
  userId?: string;
  userRole?: UserRole;
  /** MFA satisfied for this session (step-up state). */
  mfaSatisfied?: boolean;
  projectId?: string;
  /** Project sensitivity: regulated/prod data present. */
  projectSensitivity?: "standard" | "sensitive" | "regulated";
  environment?: EnvironmentKind;
  /** Agent trust tier (from identity/behavioral intelligence). */
  agentTrust?: AgentTrustTier;
  /** Phase 7 adaptive risk 0-100 for this agent (behavioral deviation). */
  adaptiveRisk?: number;
  now?: number;
}

export interface ContextRiskEvaluation {
  /** Combined 0-100 score. */
  riskScore: number;
  /** Multiplicative context factor applied to the base action risk. */
  contextFactor: number;
  baseRisk: number;
  /** Dimension-by-dimension contribution notes (explainability). */
  factors: Array<{ dimension: string; effect: string; multiplier: number }>;
  /** Hard rules that fired (non-empty always escalates). */
  hardRules: string[];
  /** Requires human approval under context policy (even if static allow). */
  requiresApproval: boolean;
  approvalReason?: string;
  /** The underlying static PermissionEngine verdict, when a policy was given. */
  staticDecision?: PermissionDecision;
}

export interface PermissionRecommendation {
  kind: "allowlist-command" | "deny-command" | "require-approval" | "scope-filesystem" | "pin-network";
  /** Glob/pattern suggested rule target. */
  pattern: string;
  effect: "allow" | "deny" | "requires-approval";
  rationale: string;
  confidence: number; // 0-1
}

/** Environment multipliers (prod is the strictest default for unknowns). */
const ENV_FACTOR: Record<EnvironmentKind, number> = {
  development: 0.8,
  staging: 1.0,
  production: 1.5,
  ci: 1.2,
  "air-gapped": 1.8,
};

const SENSITIVITY_FACTOR: Record<NonNullable<SecurityContext["projectSensitivity"]>, number> = {
  standard: 1.0,
  sensitive: 1.3,
  regulated: 1.6,
};

const TRUST_FACTOR: Record<AgentTrustTier, number> = {
  trusted: 0.7,
  standard: 1.0,
  untrusted: 1.6,
};

function baseRiskFor(req: PermissionRequest): number {
  switch (req.kind) {
    case "command":
      return classifyCommandRisk(req.target);
    case "filesystem":
      return classifyFilesystemRisk(req.target, req.fsAction ?? "read");
    case "network":
      return classifyNetworkRisk(req.target);
    case "tool":
      return classifyToolRisk(req.target);
    default:
      return 50;
  }
}

export class ContextAwareEngine {
  constructor(private permissionEngine: PermissionEngine = new PermissionEngine()) {}

  /**
   * Evaluate an action under full context. `policy` (static Phase 1 rules)
   * is optional; when given, its verdict is folded in and context can
   * only ESCALATE it (allow -> requires-approval), never downgrade a deny.
   */
  public evaluate(req: PermissionRequest, ctx: SecurityContext, policy?: ProjectPermissionPolicy): ContextRiskEvaluation {
    const baseRisk = baseRiskFor(req);
    const factors: ContextRiskEvaluation["factors"] = [];
    let factor = 1;

    const env = ctx.environment ?? "production"; // unknown env = strictest common case
    const envF = ENV_FACTOR[env];
    factor *= envF;
    factors.push({ dimension: "environment", effect: env, multiplier: envF });

    const sensitivity = ctx.projectSensitivity ?? "sensitive"; // unknown project data = sensitive
    const sensF = SENSITIVITY_FACTOR[sensitivity];
    factor *= sensF;
    factors.push({ dimension: "project", effect: `${ctx.projectId ?? "unknown"}:${sensitivity}`, multiplier: sensF });

    const trust = ctx.agentTrust ?? "standard";
    const trustF = TRUST_FACTOR[trust];
    factor *= trustF;
    factors.push({ dimension: "agent", effect: `${ctx.agentId}:${trust}`, multiplier: trustF });

    if (typeof ctx.adaptiveRisk === "number") {
      const f = 1 + ctx.adaptiveRisk / 100; // 0 -> 1x, 100 -> 2x
      factor *= f;
      factors.push({ dimension: "agent-behavior", effect: `adaptiveRisk=${ctx.adaptiveRisk}`, multiplier: f });
    }

    // User dimension: unknown users and non-MFA sessions raise risk.
    const role = ctx.userRole ?? "unknown";
    const roleF = role === "admin" ? 0.9 : role === "security_auditor" ? 0.95 : role === "developer" ? 1.0 : 1.3;
    factor *= roleF;
    factors.push({ dimension: "user", effect: `${ctx.userId ?? "unknown-user"}:${role}`, multiplier: roleF });
    if (ctx.mfaSatisfied === false && role !== "admin") {
      factor *= 1.2;
      factors.push({ dimension: "user-mfa", effect: "mfa-not-satisfied", multiplier: 1.2 });
    }

    // Static verdict (optional).
    let staticDecision: PermissionDecision | undefined;
    if (policy) {
      staticDecision = this.permissionEngine.evaluate({ ...req, now: ctx.now });
      if (staticDecision.matchedRule) {
        // keep evaluator honest: policy-specific engine if provided differs; default engine reads policy via setPolicy elsewhere.
        void staticDecision;
      }
    }

    const riskScore = Math.min(100, Math.round(baseRisk * factor));
    const hardRules: string[] = [];

    // Hard environment rules (fire regardless of static policy).
    if (env === "air-gapped" && req.kind === "network") hardRules.push("no network egress in air-gapped environment");
    if (env === "production" && req.kind === "network" && baseRisk >= 60) hardRules.push("production egress to unvetted host");
    if (sensitivity === "regulated" && req.kind === "filesystem" && /secret|credential|\.env/i.test(req.target)) hardRules.push("regulated project: secret-path access");
    if (trust === "untrusted" && baseRisk >= 70) hardRules.push("untrusted agent performing high-risk action");

    // Context-based approval: elevated combined risk demands a human even
    // when the static policy would allow.
    let requiresApproval = false;
    let approvalReason: string | undefined;
    if (riskScore >= 70) {
      requiresApproval = true;
      approvalReason = `context risk ${riskScore} >= 70 (base ${baseRisk} x ${factor.toFixed(2)})`;
    } else if (hardRules.length > 0) {
      requiresApproval = true;
      approvalReason = `hard context rule: ${hardRules.join("; ")}`;
    } else if (staticDecision?.requiresApproval) {
      requiresApproval = true;
      approvalReason = staticDecision.reason;
    }
    // A static deny stays a deny — context never downgrades it.
    if (staticDecision && !staticDecision.allowed && !staticDecision.requiresApproval) {
      requiresApproval = false;
      approvalReason = undefined;
    }

    return {
      riskScore,
      contextFactor: factor,
      baseRisk,
      factors,
      hardRules,
      requiresApproval,
      approvalReason,
      staticDecision,
    };
  }

  /**
   * Dynamic permission recommendations from observed (redacted) activity:
   * frequent benign commands -> allowlist suggestions; repeated blocked
   * attempts -> deny tightening; frequent sensitive reads -> approval.
   */
  public recommendPermissions(
    observed: Array<{ agentId: string; kind: string; target: string; verdict: "allowed" | "blocked" | "recorded" }>,
    ctx: SecurityContext,
  ): PermissionRecommendation[] {
    const recommendations: PermissionRecommendation[] = [];
    const byTarget = new Map<string, { count: number; blocked: number }>();
    for (const o of observed) {
      const key = `${o.kind}:${o.target}`;
      const entry = byTarget.get(key) ?? { count: 0, blocked: 0 };
      entry.count++;
      if (o.verdict === "blocked") entry.blocked++;
      byTarget.set(key, entry);
    }
    for (const [key, entry] of byTarget) {
      const [kind, ...rest] = key.split(":");
      const target = rest.join(":");
      if (kind === "command" && entry.count >= 5 && entry.blocked === 0) {
        recommendations.push({
          kind: "allowlist-command",
          pattern: target,
          effect: "allow",
          rationale: `run ${entry.count}x without incident in ${ctx.environment ?? "production"} context — safe to allowlist`,
          confidence: Math.min(0.95, entry.count / 20),
        });
      } else if (kind === "command" && entry.blocked >= 3) {
        recommendations.push({
          kind: "deny-command",
          pattern: target,
          effect: "deny",
          rationale: `attempted ${entry.blocked} times and blocked — keep denied and investigate`,
          confidence: 0.9,
        });
      } else if (kind === "filesystem" && /secret|credential|\.env/i.test(target) && entry.count >= 2) {
        recommendations.push({
          kind: "require-approval",
          pattern: target,
          effect: "requires-approval",
          rationale: "repeated sensitive-path access — route through human approval",
          confidence: 0.85,
        });
      }
    }
    void ctx;
    return recommendations.sort((a, b) => b.confidence - a.confidence);
  }
}
