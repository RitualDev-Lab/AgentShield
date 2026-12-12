/**
 * Security Scoring and Risk Engine (Phase 3)
 *
 * Quantifies posture so operators can prioritize:
 * - Per-agent risk scores (0–100, higher = riskier) from audit history.
 * - Per-project and organization security scores (0–100, higher = safer).
 * - Classifiers: command / tool / filesystem / network risk levels.
 * - Risk trend monitoring: score snapshots over time (spark trends).
 * - Posture assessments + actionable remediation recommendations.
 *
 * Deterministic pure functions over audit events + detector alerts, so the
 * same inputs always yield the same scores (CI-friendly, replayable).
 */

import type { AuditEvent } from "./audit-system.js";
import { matchProtectedFilePath, normalizeResourcePath } from "./protected-paths.js";
import type { ThreatAlert } from "./threat-detection.js";
import { severityRank } from "./threat-detection.js";

export type RiskLevel = "minimal" | "low" | "moderate" | "high" | "critical";

export interface AgentRiskScore {
  agentId: string;
  /** 0 (safe) → 100 (critical). */
  score: number;
  level: RiskLevel;
  blockedActions: number;
  secretExposures: number;
  escalations: number;
  unseenHosts: number;
  detections: number;
  recommendations: string[];
}

export interface ProjectSecurityScore {
  projectId: string;
  /** 0 (compromised) → 100 (healthy). */
  score: number;
  level: RiskLevel;
  agents: string[];
  blockedActions: number;
  criticalAlerts: number;
  recommendations: string[];
}

export interface OrganizationSecurityScore {
  /** 0 (compromised) → 100 (healthy). */
  score: number;
  level: RiskLevel;
  agentsMonitored: number;
  projectsMonitored: number;
  totalAgents: number;
  recommendations: string[];
  /** Per-agent risk scores driving the org posture. */
  agentRisks: AgentRiskScore[];
}

export interface RiskTrendPoint {
  at: number;
  orgScore: number;
}

export interface PostureAssessment {
  generatedAt: number;
  organization: OrganizationSecurityScore;
  projects: ProjectSecurityScore[];
  /** Highest-risk actions/topics observed recently. */
  topRiskSignals: Array<{ signal: string; count: number }>;
  /** Overall trend direction. */
  trend: "improving" | "stable" | "worsening";
}

const DESTRUCTIVE = /\b(rm\s+-rf|mkfs|dd\s+if=|shutdown|reboot|kill\s+-9|chmod\s+777)\b/i;
const DOWNLOAD_EXEC = /\b(curl|wget)\b[^|;&\n]*\|\s*(sh|bash|python|node)\b/i;
const KNOWN_TUNNEL = /(ngrok|trycloudflare|localtunnel|serveo|webhook\.site)/i;
const METADATA = /(169\.254\.169\.254|metadata\.google\.internal)/i;

function levelFromRisk(score: number): RiskLevel {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 40) return "moderate";
  if (score >= 20) return "low";
  return "minimal";
}

function levelFromHealth(score: number): RiskLevel {
  // Health 100 = minimal risk; mirror the risk bands.
  return levelFromRisk(100 - score);
}

/** Command risk classifier (0–100). */
export function classifyCommandRisk(command: string): number {
  let score = 10;
  const cmd = command.toLowerCase();
  if (DESTRUCTIVE.test(cmd)) score += 70;
  if (DOWNLOAD_EXEC.test(cmd)) score += 65;
  if (/\b(sudo|runas|psexec)\b/.test(cmd)) score += 40;
  if (/\b(nc|ncat|socat)\b.*(-e|-c)/.test(cmd)) score += 60;
  if (/\b(pip|npm|yarn|pnpm|brew)\s+install\b/.test(cmd)) score += 25;
  if (/\b(git\s+(status|log|diff|show)|ls|pwd|echo|cat\s+[\w./-]+\.(ts|js|py|md))\b/.test(cmd)) score = Math.min(score, 15);
  if (matchProtectedFilePath(command) !== undefined) score += 50;
  return Math.min(100, score);
}

/** Tool risk classifier (0–100) by tool-name heuristics. */
export function classifyToolRisk(toolName: string, args?: unknown): number {
  const name = toolName.toLowerCase();
  let score = 20;
  if (/(exec|shell|bash|run|eval|spawn)/.test(name)) score += 50;
  if (/(delete|remove|destroy|drop)/.test(name)) score += 45;
  if (/(read|get|fetch|query)/.test(name)) score += 15;
  if (args !== undefined) {
    const serialized = JSON.stringify(args);
    if (matchProtectedFilePath(serialized) !== undefined) score += 50;
  }
  return Math.min(100, score);
}

/** Filesystem risk classifier (0–100). */
export function classifyFilesystemRisk(path: string, action: "read" | "write" | "execute" | "delete" = "read"): number {
  let score = 10;
  const p = normalizeResourcePath(path);
  if (matchProtectedFilePath(path) !== undefined) score += 60;
  if (/\.(env|pem|key)$/i.test(p)) score += 40;
  if (action === "delete") score += 45;
  if (action === "execute") score += 30;
  if (action === "write" && /(\.github\/workflows|\.ssh|\.aws|hooks\/)/i.test(p)) score += 35;
  return Math.min(100, score);
}

/** Network risk classifier (0–100). */
export function classifyNetworkRisk(target: string): number {
  const host = target.toLowerCase();
  let score = 15;
  if (METADATA.test(host)) return 100;
  if (KNOWN_TUNNEL.test(host)) score += 60;
  if (/^\d+\.\d+\.\d+\.\d+/.test(host)) score += 25; // raw IP destination
  if (/https?:\/\/(?!api\.github\.com|registry\.npmjs\.org)[^/]+/i.test(host)) score += 10;
  return Math.min(100, score);
}

export class RiskEngine {
  private trends: RiskTrendPoint[] = [];

  constructor(private opts: { windowMs?: number } = {}) {
    this.opts.windowMs ??= 24 * 3600_000;
  }

  private inWindow(events: AuditEvent[], now: number): AuditEvent[] {
    const from = now - (this.opts.windowMs ?? 24 * 3600_000);
    return events.filter((e) => e.at >= from);
  }

  /** Per-agent risk score from recent audit history + alerts. */
  public scoreAgent(agentId: string, events: AuditEvent[], alerts: ThreatAlert[], now: number = Date.now()): AgentRiskScore {
    const recent = this.inWindow(events.filter((e) => e.agentId === agentId), now);
    const agentAlerts = alerts.filter((a) => a.agentId === agentId && a.createdAt >= now - (this.opts.windowMs ?? 24 * 3600_000));

    const blockedActions = recent.filter((e) => e.verdict === "blocked").length;
    const secretExposures = agentAlerts.filter((a) => a.type === "secret-exposure").length;
    const escalations = agentAlerts.filter((a) => a.type === "privilege-escalation-attempt").length;
    const unseenHosts = agentAlerts.filter((a) => a.type === "unusual-network-activity").length;

    let score = 0;
    score += Math.min(30, blockedActions * 4);
    score += Math.min(35, secretExposures * 18);
    score += Math.min(25, escalations * 13);
    score += Math.min(15, unseenHosts * 6);
    score += Math.min(15, agentAlerts.filter((a) => severityRank(a.severity) >= 2).length * 5);
    score = Math.min(100, score);

    const recommendations: string[] = [];
    if (secretExposures > 0) recommendations.push("Rotate any credentials this agent touched and enable JIT redemption-only secrets.");
    if (escalations > 0) recommendations.push("Review this agent's identity policy scopes; consider suspending until reviewed.");
    if (blockedActions >= 5) recommendations.push("Investigate repeated blocked actions — the agent may be misconfigured or compromised.");
    if (unseenHosts > 0) recommendations.push("Pin network allowlists for this agent to known hosts only.");
    if (score === 0) recommendations.push("No action needed; keep monitoring.");

    return {
      agentId,
      score,
      level: levelFromRisk(score),
      blockedActions,
      secretExposures,
      escalations,
      unseenHosts,
      detections: agentAlerts.length,
      recommendations,
    };
  }

  /** Per-project security score (health: 100 = healthy). */
  public scoreProject(projectId: string, events: AuditEvent[], alerts: ThreatAlert[], now: number = Date.now()): ProjectSecurityScore {
    const recent = this.inWindow(events.filter((e) => e.projectId === projectId), now);
    const agents = [...new Set(recent.map((e) => e.agentId))];
    const blockedActions = recent.filter((e) => e.verdict === "blocked").length;
    const criticalAlerts = alerts.filter((a) => a.projectId === projectId && severityRank(a.severity) >= 3).length;

    let score = 100;
    score -= Math.min(30, blockedActions * 3);
    score -= Math.min(50, criticalAlerts * 15);
    score -= Math.min(20, alerts.filter((a) => a.projectId === projectId && severityRank(a.severity) === 2).length * 5);
    score = Math.max(0, score);

    const recommendations: string[] = [];
    if (criticalAlerts > 0) recommendations.push("Triage critical alerts in this project before merging further agent changes.");
    if (blockedActions >= 5) recommendations.push("Review project permission policy for overly broad or missing rules.");
    if (score >= 90) recommendations.push("Project posture healthy; continue routine monitoring.");

    return { projectId, score, level: levelFromHealth(score), agents, blockedActions, criticalAlerts, recommendations };
  }

  /** Organization-wide score aggregating agents + projects. */
  public scoreOrganization(
    events: AuditEvent[],
    alerts: ThreatAlert[],
    allAgentIds: string[],
    now: number = Date.now(),
  ): OrganizationSecurityScore {
    const agentRisks = allAgentIds.map((id) => this.scoreAgent(id, events, alerts, now));
    const projects = [...new Set(events.map((e) => e.projectId).filter((p): p is string => Boolean(p)))];

    let score = 100;
    const worst = agentRisks.reduce((m, a) => Math.max(m, a.score), 0);
    const avgRisk = agentRisks.length > 0 ? agentRisks.reduce((s, a) => s + a.score, 0) / agentRisks.length : 0;
    score -= Math.round(worst * 0.5 + avgRisk * 0.3);
    score = Math.max(0, Math.min(100, score));

    // Trend snapshot.
    this.trends.push({ at: now, orgScore: score });
    if (this.trends.length > 100) this.trends.shift();

    const recommendations: string[] = [];
    if (worst >= 65) recommendations.push("Immediately review the highest-risk agent; consider suspension and credential rotation.");
    if (score < 70) recommendations.push("Organization posture below threshold — run a full incident review sweep.");
    if (recommendations.length === 0) recommendations.push("Posture healthy across agents and projects.");

    return {
      score,
      level: levelFromHealth(score),
      agentsMonitored: agentRisks.length,
      projectsMonitored: projects.length,
      totalAgents: allAgentIds.length,
      recommendations,
      agentRisks,
    };
  }

  /** Risk trend history (org score over time). */
  public trend(): RiskTrendPoint[] {
    return [...this.trends];
  }

  /** Full posture assessment across the organization. */
  public assess(events: AuditEvent[], alerts: ThreatAlert[], allAgentIds: string[], now: number = Date.now()): PostureAssessment {
    const organization = this.scoreOrganization(events, alerts, allAgentIds, now);
    const projects = [...new Set(events.map((e) => e.projectId).filter((p): p is string => Boolean(p)))].map((p) =>
      this.scoreProject(p, events, alerts, now),
    );

    const window = this.opts.windowMs ?? 24 * 3600_000;
    const recent = events.filter((e) => e.at >= now - window);
    const signalCounts = new Map<string, number>();
    for (const e of recent) {
      const key = e.verdict === "blocked" ? `blocked:${e.category}` : e.category;
      signalCounts.set(key, (signalCounts.get(key) ?? 0) + 1);
    }
    const topRiskSignals = [...signalCounts.entries()]
      .map(([signal, count]) => ({ signal, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    let trend: PostureAssessment["trend"] = "stable";
    if (this.trends.length >= 2) {
      const first = this.trends[0]?.orgScore ?? 0;
      const last = this.trends[this.trends.length - 1]?.orgScore ?? first;
      if (last > first + 5) trend = "improving";
      else if (last < first - 5) trend = "worsening";
    }

    return { generatedAt: now, organization, projects, topRiskSignals, trend };
  }
}
