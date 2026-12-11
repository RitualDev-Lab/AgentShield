/**
 * Incident Response System (Phase 3)
 *
 * Turns detector alerts into managed incidents with automatic containment:
 * - Incident alerts: critical/high detections open incidents immediately.
 * - Automatic session termination, agent suspension, credential revocation
 *   driven by severity thresholds (configurable response policies).
 * - Emergency policy lockdown: a global fail-closed switch that denies all
 *   agent actions until explicitly lifted by an operator.
 * - Incident timelines: every action (detection, containment, operator note,
 *   resolution) is appended to the incident record and the audit system.
 * - Incident reports + investigation history.
 * - Exportable forensic evidence bundle (JSON): incident + alerts +
 *   related audit events + hash-chain head for external verification.
 * - Recovery recommendations per incident type.
 *
 * Containment is fail-closed: unknown agents/sessions are skipped, and
 * lockdown defaults to denying everything while engaged.
 */

import type { AgentIdentityRegistry } from "./agent-identity.js";
import type { AgentSessionRegistry } from "./agent-sessions.js";
import type { AuditSystem } from "./audit-system.js";
import type { JitCredentialStore } from "./jit-credentials.js";
import type { ThreatAlert, ThreatSeverity } from "./threat-detection.js";
import { severityRank } from "./threat-detection.js";

export type IncidentStatus = "open" | "contained" | "resolved" | "closed";
export type IncidentActionType =
  | "detected"
  | "sessions-terminated"
  | "agent-suspended"
  | "credentials-revoked"
  | "lockdown-engaged"
  | "lockdown-lifted"
  | "note"
  | "resolved"
  | "closed";

export interface IncidentTimelineEntry {
  at: number;
  type: IncidentActionType;
  actor: string;
  detail?: string;
}

export interface Incident {
  incidentId: string;
  title: string;
  severity: ThreatSeverity;
  status: IncidentStatus;
  agentId: string;
  projectId?: string;
  /** Alert ids that opened/escalated this incident. */
  alertIds: string[];
  createdAt: number;
  updatedAt: number;
  containedAt?: number;
  resolvedAt?: number;
  timeline: IncidentTimelineEntry[];
  /** Containment actions actually taken. */
  actionsTaken: string[];
  recoveryRecommendations: string[];
}

export interface ResponsePolicy {
  /** Severities that automatically open an incident (default high+critical). */
  autoOpenAtSeverity?: ThreatSeverity;
  /** Severities that terminate the agent's sessions (default critical). */
  terminateSessionsAtSeverity?: ThreatSeverity;
  /** Severities that suspend the agent identity (default critical). */
  suspendAgentAtSeverity?: ThreatSeverity;
  /** Severities that revoke all agent credentials (default high+critical). */
  revokeCredentialsAtSeverity?: ThreatSeverity;
  /** Engage emergency lockdown at this severity (default: never unless set). */
  lockdownAtSeverity?: ThreatSeverity;
}

export interface ForensicEvidence {
  incident: Incident;
  relatedAlerts: ThreatAlert[];
  /** Audit events for the agent around the incident window. */
  relatedAuditEvents: unknown[];
  /** Audit chain head hash at export time (external verification anchor). */
  auditHeadHash: string;
  exportedAt: number;
  exportedBy: string;
}

let incidentCounter = 0;

function recommendationsFor(alert: ThreatAlert): string[] {
  switch (alert.type) {
    case "secret-exposure":
      return [
        "Rotate every credential the agent could access in the exposure window.",
        "Revoke the agent's JIT credentials and re-issue after review.",
        "Sweep audit history for the secret value and purge downstream copies.",
      ];
    case "privilege-escalation-attempt":
      return [
        "Suspend the agent identity until an operator reviews its policy.",
        "Audit recent delegation grants issued or received by this agent.",
        "Reduce the agent's allowed scopes to the minimum required.",
      ];
    case "unauthorized-file-access":
      return [
        "Verify no protected file contents left the workspace (network audit).",
        "Tighten filesystem rules for the protected paths targeted.",
      ];
    case "unusual-network-activity":
      return [
        "Block the unseen destination in the egress/permission policy.",
        "Check for data staged for exfiltration in recent tool outputs.",
      ];
    case "repeated-policy-violation":
      return [
        "Review whether the agent is misconfigured or adversarially prompted.",
        "Consider suspending the agent pending human review.",
      ];
    default:
      return [
        "Review the evidence timeline and related audit events.",
        "Confirm containment, then resolve with operator notes.",
      ];
  }
}

export class IncidentResponder {
  private incidents = new Map<string, Incident>();
  private lockdown = false;
  private lockdownReason?: string;
  private policy: Required<ResponsePolicy>;

  constructor(
    private deps: {
      identities: AgentIdentityRegistry;
      sessions: AgentSessionRegistry;
      credentials: JitCredentialStore;
      audit: AuditSystem;
    },
    policy: ResponsePolicy = {},
  ) {
    this.policy = {
      autoOpenAtSeverity: policy.autoOpenAtSeverity ?? "high",
      terminateSessionsAtSeverity: policy.terminateSessionsAtSeverity ?? "critical",
      suspendAgentAtSeverity: policy.suspendAgentAtSeverity ?? "critical",
      revokeCredentialsAtSeverity: policy.revokeCredentialsAtSeverity ?? "high",
      lockdownAtSeverity: policy.lockdownAtSeverity ?? "critical",
    };
  }

  private shouldAct(severity: ThreatSeverity, threshold?: ThreatSeverity): boolean {
    if (threshold === undefined) return false;
    return severityRank(severity) >= severityRank(threshold);
  }

  /**
   * Handle a detector alert: open an incident when severe enough, apply
   * automatic containment per policy, and record everything to audit.
   * Returns the incident (or null when below the auto-open threshold).
   */
  public async handleAlert(alert: ThreatAlert, actor = "system", now: number = Date.now()): Promise<Incident | null> {
    if (!this.shouldAct(alert.severity, this.policy.autoOpenAtSeverity)) return null;

    incidentCounter += 1;
    const incident: Incident = {
      incidentId: `INC-${incidentCounter}`,
      title: `${alert.type} detected for agent ${alert.agentId}`,
      severity: alert.severity,
      status: "open",
      agentId: alert.agentId,
      projectId: alert.projectId,
      alertIds: [alert.alertId],
      createdAt: now,
      updatedAt: now,
      timeline: [{ at: now, type: "detected", actor, detail: alert.message }],
      actionsTaken: [],
      recoveryRecommendations: recommendationsFor(alert),
    };
    this.incidents.set(incident.incidentId, incident);

    this.deps.audit.record({
      agentId: alert.agentId,
      projectId: alert.projectId,
      category: "incident",
      verdict: "quarantined",
      action: `incident-opened:${incident.incidentId}`,
      target: alert.type,
      at: now,
      metadata: { severity: alert.severity, alertId: alert.alertId },
    });

    // Automatic containment (fail-closed ordering: sessions -> identity -> creds -> lockdown).
    if (this.shouldAct(alert.severity, this.policy.terminateSessionsAtSeverity)) {
      const n = await this.deps.sessions.terminateAllForAgent(alert.agentId, `incident:${incident.incidentId}`, now);
      if (n > 0) {
        incident.actionsTaken.push(`terminated ${n} session(s)`);
        incident.timeline.push({ at: now, type: "sessions-terminated", actor, detail: `${n} session(s)` });
      }
    }
    if (this.shouldAct(alert.severity, this.policy.suspendAgentAtSeverity)) {
      const id = this.deps.identities.get(alert.agentId);
      if (id && id.status === "active") {
        this.deps.identities.suspend(alert.agentId, actor, `incident:${incident.incidentId}`, now);
        incident.actionsTaken.push("agent identity suspended");
        incident.timeline.push({ at: now, type: "agent-suspended", actor });
      }
    }
    if (this.shouldAct(alert.severity, this.policy.revokeCredentialsAtSeverity)) {
      const n = await this.deps.credentials.revokeAllForAgent(alert.agentId, `incident:${incident.incidentId}`, now);
      if (n > 0) {
        incident.actionsTaken.push(`revoked ${n} credential(s)`);
        incident.timeline.push({ at: now, type: "credentials-revoked", actor, detail: `${n} credential(s)` });
      }
    }
    if (this.shouldAct(alert.severity, this.policy.lockdownAtSeverity) && !this.lockdown) {
      this.engageLockdown(`incident:${incident.incidentId}`, actor, now);
      incident.actionsTaken.push("emergency lockdown engaged");
      incident.timeline.push({ at: now, type: "lockdown-engaged", actor });
    }

    if (incident.actionsTaken.length > 0) {
      incident.status = "contained";
      incident.containedAt = now;
    }
    incident.updatedAt = now;
    return incident;
  }

  /** Emergency lockdown: deny-all switch (fail-closed while engaged). */
  public engageLockdown(reason: string, actor = "operator", now: number = Date.now()): void {
    this.lockdown = true;
    this.lockdownReason = reason;
    this.deps.audit.record({
      agentId: "system",
      category: "incident",
      verdict: "quarantined",
      action: "emergency-lockdown-engaged",
      target: "global",
      at: now,
      metadata: { actor, reason },
    });
  }

  public liftLockdown(actor = "operator", now: number = Date.now()): void {
    this.lockdown = false;
    this.lockdownReason = undefined;
    this.deps.audit.record({
      agentId: "system",
      category: "incident",
      verdict: "allowed",
      action: "emergency-lockdown-lifted",
      target: "global",
      at: now,
      metadata: { actor },
    });
  }

  public isLockdownEngaged(): boolean {
    return this.lockdown;
  }

  public lockdownReasonText(): string | undefined {
    return this.lockdownReason;
  }

  /** Gate used by enforcement points: while locked down, everything is denied. */
  public gateAction(agentId: string, action: string): { allowed: boolean; reason: string } {
    if (this.lockdown)
      return { allowed: false, reason: `EMERGENCY LOCKDOWN engaged (${this.lockdownReason ?? "no reason given"}) — action denied: ${action}` };
    return { allowed: true, reason: "ok" };
  }

  public get(incidentId: string): Incident | undefined {
    return this.incidents.get(incidentId);
  }

  public list(filter?: { status?: IncidentStatus; agentId?: string; minSeverity?: ThreatSeverity }): Incident[] {
    return [...this.incidents.values()].filter((i) => {
      if (filter?.status && i.status !== filter.status) return false;
      if (filter?.agentId && i.agentId !== filter.agentId) return false;
      if (filter?.minSeverity && severityRank(i.severity) < severityRank(filter.minSeverity)) return false;
      return true;
    });
  }

  /** Append an operator note / investigation entry. */
  public addNote(incidentId: string, actor: string, note: string, now: number = Date.now()): boolean {
    const inc = this.incidents.get(incidentId);
    if (!inc) return false;
    inc.timeline.push({ at: now, type: "note", actor, detail: note });
    inc.updatedAt = now;
    this.deps.audit.record({
      agentId: inc.agentId,
      category: "incident",
      verdict: "recorded",
      action: `incident-note:${incidentId}`,
      target: note.slice(0, 120),
      at: now,
      metadata: { actor },
    });
    return true;
  }

  /** Mark an incident contained (manual, after verification). */
  public markContained(incidentId: string, actor: string, now: number = Date.now()): boolean {
    const inc = this.incidents.get(incidentId);
    if (!inc || inc.status === "resolved" || inc.status === "closed") return false;
    inc.status = "contained";
    inc.containedAt = inc.containedAt ?? now;
    inc.updatedAt = now;
    inc.timeline.push({ at: now, type: "note", actor, detail: "marked contained" });
    return true;
  }

  public resolve(incidentId: string, actor: string, note?: string, now: number = Date.now()): boolean {
    const inc = this.incidents.get(incidentId);
    if (!inc || inc.status === "closed") return false;
    inc.status = "resolved";
    inc.resolvedAt = now;
    inc.updatedAt = now;
    inc.timeline.push({ at: now, type: "resolved", actor, detail: note });
    this.deps.audit.record({
      agentId: inc.agentId,
      category: "incident",
      verdict: "allowed",
      action: `incident-resolved:${incidentId}`,
      target: inc.title,
      at: now,
      metadata: { actor },
    });
    return true;
  }

  public close(incidentId: string, actor: string, now: number = Date.now()): boolean {
    const inc = this.incidents.get(incidentId);
    if (!inc) return false;
    inc.status = "closed";
    inc.updatedAt = now;
    inc.timeline.push({ at: now, type: "closed", actor });
    return true;
  }

  /**
   * Export a forensic evidence bundle: incident + related alerts + the
   * agent's audit events in the incident window + chain head anchor.
   */
  public exportEvidence(
    incidentId: string,
    alerts: ThreatAlert[],
    exportedBy = "operator",
    now: number = Date.now(),
  ): ForensicEvidence | null {
    const inc = this.incidents.get(incidentId);
    if (!inc) return null;
    const relatedAlerts = alerts.filter((a) => inc.alertIds.includes(a.alertId));
    const relatedAuditEvents = this.deps.audit.query({
      agentId: inc.agentId,
      from: inc.createdAt - 3600_000,
      to: inc.updatedAt + 3600_000,
    });
    return {
      incident: inc,
      relatedAlerts,
      relatedAuditEvents,
      auditHeadHash: this.deps.audit.headHash(),
      exportedAt: now,
      exportedBy,
    };
  }

  /** One-paragraph human-readable incident report. */
  public report(incidentId: string): string | null {
    const inc = this.incidents.get(incidentId);
    if (!inc) return null;
    const lines = [
      `Incident ${inc.incidentId} — ${inc.title}`,
      `Severity: ${inc.severity}  Status: ${inc.status}  Agent: ${inc.agentId}${inc.projectId ? `  Project: ${inc.projectId}` : ""}`,
      `Opened: ${new Date(inc.createdAt).toISOString()}${inc.resolvedAt ? `  Resolved: ${new Date(inc.resolvedAt).toISOString()}` : ""}`,
      `Actions taken: ${inc.actionsTaken.length > 0 ? inc.actionsTaken.join("; ") : "none"}`,
      `Timeline (${inc.timeline.length} entries):`,
      ...inc.timeline.map((t) => `  ${new Date(t.at).toISOString()} [${t.type}] ${t.actor}${t.detail ? ` — ${t.detail}` : ""}`),
      `Recovery recommendations:`,
      ...inc.recoveryRecommendations.map((r) => `  - ${r}`),
    ];
    return lines.join("\n");
  }
}
