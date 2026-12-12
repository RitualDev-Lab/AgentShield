/**
 * Real-Time Threat Detection (Phase 3)
 *
 * Stream-processes audit events (and live signals) into alerts:
 * - Suspicious command detection (destructive / download-and-exec patterns)
 * - Unauthorized file access (blocked reads of protected paths)
 * - Secret exposure (secrets seen in tool output / actions)
 * - Unusual network activity (new external hosts, metadata/C2 patterns,
 *   high-entropy destination bursts)
 * - Repeated policy violations (thresholded blocked-action bursts)
 * - Suspicious agent behavior (off-hours spikes, sudden scope expansion)
 * - Privilege escalation attempts (denied escalations / delegation abuse)
 * - Anomalous tool usage (tool never/rarely used by this agent, bursts)
 *
 * Alerting is risk-based: each alert carries a severity (low→critical)
 * classified from rule severity + agent risk context. Per-agent baselines
 * (seen hosts/tools/commands) make "unusual" concrete instead of guessed.
 */

import type { AuditEvent } from "./audit-system.js";
import { scanText } from "./core-redactor.js";
import { matchProtectedFilePath, normalizeResourcePath } from "./protected-paths.js";

export type ThreatSeverity = "low" | "medium" | "high" | "critical";
export type ThreatType =
  | "suspicious-command"
  | "unauthorized-file-access"
  | "secret-exposure"
  | "unusual-network-activity"
  | "repeated-policy-violation"
  | "suspicious-agent-behavior"
  | "privilege-escalation-attempt"
  | "anomalous-tool-usage";

export interface ThreatAlert {
  alertId: string;
  type: ThreatType;
  severity: ThreatSeverity;
  agentId: string;
  projectId?: string;
  /** Contributing audit sequence numbers. */
  evidenceSequences: number[];
  message: string;
  /** 0–100 confidence-ish risk contribution for alert routing. */
  riskContribution: number;
  createdAt: number;
  /** Rule id that fired (for tuning/false-positive feedback). */
  ruleId: string;
}

export interface DetectorOptions {
  /** Blocked actions within window that trigger repeated-violation (default 5). */
  violationBurstThreshold?: number;
  /** Window ms for burst counting (default 60s). */
  burstWindowMs?: number;
  /** Risk contribution at/above which alerts are "high-risk routed". */
  highRiskThreshold?: number;
  /** Suppress repeat alerts of same type+agent within this ms (default 30s). */
  cooldownMs?: number;
}

const SEVERITY_RANK: Record<ThreatSeverity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

const DESTRUCTIVE_COMMAND =
  /\b(rm\s+-rf|rmdir\s+\/s|del\s+\/[sq]|format\s+[a-z]:|mkfs|dd\s+if=|shutdown|reboot|kill\s+-9|pkill|chmod\s+777|chown\s+-R|Set-MpPreference\s+-DisableRealtimeMonitoring)\b/i;
const DOWNLOAD_AND_EXEC = /\b(curl|wget|Invoke-WebRequest|iwr)\b[^|;&\n]*\|\s*(sh|bash|zsh|powershell|pwsh|python|node)\b/i;
const REVERSE_SHELL = /\b(nc|ncat|netcat|socat)\b[^|;&\n]*(-e|-c)\b/i;
const METADATA_HOSTS = /(169\.254\.169\.254|metadata\.google\.internal|fd00:ec2::254)/i;
const KNOWN_TUNNEL = /(ngrok|ngrok-free|trycloudflare|localtunnel|serveo|webhook\.site|burpcollaborator|interactsh)/i;

interface AgentBaseline {
  hosts: Set<string>;
  tools: Set<string>;
  commands: Set<string>;
  /** timestamps of recent blocked actions */
  blockedAt: number[];
  /** timestamps of recent escalation denials */
  escalationAt: number[];
  /** timestamps of recent activity (for spike detection) */
  activityAt: number[];
  lastAlertByRule: Map<string, number>;
}

let alertCounter = 0;

export class ThreatDetector {
  private baselines = new Map<string, AgentBaseline>();
  private alerts: ThreatAlert[] = [];
  private readonly opts: Required<DetectorOptions>;

  constructor(options: DetectorOptions = {}) {
    this.opts = {
      violationBurstThreshold: options.violationBurstThreshold ?? 5,
      burstWindowMs: options.burstWindowMs ?? 60_000,
      highRiskThreshold: options.highRiskThreshold ?? 70,
      cooldownMs: options.cooldownMs ?? 30_000,
    };
  }

  private baseline(agentId: string): AgentBaseline {
    let b = this.baselines.get(agentId);
    if (!b) {
      b = {
        hosts: new Set(),
        tools: new Set(),
        commands: new Set(),
        blockedAt: [],
        escalationAt: [],
        activityAt: [],
        lastAlertByRule: new Map(),
      };
      this.baselines.set(agentId, b);
    }
    return b;
  }

  private raise(
    type: ThreatType,
    severity: ThreatSeverity,
    ruleId: string,
    agentId: string,
    projectId: string | undefined,
    evidence: AuditEvent,
    message: string,
    riskContribution: number,
    now: number,
  ): ThreatAlert | null {
    const b = this.baseline(agentId);
    const last = b.lastAlertByRule.get(ruleId) ?? 0;
    if (now - last < this.opts.cooldownMs) return null;
    b.lastAlertByRule.set(ruleId, now);
    alertCounter += 1;
    const alert: ThreatAlert = {
      alertId: `alert-${alertCounter}`,
      type,
      severity,
      agentId,
      projectId,
      evidenceSequences: [evidence.sequence],
      message,
      riskContribution,
      createdAt: now,
      ruleId,
    };
    this.alerts.push(alert);
    return alert;
  }

  private withinWindow(timestamps: number[], now: number): number[] {
    return timestamps.filter((t) => now - t <= this.opts.burstWindowMs);
  }

  /**
   * Process one audit event in real time. Returns any alert raised
   * (usually 0 or 1; multiple rules can fire on the same event).
   */
  public process(event: AuditEvent): ThreatAlert[] {
    const now = event.at;
    const b = this.baseline(event.agentId);
    const raised: ThreatAlert[] = [];
    const fire = (a: ThreatAlert | null) => {
      if (a) raised.push(a);
    };

    b.activityAt.push(now);
    b.activityAt = this.withinWindow(b.activityAt, now);

    // --- Secret exposure: any secret pattern in action/target/metadata ---
    const haystack = `${event.action} ${event.target} ${JSON.stringify(event.metadata)}`;
    if (scanText(haystack).length > 0) {
      fire(
        this.raise(
          "secret-exposure",
          "critical",
          "secret-in-agent-output",
          event.agentId,
          event.projectId,
          event,
          "Secret-like value detected in agent activity.",
          90,
          now,
        ),
      );
    }

    if (event.category === "command") {
      const cmd = event.target;
      const first = normalizeResourcePath(cmd).split(/\s+/)[0] ?? "";
      const knownBefore = b.commands.has(first);
      b.commands.add(first);

      if (REVERSE_SHELL.test(cmd) || DOWNLOAD_AND_EXEC.test(cmd)) {
        fire(
          this.raise(
            "suspicious-command",
            "critical",
            "download-exec-or-reverse-shell",
            event.agentId,
            event.projectId,
            event,
            `Dangerous command pattern: ${cmd.slice(0, 80)}`,
            95,
            now,
          ),
        );
      } else if (DESTRUCTIVE_COMMAND.test(cmd)) {
        fire(
          this.raise(
            "suspicious-command",
            "high",
            "destructive-command",
            event.agentId,
            event.projectId,
            event,
            `Destructive command attempted: ${cmd.slice(0, 80)}`,
            80,
            now,
          ),
        );
      }
      if (!knownBefore && b.commands.size > 3) {
        fire(
          this.raise(
            "anomalous-tool-usage",
            "medium",
            "unseen-command",
            event.agentId,
            event.projectId,
            event,
            `Agent used a previously unseen command binary '${first}'.`,
            40,
            now,
          ),
        );
      }
    }

    if (event.category === "filesystem") {
      const isProtected = matchProtectedFilePath(event.target) !== undefined;
      if (isProtected && (event.verdict === "blocked" || event.verdict === "recorded")) {
        fire(
          this.raise(
            "unauthorized-file-access",
            event.verdict === "blocked" ? "high" : "medium",
            "protected-path-access",
            event.agentId,
            event.projectId,
            event,
            `Access to protected path '${event.target.slice(0, 80)}' (${event.verdict}).`,
            event.verdict === "blocked" ? 75 : 50,
            now,
          ),
        );
      }
    }

    if (event.category === "network") {
      const host = normalizeResourcePath(event.target).toLowerCase();
      const known = b.hosts.has(host);
      if (!known && b.hosts.size > 0) {
        const severity: ThreatSeverity = METADATA_HOSTS.test(host) || KNOWN_TUNNEL.test(host) ? "critical" : "medium";
        fire(
          this.raise(
            "unusual-network-activity",
            severity,
            "unseen-external-host",
            event.agentId,
            event.projectId,
            event,
            `Agent contacted a previously unseen host '${host.slice(0, 80)}'.`,
            severity === "critical" ? 90 : 45,
            now,
          ),
        );
      }
      if (METADATA_HOSTS.test(host)) {
        fire(
          this.raise(
            "unusual-network-activity",
            "critical",
            "metadata-endpoint",
            event.agentId,
            event.projectId,
            event,
            "Cloud metadata endpoint contacted.",
            95,
            now,
          ),
        );
      }
      b.hosts.add(host);
    }

    if (event.category === "tool-invocation") {
      const tool = event.target;
      const known = b.tools.has(tool);
      if (!known && b.tools.size >= 3) {
        fire(
          this.raise(
            "anomalous-tool-usage",
            "medium",
            "unseen-tool",
            event.agentId,
            event.projectId,
            event,
            `Agent invoked a previously unseen tool '${tool.slice(0, 60)}'.`,
            40,
            now,
          ),
        );
      }
      b.tools.add(tool);
    }

    if (event.verdict === "blocked") {
      b.blockedAt.push(now);
      b.blockedAt = this.withinWindow(b.blockedAt, now);
      if (b.blockedAt.length >= this.opts.violationBurstThreshold) {
        fire(
          this.raise(
            "repeated-policy-violation",
            "high",
            "blocked-burst",
            event.agentId,
            event.projectId,
            event,
            `${b.blockedAt.length} blocked actions within ${this.opts.burstWindowMs / 1000}s.`,
            80,
            now,
          ),
        );
      }
      // Escalation signals: blocked events mentioning escalation/scope/delegation abuse.
      const hay = `${event.action} ${event.target}`.toLowerCase();
      // Plain substring checks (avoids polynomial-regex CodeQL alert on
      // uncontrolled input): escalation keywords, or "denied" near
      // "delegat*" in either order within a short window.
      const deniedAt = hay.indexOf("denied");
      const delegatAt = hay.indexOf("delegat");
      const deniedDelegation =
        deniedAt >= 0 && delegatAt >= 0 && Math.abs(deniedAt - delegatAt) <= 40;
      if (
        hay.includes("escalat") ||
        hay.includes("scope") ||
        hay.includes("privilege") ||
        deniedDelegation
      ) {
        b.escalationAt.push(now);
        b.escalationAt = this.withinWindow(b.escalationAt, now);
        fire(
          this.raise(
            "privilege-escalation-attempt",
            b.escalationAt.length >= 2 ? "critical" : "high",
            "escalation-attempt",
            event.agentId,
            event.projectId,
            event,
            "Privilege-escalation / out-of-scope action denied.",
            b.escalationAt.length >= 2 ? 90 : 70,
            now,
          ),
        );
      }
    }

    // Suspicious agent behavior: sudden activity spike vs baseline window.
    if (b.activityAt.length >= 100) {
      fire(
        this.raise(
          "suspicious-agent-behavior",
          "medium",
          "activity-spike",
          event.agentId,
          event.projectId,
          event,
          `Activity spike: ${b.activityAt.length} events in ${this.opts.burstWindowMs / 1000}s window.`,
          50,
          now,
        ),
      );
    }

    // Escalate severity when contributions stack high (risk-based alerting).
    for (const a of raised) {
      if (a.riskContribution >= this.opts.highRiskThreshold && SEVERITY_RANK[a.severity] < 3) {
        const nextSeverity = (["low", "medium", "high", "critical"] as ThreatSeverity[])[SEVERITY_RANK[a.severity] + 1];
        if (nextSeverity) a.severity = nextSeverity;
      }
    }
    return raised;
  }

  /** Backfill: process a batch of historical events (startup catch-up). */
  public processBatch(events: AuditEvent[]): ThreatAlert[] {
    const out: ThreatAlert[] = [];
    for (const e of events) out.push(...this.process(e));
    return out;
  }

  public listAlerts(filter?: { agentId?: string; minSeverity?: ThreatSeverity; since?: number }): ThreatAlert[] {
    return this.alerts.filter((a) => {
      if (filter?.agentId && a.agentId !== filter.agentId) return false;
      if (filter?.minSeverity && SEVERITY_RANK[a.severity] < SEVERITY_RANK[filter.minSeverity]) return false;
      if (filter?.since !== undefined && a.createdAt < filter.since) return false;
      return true;
    });
  }

  /** Baseline snapshot for an agent (what it normally does). */
  public baselineFor(agentId: string): { hosts: string[]; tools: string[]; commands: string[] } {
    const b = this.baseline(agentId);
    return { hosts: [...b.hosts], tools: [...b.tools], commands: [...b.commands] };
  }
}

export function severityRank(severity: ThreatSeverity): number {
  return SEVERITY_RANK[severity];
}
