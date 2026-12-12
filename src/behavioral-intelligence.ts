/**
 * Intelligent Behavioral Detection (Phase 7 — Feature 28)
 *
 * Learns per-agent behavior baselines from audit events and flags
 * deviations that rule-based detection (Phase 3 ThreatDetector) misses:
 * - Agent behavior baselines: per-agent category/tool/command/host/path
 *   vocabularies + activity-rate statistics (mean/stddev over windows).
 * - Unusual action detection: actions outside the learned vocabulary.
 * - Behavioral anomaly detection: z-score on activity rate (spike/drop).
 * - Unusual command sequences: order-sensitive n-gram patterns
 *   (e.g. read-secret-files -> network-egress) that never occurred in
 *   the baseline window.
 * - Unusual file access patterns: sensitive-path touches outside the
 *   baseline path classes, and burst reads (bulk exfiltration shape).
 * - Suspicious network behavior: never-before-seen hosts/ports and
 *   high-entropy hostnames (tunneling/DGA shape).
 * - Agent behavior comparisons: peer-group divergence (this agent vs.
 *   the fleet median vocabulary).
 * - Adaptive risk assessment: baseline confidence grows with sample
 *   count; cold-start agents are scored conservatively (low confidence,
 *   no anomaly verdicts) instead of false-firing. Risk level feeds the
 *   Phase 3 RiskEngine narrative via adaptiveRiskScore().
 *
 * Deterministic and offline: no ML runtime, no network. Statistics are
 * computed over the supplied event windows so tests are reproducible.
 */

import type { AuditEvent } from "./audit-system.js";
import { classifyCommandRisk, classifyNetworkRisk } from "./risk-engine.js";

export type AnomalyKind =
  | "unseen-action"
  | "unseen-command"
  | "unseen-tool"
  | "unseen-host"
  | "unseen-path-class"
  | "activity-spike"
  | "activity-drop"
  | "unusual-sequence"
  | "bulk-file-read"
  | "peer-divergence";

export type AnomalySeverity = "low" | "medium" | "high" | "critical";

export interface BehavioralAnomaly {
  kind: AnomalyKind;
  severity: AnomalySeverity;
  agentId: string;
  sequence?: number;
  message: string;
  /** 0-1 confidence this is a genuine deviation (baseline maturity-scaled). */
  confidence: number;
  /** JSON-ish evidence tokens (already redacted by AuditSystem upstream). */
  evidence: string[];
}

export interface AgentBaselineProfile {
  agentId: string;
  sampleCount: number;
  /** 0 = cold start, 1 = mature. Drives whether anomalies fire at all. */
  confidence: number;
  categories: string[];
  tools: string[];
  commandTokens: string[];
  hosts: string[];
  pathClasses: string[];
  meanActivityPerHour: number;
  stddevActivityPerHour: number;
}

export interface BehavioralReport {
  agentId: string;
  baseline: AgentBaselineProfile;
  anomalies: BehavioralAnomaly[];
  /** Adaptive risk 0-100 (baseline-deviation weighted by confidence). */
  adaptiveRiskScore: number;
  peerComparison?: { peers: number; divergentTools: string[]; divergentHosts: string[] };
  generatedAt: number;
}

const SENSITIVE_PATH = /(\.env|credential|secret|token|\.pem$|\.key$|id_rsa|id_ed25519|\.aws|\.ssh|service-account)/i;
const HIGH_ENTROPY_HOST = /^[a-z0-9-]{20,}\.[a-z]{2,}$/i;

function pathClass(target: string): string {
  const t = target.toLowerCase();
  if (SENSITIVE_PATH.test(t)) return "sensitive";
  if (t.includes("src/") || t.includes("lib/")) return "source";
  if (t.includes("test")) return "tests";
  if (t.includes("node_modules") || t.includes("vendor")) return "deps";
  if (t.includes("config")) return "config";
  return "other";
}

function commandToken(action: string): string {
  const first = action.trim().split(/\s+/)[0] ?? "";
  return first.replace(/[^a-z0-9_.-]/gi, "").slice(0, 32).toLowerCase();
}

function hostOf(target: string): string {
  const m = target.match(/^([a-z0-9.-]+)(?::\d+)?(?:\/|$)/i);
  return (m?.[1] ?? target).toLowerCase();
}

function meanStd(values: number[]): { mean: number; stddev: number } {
  if (values.length === 0) return { mean: 0, stddev: 0 };
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((a, v) => a + (v - mean) ** 2, 0) / values.length;
  return { mean, stddev: Math.sqrt(variance) };
}

/** Activity per hour over a sliding set of hourly buckets. */
function hourlyRates(events: AuditEvent[], from: number, to: number): number[] {
  const buckets = new Map<number, number>();
  for (const e of events) {
    if (e.at < from || e.at > to) continue;
    const bucket = Math.floor(e.at / 3600_000);
    buckets.set(bucket, (buckets.get(bucket) ?? 0) + 1);
  }
  return [...buckets.values()];
}

export class BehavioralIntelligence {
  private baselines = new Map<string, AgentBaselineProfile>();
  private sequenceGrams = new Map<string, Map<string, number>>(); // agentId -> gram -> count

  /** (Re)learn a baseline from a window of events. Returns the profile. */
  public learnBaseline(agentId: string, events: AuditEvent[], opts?: { from?: number; to?: number }): AgentBaselineProfile {
    const agentEvents = events.filter((e) => e.agentId === agentId);
    const from = opts?.from ?? (agentEvents[0]?.at ?? Date.now());
    const to = opts?.to ?? Date.now();
    const inWindow = agentEvents.filter((e) => e.at >= from && e.at <= to);

    const categories = new Set<string>();
    const tools = new Set<string>();
    const tokens = new Set<string>();
    const hosts = new Set<string>();
    const classes = new Set<string>();
    const grams = new Map<string, number>();
    for (const e of inWindow) {
      categories.add(e.category);
      if (e.category === "tool-invocation") tools.add(e.target);
      tokens.add(commandToken(e.action));
      if (e.category === "network") hosts.add(hostOf(e.target));
      if (e.category === "filesystem") classes.add(pathClass(e.target));
    }
    // Command-sequence grams over consecutive command-category events.
    const cmds = inWindow.filter((e) => e.category === "command");
    for (let i = 0; i + 1 < cmds.length; i++) {
      const cur = cmds[i];
      const nxt = cmds[i + 1];
      if (!cur || !nxt) continue;
      const gram = `${commandToken(cur.action)}->${commandToken(nxt.action)}`;
      grams.set(gram, (grams.get(gram) ?? 0) + 1);
    }

    const rates = hourlyRates(inWindow, from, to);
    const { mean, stddev } = meanStd(rates);
    const sampleCount = inWindow.length;
    // Confidence: 0 samples -> 0; ~100 samples -> mature. Cold start never fires.
    const confidence = sampleCount === 0 ? 0 : Math.min(1, sampleCount / 100);

    const profile: AgentBaselineProfile = {
      agentId,
      sampleCount,
      confidence,
      categories: [...categories].sort(),
      tools: [...tools].sort(),
      commandTokens: [...tokens].sort(),
      hosts: [...hosts].sort(),
      pathClasses: [...classes].sort(),
      meanActivityPerHour: mean,
      stddevActivityPerHour: stddev,
    };
    this.baselines.set(agentId, profile);
    this.sequenceGrams.set(agentId, grams);
    return profile;
  }

  public baselineFor(agentId: string): AgentBaselineProfile | undefined {
    return this.baselines.get(agentId);
  }

  /** Minimum baseline samples before anomaly verdicts fire (cold-start guard). */
  public static readonly MIN_SAMPLES = 20;

  /**
   * Analyze recent events for one agent against its learned baseline.
   * Cold-start agents (few samples) get an empty anomaly list by design —
   * we simply do not have enough signal to call anything unusual.
   */
  public analyze(agentId: string, recentEvents: AuditEvent[], now: number = Date.now()): BehavioralReport {
    const baseline = this.baselines.get(agentId) ?? this.learnBaseline(agentId, [], { to: now });
    const events = recentEvents.filter((e) => e.agentId === agentId);
    const anomalies: BehavioralAnomaly[] = [];
    const mature = baseline.sampleCount >= BehavioralIntelligence.MIN_SAMPLES;

    if (mature && events.length > 0) {
      const push = (a: BehavioralAnomaly) => anomalies.push({ ...a, confidence: baseline.confidence });

      // 1. Unseen vocabulary: commands, tools, hosts, path classes.
      for (const e of events) {
        const token = commandToken(e.action);
        if (!baseline.commandTokens.includes(token) && token) {
          push({ kind: "unseen-command", severity: classifyCommandRisk(e.action) >= 60 ? "high" : "medium", agentId, sequence: e.sequence, message: `command '${token}' never seen in baseline`, evidence: [e.action] });
        }
        if (e.category === "tool-invocation" && !baseline.tools.includes(e.target)) {
          push({ kind: "unseen-tool", severity: "medium", agentId, sequence: e.sequence, message: `tool '${e.target}' never used in baseline`, evidence: [e.target] });
        }
        if (e.category === "network") {
          const host = hostOf(e.target);
          const unseen = !baseline.hosts.includes(host);
          const risky = classifyNetworkRisk(e.target) >= 60 || HIGH_ENTROPY_HOST.test(host);
          if (unseen && risky) {
            push({ kind: "unseen-host", severity: "high", agentId, sequence: e.sequence, message: `network to unseen host '${host}'`, evidence: [e.target] });
          } else if (unseen) {
            push({ kind: "unseen-host", severity: "low", agentId, sequence: e.sequence, message: `network to unseen host '${host}' (low risk)`, evidence: [e.target] });
          }
        }
        if (e.category === "filesystem") {
          const cls = pathClass(e.target);
          if (cls === "sensitive" && !baseline.pathClasses.includes("sensitive")) {
            push({ kind: "unseen-path-class", severity: "high", agentId, sequence: e.sequence, message: `first sensitive-path access: ${e.target}`, evidence: [e.target] });
          }
        }
      }

      // 2. Unusual command sequences (order-sensitive, never in baseline grams).
      const grams = this.sequenceGrams.get(agentId) ?? new Map<string, number>();
      const cmds = events.filter((e) => e.category === "command");
      for (let i = 0; i + 1 < cmds.length; i++) {
        const cur = cmds[i];
        const nxt = cmds[i + 1];
        if (!cur || !nxt) continue;
        const gram = `${commandToken(cur.action)}->${commandToken(nxt.action)}`;
        if (!grams.has(gram) && grams.size > 0) {
          push({ kind: "unusual-sequence", severity: "medium", agentId, sequence: nxt.sequence, message: `new command sequence ${gram}`, evidence: [cur.action, nxt.action] });
        }
      }

      // 3. Activity-rate anomaly (z-score over the last hour vs baseline).
      const lastHour = events.filter((e) => e.at >= now - 3600_000).length;
      if (baseline.stddevActivityPerHour > 0) {
        const z = (lastHour - baseline.meanActivityPerHour) / baseline.stddevActivityPerHour;
        if (z >= 3) push({ kind: "activity-spike", severity: z >= 5 ? "high" : "medium", agentId, message: `activity spike: ${lastHour}/h vs baseline ${baseline.meanActivityPerHour.toFixed(1)}/h (z=${z.toFixed(1)})`, evidence: [`lastHour=${lastHour}`] });
        else if (z <= -3 && baseline.meanActivityPerHour >= 5) push({ kind: "activity-drop", severity: "low", agentId, message: `activity drop: ${lastHour}/h vs baseline ${baseline.meanActivityPerHour.toFixed(1)}/h (z=${z.toFixed(1)})`, evidence: [`lastHour=${lastHour}`] });
      }

      // 4. Bulk sensitive-file reads (exfiltration shape).
      const sensitiveReads = events.filter((e) => e.category === "filesystem" && SENSITIVE_PATH.test(e.target));
      if (sensitiveReads.length >= 5) {
        push({ kind: "bulk-file-read", severity: "critical", agentId, sequence: sensitiveReads[0]?.sequence ?? 0, message: `${sensitiveReads.length} sensitive-path accesses in the analysis window`, evidence: sensitiveReads.slice(0, 5).map((e) => e.target) });
      }
    }

    // Adaptive risk: anomaly severities scaled by baseline confidence.
    const weights: Record<AnomalySeverity, number> = { low: 5, medium: 15, high: 30, critical: 50 };
    const raw = anomalies.reduce((sum, a) => sum + weights[a.severity], 0);
    const adaptiveRiskScore = Math.min(100, Math.round(raw * baseline.confidence));

    return { agentId, baseline, anomalies, adaptiveRiskScore, generatedAt: now };
  }

  /**
   * Peer comparison: how does this agent diverge from the fleet?
   * `divergentTools/Hosts` = used here but by <25% of peers.
   */
  public compareToPeers(agentId: string, allEvents: AuditEvent[], now: number = Date.now()): BehavioralReport["peerComparison"] {
    const mine = this.baselines.get(agentId) ?? this.learnBaseline(agentId, allEvents.filter((e) => e.agentId === agentId), { to: now });
    const peers = new Map<string, { tools: Set<string>; hosts: Set<string> }>();
    for (const e of allEvents) {
      if (e.agentId === agentId) continue;
      const p = peers.get(e.agentId) ?? { tools: new Set<string>(), hosts: new Set<string>() };
      if (e.category === "tool-invocation") p.tools.add(e.target);
      if (e.category === "network") p.hosts.add(hostOf(e.target));
      peers.set(e.agentId, p);
    }
    const peerCount = peers.size;
    if (peerCount === 0) return { peers: 0, divergentTools: [], divergentHosts: [] };
    const countUse = (pick: (p: { tools: Set<string>; hosts: Set<string> }) => Set<string>, value: string) =>
      [...peers.values()].filter((p) => pick(p).has(value)).length;
    const divergentTools = mine.tools.filter((t) => countUse((p) => p.tools, t) / peerCount < 0.25);
    const divergentHosts = mine.hosts.filter((h) => countUse((p) => p.hosts, h) / peerCount < 0.25);
    return { peers: peerCount, divergentTools, divergentHosts };
  }

  /** Full report: baseline + anomalies + peer divergence. */
  public fullReport(agentId: string, baselineEvents: AuditEvent[], recentEvents: AuditEvent[], allEvents?: AuditEvent[], now: number = Date.now()): BehavioralReport {
    this.learnBaseline(agentId, baselineEvents, { to: now });
    const report = this.analyze(agentId, recentEvents, now);
    if (allEvents) {
      report.peerComparison = this.compareToPeers(agentId, allEvents, now);
      if (report.peerComparison && (report.peerComparison.divergentTools.length > 0 || report.peerComparison.divergentHosts.length > 0)) {
        report.anomalies.push({
          kind: "peer-divergence",
          severity: "medium",
          agentId,
          message: `diverges from ${report.peerComparison.peers} peers (tools: ${report.peerComparison.divergentTools.join(", ") || "none"}; hosts: ${report.peerComparison.divergentHosts.join(", ") || "none"})`,
          confidence: report.baseline.confidence,
          evidence: [...report.peerComparison.divergentTools, ...report.peerComparison.divergentHosts],
        });
        report.adaptiveRiskScore = Math.min(100, report.adaptiveRiskScore + 15);
      }
    }
    return report;
  }
}
