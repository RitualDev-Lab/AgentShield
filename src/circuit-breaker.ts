import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, hostname, platform } from "node:os";
import { dirname, join } from "node:path";
import { AGENTSHIELD_VERSION } from "./version.js";

// --- Local Savings & Blocks Counter Ledger ---

export interface AgentShieldSavingsEvent {
  timestamp: string;
  category:
    | "secret_read_blocked"
    | "secret_redacted"
    | "outbound_exfil_blocked"
    | "runaway_loop_killed";
  summary: string;
  count?: number;
  usdSaved?: number;
}

export interface AgentShieldSavingsStats {
  version: number;
  updatedAt: string;
  secretsBlockedFromReads: number;
  secretsRedactedInFlight: number;
  outboundExfilBlocked: number;
  runawayLoopsKilled: number;
  estimatedUsdSaved: number;
  recentEvents: AgentShieldSavingsEvent[];
}

export function getDefaultAgentShieldStatsPath(): string {
  return (
    process.env.AGENTSHIELD_STATS_PATH || join(homedir(), ".agentshield", "savings-stats.json")
  );
}

export function emptyAgentShieldStats(): AgentShieldSavingsStats {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    secretsBlockedFromReads: 0,
    secretsRedactedInFlight: 0,
    outboundExfilBlocked: 0,
    runawayLoopsKilled: 0,
    estimatedUsdSaved: 0,
    recentEvents: [],
  };
}

export function loadAgentShieldStats(statsPath?: string): AgentShieldSavingsStats {
  const path = statsPath || getDefaultAgentShieldStatsPath();
  if (!existsSync(path)) {
    return emptyAgentShieldStats();
  }
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<AgentShieldSavingsStats>;
    return {
      version: typeof parsed.version === "number" ? parsed.version : 1,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      secretsBlockedFromReads: Number(parsed.secretsBlockedFromReads ?? 0) || 0,
      secretsRedactedInFlight: Number(parsed.secretsRedactedInFlight ?? 0) || 0,
      outboundExfilBlocked: Number(parsed.outboundExfilBlocked ?? 0) || 0,
      runawayLoopsKilled: Number(parsed.runawayLoopsKilled ?? 0) || 0,
      estimatedUsdSaved: Number(parsed.estimatedUsdSaved ?? 0) || 0,
      recentEvents: Array.isArray(parsed.recentEvents) ? parsed.recentEvents.slice(0, 25) : [],
    };
  } catch {
    return emptyAgentShieldStats();
  }
}

export function saveAgentShieldStats(
  stats: AgentShieldSavingsStats,
  statsPath?: string,
): AgentShieldSavingsStats {
  const path = statsPath || getDefaultAgentShieldStatsPath();
  const dir = dirname(path);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  const updated: AgentShieldSavingsStats = {
    ...stats,
    updatedAt: new Date().toISOString(),
    estimatedUsdSaved: Number(stats.estimatedUsdSaved.toFixed(2)),
    recentEvents: stats.recentEvents.slice(0, 25),
  };
  writeFileSync(path, `${JSON.stringify(updated, null, 2)}\n`, "utf8");
  return updated;
}

export function resetAgentShieldStats(statsPath?: string): AgentShieldSavingsStats {
  return saveAgentShieldStats(emptyAgentShieldStats(), statsPath);
}

const DEFAULT_USD_PER_EVENT: Record<AgentShieldSavingsEvent["category"], number> = {
  secret_read_blocked: 5,
  secret_redacted: 2,
  outbound_exfil_blocked: 25,
  runaway_loop_killed: 2.5,
};

export function recordAgentShieldSaving(
  event: Omit<AgentShieldSavingsEvent, "timestamp">,
  statsPath?: string,
): AgentShieldSavingsStats {
  // Skip writing developer global ~/.agentshield/savings-stats.json during unrelated tests unless overridden
  if (!statsPath && !process.env.AGENTSHIELD_STATS_PATH && process.env.NODE_TEST_CONTEXT) {
    return emptyAgentShieldStats();
  }
  try {
    const current = loadAgentShieldStats(statsPath);
    const qty = Math.max(1, event.count ?? 1);
    const usd = event.usdSaved ?? DEFAULT_USD_PER_EVENT[event.category] * qty;

    if (event.category === "secret_read_blocked") {
      current.secretsBlockedFromReads += qty;
    } else if (event.category === "secret_redacted") {
      current.secretsRedactedInFlight += qty;
    } else if (event.category === "outbound_exfil_blocked") {
      current.outboundExfilBlocked += qty;
    } else if (event.category === "runaway_loop_killed") {
      current.runawayLoopsKilled += qty;
    }
    current.estimatedUsdSaved = Number((current.estimatedUsdSaved + usd).toFixed(2));
    current.recentEvents.unshift({
      ...event,
      count: qty,
      usdSaved: Number(usd.toFixed(2)),
      timestamp: new Date().toISOString(),
    });
    current.recentEvents = current.recentEvents.slice(0, 25);
    return saveAgentShieldStats(current, statsPath);
  } catch {
    return emptyAgentShieldStats();
  }
}

export function formatAgentShieldStatsReport(stats: AgentShieldSavingsStats): string {
  const lines = [
    "🛡️  AgentShield — Blocked & Saved Report",
    "─────────────────────────────────────────",
    `Secrets Blocked (AI Reads):  ${stats.secretsBlockedFromReads}`,
    `Secrets Redacted (Stream):   ${stats.secretsRedactedInFlight}`,
    `Outbound Exfil Blocked:      ${stats.outboundExfilBlocked}`,
    `Runaway Loops / Spend Killed:${stats.runawayLoopsKilled}`,
    `Estimated Savings / Avoided: $${stats.estimatedUsdSaved.toFixed(2)}`,
    `Last Updated:                ${stats.updatedAt}`,
  ];
  if (stats.recentEvents.length > 0) {
    lines.push("", "Recent Prevented Incidents:");
    for (const ev of stats.recentEvents.slice(0, 5)) {
      lines.push(`  • [${ev.category}] ${ev.summary}`);
    }
  }
  return lines.join("\n");
}

export async function syncAgentShieldStatsToCloud(
  stats: AgentShieldSavingsStats,
  creds: { orgId: string; token: string; endpoint?: string },
  options: { fetchImpl?: typeof fetch; agentId?: string } = {},
): Promise<{ ok: boolean; error?: string }> {
  const endpoint = (creds.endpoint || "https://shield.ritualdev.in").replace(/\/$/, "");
  const host = hostname() || "local-host";
  const agentId =
    options.agentId ||
    host
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, "-")
      .slice(0, 80);
  const fetchImpl = options.fetchImpl ?? fetch;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetchImpl(`${endpoint}/api/v1/telemetry/heartbeat`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${creds.token}`,
        "X-AgentShield-Org": creds.orgId,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        agentId,
        hostname: host,
        agentRuntime: "agentshield-stats",
        osPlatform: platform(),
        totalCommandsBlocked:
          stats.secretsBlockedFromReads + stats.outboundExfilBlocked + stats.runawayLoopsKilled,
        totalSecretsRedacted: stats.secretsRedactedInFlight,
        roiMetrics: {
          secretsBlockedFromReads: stats.secretsBlockedFromReads,
          secretsRedactedInFlight: stats.secretsRedactedInFlight,
          outboundExfilBlocked: stats.outboundExfilBlocked,
          runawayLoopsKilled: stats.runawayLoopsKilled,
          estimatedUsdSaved: stats.estimatedUsdSaved,
        },
        cliVersions: { agentshield: AGENTSHIELD_VERSION },
      }),
      signal: ctrl.signal,
    });
    if (!res.ok) {
      return { ok: false, error: `HTTP ${res.status}` };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}

// --- Loop & Spend Circuit Breaker ---

export interface CircuitBreakerConfig {
  /** Repeated identical failing calls before auto-pausing/killing the session (default: 3) */
  maxRepeatedFailures?: number;
  /** Repeated identical calls regardless of outcome before killing runaway loops (default: 6) */
  maxIdenticalCalls?: number;
  /** Total tool/command calls permitted per session before hard stop (default: 100) */
  maxSessionCalls?: number;
  /** Per-session estimated API spend limit in USD (default: 5.00) */
  maxSessionSpendUsd?: number;
  /** Default estimated USD cost per tool turn when caller omits explicit cost (default: 0.05) */
  defaultCostPerCallUsd?: number;
  /** Optional path to persist state across separate CLI hook invocations */
  statePath?: string;
  /** Session TTL in ms when reading persisted state (default: 30 minutes) */
  sessionTtlMs?: number;
  /** Optional custom path for local savings ledger */
  statsPath?: string;
}

export interface CircuitCallRecord {
  toolName: string;
  input: string;
  failed?: boolean;
  errorMessage?: string;
  costUsd?: number;
}

export interface CircuitBreakerVerdict {
  tripped: boolean;
  action: "allow" | "pause" | "kill";
  reason?: string;
  category?:
    | "repeated_failure_loop"
    | "identical_call_loop"
    | "call_cap_exceeded"
    | "spend_cap_exceeded";
  totalCalls: number;
  estimatedSpendUsd: number;
  identicalCount: number;
  repeatedFailureCount: number;
  estimatedRemainingBudgetUsdSaved?: number;
}

interface PersistedCircuitState {
  updatedAt: number;
  totalCalls: number;
  estimatedSpendUsd: number;
  tripped: boolean;
  tripReason?: string;
  tripCategory?: CircuitBreakerVerdict["category"];
  identicalCounts: Record<string, number>;
  failureCounts: Record<string, number>;
}

function fingerprintCall(
  toolName: string,
  input: string,
  errorMessage?: string,
): {
  callHash: string;
  failureHash: string;
} {
  const normTool = toolName.trim().toLowerCase();
  const normInput = input.trim().replace(/\s+/g, " ");
  const callHash = createHash("sha256")
    .update(`${normTool}|${normInput}`)
    .digest("hex")
    .slice(0, 16);
  const normErr = (errorMessage || "failed").trim().slice(0, 120).toLowerCase();
  const failureHash = createHash("sha256")
    .update(`${callHash}|${normErr}`)
    .digest("hex")
    .slice(0, 16);
  return { callHash, failureHash };
}

/**
 * Loop & Spend Circuit Breaker:
 * Halts runaway agent loops (repeated failing calls, identical retry loops,
 * or session call/spend cap breaches) before burning API credits.
 */
export class LoopSpendCircuitBreaker {
  private readonly maxRepeatedFailures: number;
  private readonly maxIdenticalCalls: number;
  private readonly maxSessionCalls: number;
  private readonly maxSessionSpendUsd: number;
  private readonly defaultCostPerCallUsd: number;
  private readonly statePath?: string;
  private readonly sessionTtlMs: number;
  private readonly statsPath?: string;

  private state: PersistedCircuitState;

  constructor(config: CircuitBreakerConfig = {}) {
    this.maxRepeatedFailures = config.maxRepeatedFailures ?? 3;
    this.maxIdenticalCalls = config.maxIdenticalCalls ?? 6;
    this.maxSessionCalls = config.maxSessionCalls ?? 100;
    this.maxSessionSpendUsd = config.maxSessionSpendUsd ?? 5.0;
    this.defaultCostPerCallUsd = config.defaultCostPerCallUsd ?? 0.05;
    this.statePath = config.statePath;
    this.sessionTtlMs = config.sessionTtlMs ?? 30 * 60_000;
    this.statsPath = config.statsPath;
    this.state = this.loadState();
  }

  private emptyState(): PersistedCircuitState {
    return {
      updatedAt: Date.now(),
      totalCalls: 0,
      estimatedSpendUsd: 0,
      tripped: false,
      identicalCounts: {},
      failureCounts: {},
    };
  }

  private loadState(): PersistedCircuitState {
    if (!this.statePath || !existsSync(this.statePath)) {
      return this.emptyState();
    }
    try {
      const parsed = JSON.parse(readFileSync(this.statePath, "utf8")) as PersistedCircuitState;
      if (!parsed.updatedAt || Date.now() - parsed.updatedAt > this.sessionTtlMs) {
        return this.emptyState();
      }
      return {
        updatedAt: parsed.updatedAt,
        totalCalls: Number(parsed.totalCalls || 0),
        estimatedSpendUsd: Number(parsed.estimatedSpendUsd || 0),
        tripped: Boolean(parsed.tripped),
        tripReason: parsed.tripReason,
        tripCategory: parsed.tripCategory,
        identicalCounts: parsed.identicalCounts || {},
        failureCounts: parsed.failureCounts || {},
      };
    } catch {
      return this.emptyState();
    }
  }

  private persistState(): void {
    if (!this.statePath) return;
    const dir = dirname(this.statePath);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    this.state.updatedAt = Date.now();
    writeFileSync(this.statePath, `${JSON.stringify(this.state, null, 2)}\n`, "utf8");
  }

  public getSnapshot(): PersistedCircuitState {
    return {
      ...this.state,
      identicalCounts: { ...this.state.identicalCounts },
      failureCounts: { ...this.state.failureCounts },
    };
  }

  public reset(): void {
    this.state = this.emptyState();
    this.persistState();
  }

  /**
   * Records a tool/command execution attempt and returns whether the circuit breaker tripped.
   */
  public recordCall(record: CircuitCallRecord): CircuitBreakerVerdict {
    if (this.state.tripped) {
      return {
        tripped: true,
        action: "kill",
        reason:
          this.state.tripReason ||
          "Circuit breaker already tripped for this session. Reset before resuming.",
        category: this.state.tripCategory || "repeated_failure_loop",
        totalCalls: this.state.totalCalls,
        estimatedSpendUsd: Number(this.state.estimatedSpendUsd.toFixed(4)),
        identicalCount: 0,
        repeatedFailureCount: 0,
      };
    }

    const callCost = record.costUsd ?? this.defaultCostPerCallUsd;
    this.state.totalCalls += 1;
    this.state.estimatedSpendUsd = Number((this.state.estimatedSpendUsd + callCost).toFixed(4));

    const { callHash, failureHash } = fingerprintCall(
      record.toolName,
      record.input,
      record.errorMessage,
    );
    const identicalCount = (this.state.identicalCounts[callHash] ?? 0) + 1;
    this.state.identicalCounts[callHash] = identicalCount;

    let repeatedFailureCount = 0;
    if (record.failed) {
      repeatedFailureCount = (this.state.failureCounts[failureHash] ?? 0) + 1;
      this.state.failureCounts[failureHash] = repeatedFailureCount;
    }

    const trip = (
      category: NonNullable<CircuitBreakerVerdict["category"]>,
      action: "pause" | "kill",
      reason: string,
    ): CircuitBreakerVerdict => {
      this.state.tripped = true;
      this.state.tripReason = reason;
      this.state.tripCategory = category;
      this.persistState();
      const savedEstimate = Math.max(
        0.5,
        Number((this.maxSessionSpendUsd - this.state.estimatedSpendUsd).toFixed(2)),
      );
      recordAgentShieldSaving(
        {
          category: "runaway_loop_killed",
          summary: reason,
          usdSaved: savedEstimate,
        },
        this.statsPath,
      );
      return {
        tripped: true,
        action,
        reason,
        category,
        totalCalls: this.state.totalCalls,
        estimatedSpendUsd: this.state.estimatedSpendUsd,
        identicalCount,
        repeatedFailureCount,
        estimatedRemainingBudgetUsdSaved: savedEstimate,
      };
    };

    if (repeatedFailureCount >= this.maxRepeatedFailures) {
      return trip(
        "repeated_failure_loop",
        "kill",
        `Blocked by AgentShield Circuit Breaker: Tool '${record.toolName}' failed identically ${repeatedFailureCount} times (limit ${this.maxRepeatedFailures}). Auto-killed loop to save API credits.`,
      );
    }

    if (identicalCount >= this.maxIdenticalCalls) {
      return trip(
        "identical_call_loop",
        "pause",
        `Paused by AgentShield Circuit Breaker: Tool '${record.toolName}' called with identical input ${identicalCount} times (limit ${this.maxIdenticalCalls}). Halted runaway retry loop.`,
      );
    }

    if (this.state.totalCalls > this.maxSessionCalls) {
      return trip(
        "call_cap_exceeded",
        "kill",
        `Blocked by AgentShield Circuit Breaker: Session call count (${this.state.totalCalls}) exceeded cap (${this.maxSessionCalls}).`,
      );
    }

    if (this.state.estimatedSpendUsd > this.maxSessionSpendUsd) {
      return trip(
        "spend_cap_exceeded",
        "kill",
        `Blocked by AgentShield Circuit Breaker: Estimated session spend ($${this.state.estimatedSpendUsd.toFixed(2)}) exceeded budget cap ($${this.maxSessionSpendUsd.toFixed(2)}).`,
      );
    }

    this.persistState();
    return {
      tripped: false,
      action: "allow",
      totalCalls: this.state.totalCalls,
      estimatedSpendUsd: this.state.estimatedSpendUsd,
      identicalCount,
      repeatedFailureCount,
    };
  }
}
