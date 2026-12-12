/**
 * Complete Agent Activity Audit System (Phase 3)
 *
 * One searchable, tamper-evident record of everything agents do:
 * - Activity recording: commands, filesystem, network, tool invocations,
 *   permission decisions, blocked actions, approvals, sessions, incidents.
 * - Search: by agent, project, category, time range, verdict, free text.
 * - Exports: JSON and CSV.
 * - Tamper-evident storage: hash-chained entries (each entry commits to the
 *   previous hash) with optional HMAC sealing; `verifyChain()` detects any
 *   mutation, deletion, or reordering. Optionally mirrors into the existing
 *   file-backed `TamperEvidentLedger`.
 * - Configurable retention: max-age / max-entries pruning that preserves
 *   chain verifiability from the retained head (anchors are kept).
 */

import { createHash, createHmac, randomBytes } from "node:crypto";
import { redactText } from "./core-redactor.js";
import type { TamperEvidentLedger } from "./ledger.js";

export type AuditCategory =
  | "command"
  | "filesystem"
  | "network"
  | "tool-invocation"
  | "permission-decision"
  | "blocked-action"
  | "approval"
  | "session"
  | "credential"
  | "identity"
  | "delegation"
  | "incident"
  | "detection"
  | "system";

export type AuditVerdict = "allowed" | "blocked" | "redacted" | "quarantined" | "recorded";

export interface AuditEvent {
  /** Monotonic sequence number (starts at 1). */
  sequence: number;
  /** ISO timestamp. */
  timestamp: string;
  /** Unix ms (for retention/range math). */
  at: number;
  agentId: string;
  projectId?: string;
  sessionId?: string;
  category: AuditCategory;
  verdict: AuditVerdict;
  /** Human-readable action summary (secrets redacted before storage). */
  action: string;
  /** Target resource (path, host, command, tool name, ...). */
  target: string;
  /** Free-form metadata (values stringified; never secret-bearing by contract). */
  metadata: Record<string, string>;
  previousHash: string;
  hash: string;
  /** Optional HMAC seal when a sealing key is configured. */
  seal?: string;
}

export interface RecordAuditOptions {
  agentId: string;
  category: AuditCategory;
  verdict?: AuditVerdict;
  action: string;
  target: string;
  projectId?: string;
  sessionId?: string;
  metadata?: Record<string, unknown>;
  at?: number;
}

export interface AuditQuery {
  agentId?: string;
  projectId?: string;
  sessionId?: string;
  category?: AuditCategory | AuditCategory[];
  verdict?: AuditVerdict;
  from?: number;
  to?: number;
  /** Substring match over action + target (case-insensitive). */
  text?: string;
  limit?: number;
  offset?: number;
}

export interface RetentionPolicy {
  /** Drop events older than this many ms (0 = disabled). */
  maxAgeMs?: number;
  /** Keep at most this many events (0 = disabled). */
  maxEntries?: number;
}

export interface ChainVerification {
  valid: boolean;
  /** First broken sequence, when invalid. */
  brokenAt?: number;
  entriesChecked: number;
  reason?: string;
}

const GENESIS_HASH = "0".repeat(64);

function csvEscape(value: string): string {
  return /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

export class AuditSystem {
  private entries: AuditEvent[] = [];
  private lastHash = GENESIS_HASH;
  private counter = 0;
  private retention: RetentionPolicy;
  /** Optional anchor: hash of the last pruned entry, so chains stay verifiable. */
  private anchorHash: string | null = null;

  constructor(
    private opts: {
      /** HMAC sealing key for tamper-evident seals (optional). */
      sealingKey?: string;
      retention?: RetentionPolicy;
      /** Mirror every event into the file-backed TamperEvidentLedger. */
      ledger?: TamperEvidentLedger;
      /** Redact secrets from action/target before storage (default true). */
      redactSecrets?: boolean;
    } = {},
  ) {
    this.retention = opts.retention ?? {};
    if (!opts.sealingKey && process.env.AGENTSHIELD_AUDIT_SEAL) {
      this.opts.sealingKey = process.env.AGENTSHIELD_AUDIT_SEAL;
    }
  }

  private computeHash(parts: Omit<AuditEvent, "hash" | "seal">): string {
    const material = [
      parts.previousHash,
      parts.sequence,
      parts.timestamp,
      parts.agentId,
      parts.projectId ?? "",
      parts.sessionId ?? "",
      parts.category,
      parts.verdict,
      parts.action,
      parts.target,
      JSON.stringify(parts.metadata),
    ].join("|");
    return createHash("sha256").update(material).digest("hex");
  }

  private computeSeal(hash: string): string | undefined {
    if (!this.opts.sealingKey) return undefined;
    return createHmac("sha256", this.opts.sealingKey).update(hash).digest("hex");
  }

  /** Record an audit event. Secrets are redacted from action/target by default. */
  public record(options: RecordAuditOptions): AuditEvent {
    const at = options.at ?? Date.now();
    const timestamp = new Date(at).toISOString();
    const shouldRedact = this.opts.redactSecrets !== false;
    const action = shouldRedact ? redactText(options.action).sanitizedText : options.action;
    const target = shouldRedact ? redactText(options.target).sanitizedText : options.target;
    const metadata: Record<string, string> = {};
    for (const [k, v] of Object.entries(options.metadata ?? {})) {
      metadata[k] = typeof v === "string" ? v : JSON.stringify(v);
    }

    this.counter += 1;
    const base: Omit<AuditEvent, "hash" | "seal"> = {
      sequence: this.counter,
      timestamp,
      at,
      agentId: options.agentId,
      projectId: options.projectId,
      sessionId: options.sessionId,
      category: options.category,
      verdict: options.verdict ?? "recorded",
      action,
      target,
      metadata,
      previousHash: this.lastHash,
    };
    const hash = this.computeHash(base);
    const event: AuditEvent = { ...base, hash, seal: this.computeSeal(hash) };
    this.entries.push(event);
    this.lastHash = hash;

    // Optional mirror into the file-backed tamper-evident ledger.
    this.opts.ledger?.record(
      `${options.category}:${target}`,
      event.verdict === "allowed" || event.verdict === "recorded"
        ? "ALLOWED"
        : event.verdict === "blocked"
          ? "BLOCKED"
          : event.verdict === "redacted"
            ? "REDACTED"
            : "QUARANTINED",
      action,
      options.agentId,
    );

    this.applyRetention(at);
    return event;
  }

  private applyRetention(now: number): void {
    const { maxAgeMs, maxEntries } = this.retention;
    if (maxAgeMs && maxAgeMs > 0) {
      const cutoff = now - maxAgeMs;
      while (this.entries.length > 0) {
        const first = this.entries[0];
        if (!first || first.at >= cutoff) break;
        const dropped = this.entries.shift();
        if (!dropped) break;
        this.anchorHash = dropped.hash;
      }
    }
    if (maxEntries && maxEntries > 0) {
      while (this.entries.length > maxEntries) {
        const dropped = this.entries.shift();
        if (!dropped) break;
        this.anchorHash = dropped.hash;
      }
    }
  }

  /** Search events. Results are in sequence order. */
  public query(q: AuditQuery = {}): AuditEvent[] {
    const cats = q.category ? (Array.isArray(q.category) ? q.category : [q.category]) : undefined;
    const needle = q.text?.toLowerCase();
    let out = this.entries.filter((e) => {
      if (q.agentId && e.agentId !== q.agentId) return false;
      if (q.projectId && e.projectId !== q.projectId) return false;
      if (q.sessionId && e.sessionId !== q.sessionId) return false;
      if (cats && !cats.includes(e.category)) return false;
      if (q.verdict && e.verdict !== q.verdict) return false;
      if (q.from !== undefined && e.at < q.from) return false;
      if (q.to !== undefined && e.at > q.to) return false;
      if (needle && !`${e.action} ${e.target}`.toLowerCase().includes(needle)) return false;
      return true;
    });
    if (q.offset) out = out.slice(q.offset);
    if (q.limit !== undefined) out = out.slice(0, q.limit);
    return out;
  }

  public count(q: AuditQuery = {}): number {
    return this.query({ ...q, limit: undefined, offset: undefined }).length;
  }

  /** All retained events for an agent (history views). */
  public historyForAgent(agentId: string): AuditEvent[] {
    return this.query({ agentId });
  }

  public blockedHistory(agentId?: string): AuditEvent[] {
    return this.query({ verdict: "blocked", agentId });
  }

  /** JSON export (pretty-printed, optionally filtered). */
  public exportJson(q: AuditQuery = {}): string {
    return JSON.stringify(this.query(q), null, 2);
  }

  /** CSV export with a stable column order. */
  public exportCsv(q: AuditQuery = {}): string {
    const header = ["sequence", "timestamp", "agentId", "projectId", "sessionId", "category", "verdict", "action", "target", "hash"];
    const lines = [header.map(csvEscape).join(",")];
    for (const e of this.query(q)) {
      lines.push(
        [e.sequence, e.timestamp, e.agentId, e.projectId ?? "", e.sessionId ?? "", e.category, e.verdict, e.action, e.target, e.hash]
          .map((v) => csvEscape(String(v)))
          .join(","),
      );
    }
    return lines.join("\n");
  }

  /**
   * Verify chain integrity: sequence continuity from genesis/anchor, hash
   * recomputation, previous-hash linkage, and seals (when keyed).
   */
  public verifyChain(): ChainVerification {
    let prev = this.anchorHash ?? GENESIS_HASH;
    let expectedSeq = this.entries[0]?.sequence ?? 1;
    for (const e of this.entries) {
      if (e.sequence !== expectedSeq)
        return { valid: false, brokenAt: e.sequence, entriesChecked: e.sequence - 1, reason: `sequence gap: expected ${expectedSeq}, got ${e.sequence}` };
      if (e.previousHash !== prev)
        return { valid: false, brokenAt: e.sequence, entriesChecked: e.sequence - 1, reason: "previous-hash mismatch (tamper or deletion)" };
      const recomputed = this.computeHash({
        sequence: e.sequence,
        timestamp: e.timestamp,
        at: e.at,
        agentId: e.agentId,
        projectId: e.projectId,
        sessionId: e.sessionId,
        category: e.category,
        verdict: e.verdict,
        action: e.action,
        target: e.target,
        metadata: e.metadata,
        previousHash: e.previousHash,
      });
      if (recomputed !== e.hash)
        return { valid: false, brokenAt: e.sequence, entriesChecked: e.sequence - 1, reason: "hash mismatch (entry mutated)" };
      if (e.seal) {
        const expected = this.computeSeal(e.hash);
        if (expected !== e.seal)
          return { valid: false, brokenAt: e.sequence, entriesChecked: e.sequence - 1, reason: "seal mismatch" };
      }
      prev = e.hash;
      expectedSeq += 1;
    }
    return { valid: true, entriesChecked: this.entries.length };
  }

  /** Head hash — anchor for external notarization / SIEM anchoring. */
  public headHash(): string {
    return this.lastHash;
  }

  public size(): number {
    return this.entries.length;
  }

  /** Update retention policy live (e.g. from an enterprise control plane). */
  public setRetention(retention: RetentionPolicy): void {
    this.retention = retention;
    this.applyRetention(Date.now());
  }

  /** Snapshot of retained entries (defensive copy). */
  public all(): AuditEvent[] {
    return [...this.entries];
  }
}

/** Generate a random sealing key (for wiring AuditSystem seals). */
export function generateAuditSealingKey(): string {
  return randomBytes(32).toString("hex");
}
