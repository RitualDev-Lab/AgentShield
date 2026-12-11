/**
 * Human-in-the-Loop Approval System (Phase 1)
 *
 * Pending approval requests for dangerous agent actions (commands, sensitive
 * file access, network, dependency installs, DB operations, deletions),
 * with one-time and time-limited grants, timeouts (fail-closed), CLI prompts,
 * desktop-notification hooks, and a full approval history.
 *
 * Fail-closed contract: an expired or unanswered request is DENIED.
 */

import { randomUUID } from "node:crypto";
import type { PermissionDecision } from "./permissions.js";

export type ApprovalCategory =
  | "command"
  | "sensitive-file"
  | "network"
  | "dependency-install"
  | "database-operation"
  | "file-deletion";

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";

export interface ApprovalRequest {
  id: string;
  category: ApprovalCategory;
  agentId: string;
  /** Human-readable description of the requested action. */
  action: string;
  target: string;
  requestedAt: number;
  /** Unix ms deadline; after this the request expires (fail-closed deny). */
  expiresAt: number;
  status: ApprovalStatus;
  decidedAt?: number;
  decidedBy?: string;
  /** How long an approval remains valid: "once" = single use, number = ms TTL. */
  grantScope: "once" | number;
  /** Set when approved; cleared/consumed after use for one-time grants. */
  grantExpiresAt?: number;
  grantUsed?: boolean;
}

export interface ApprovalOptions {
  /** ms until the request expires if unanswered (default 5 min). */
  timeoutMs?: number;
  /** "once" (single use) or TTL ms for a reusable grant (default "once"). */
  grantScope?: "once" | number;
  now?: number;
}

export interface ApprovalPromptIO {
  /** Ask the human (e.g. CLI readline). Resolves true = approve. */
  prompt: (request: ApprovalRequest) => Promise<boolean>;
  /** Desktop notification hook (non-blocking). */
  notify?: (request: ApprovalRequest) => void;
}

export interface ApprovalHistoryEntry {
  requestId: string;
  category: ApprovalCategory;
  agentId: string;
  action: string;
  target: string;
  status: ApprovalStatus;
  decidedAt?: number;
  decidedBy?: string;
}

export class ApprovalManager {
  private requests = new Map<string, ApprovalRequest>();
  private historyEntries: ApprovalHistoryEntry[] = [];

  /** Create a pending request. Timeout is enforced lazily on read (fail-closed). */
  public request(
    category: ApprovalCategory,
    agentId: string,
    action: string,
    target: string,
    options: ApprovalOptions = {},
  ): ApprovalRequest {
    const now = options.now ?? Date.now();
    const req: ApprovalRequest = {
      id: randomUUID(),
      category,
      agentId,
      action,
      target,
      requestedAt: now,
      expiresAt: now + (options.timeoutMs ?? 300_000),
      status: "pending",
      grantScope: options.grantScope ?? "once",
    };
    this.requests.set(req.id, req);
    return req;
  }

  /**
   * Convenience: ask the permission engine, and if the decision is
   * "requires-approval", create an approval request. Returns the decision
   * plus the request (undefined when no approval was needed).
   */
  public gateDecision(
    decision: PermissionDecision,
    category: ApprovalCategory,
    agentId: string,
    action: string,
    target: string,
    options: ApprovalOptions = {},
  ): { decision: PermissionDecision; request?: ApprovalRequest } {
    if (!decision.requiresApproval) return { decision };
    const request = this.request(category, agentId, action, target, options);
    return {
      decision: {
        ...decision,
        allowed: false,
        reason: `${decision.reason} Approval request ${request.id} created (expires ${new Date(request.expiresAt).toISOString()}).`,
      },
      request,
    };
  }

  private expireIfStale(req: ApprovalRequest, now: number): ApprovalRequest {
    if (req.status === "pending" && now > req.expiresAt) {
      req.status = "expired";
      this.recordHistory(req);
    }
    return req;
  }

  public get(id: string, now: number = Date.now()): ApprovalRequest | undefined {
    const req = this.requests.get(id);
    return req ? this.expireIfStale(req, now) : undefined;
  }

  public listPending(now: number = Date.now()): ApprovalRequest[] {
    return [...this.requests.values()]
      .map((r) => this.expireIfStale(r, now))
      .filter((r) => r.status === "pending");
  }

  public approve(id: string, decidedBy = "local-user", now: number = Date.now()): ApprovalRequest | undefined {
    const req = this.get(id, now);
    if (!req || req.status !== "pending") return req;
    req.status = "approved";
    req.decidedAt = now;
    req.decidedBy = decidedBy;
    // One-time grants live until consumed; TTL grants expire grantScope ms after approval.
    req.grantExpiresAt = req.grantScope === "once" ? undefined : now + req.grantScope;
    req.grantUsed = false;
    this.recordHistory(req);
    return req;
  }

  public reject(id: string, decidedBy = "local-user", now: number = Date.now()): ApprovalRequest | undefined {
    const req = this.get(id, now);
    if (!req || req.status !== "pending") return req;
    req.status = "rejected";
    req.decidedAt = now;
    req.decidedBy = decidedBy;
    this.recordHistory(req);
    return req;
  }

  /**
   * Check whether an approved grant covers an action. One-time grants are
   * consumed on first use; TTL grants expire automatically. Fail-closed:
   * unknown/expired/consumed grants return false.
   */
  public consumeGrant(id: string, now: number = Date.now()): boolean {
    const req = this.get(id, now);
    if (!req || req.status !== "approved") return false;
    if (req.grantExpiresAt !== undefined && now > req.grantExpiresAt) return false;
    if (req.grantScope === "once") {
      if (req.grantUsed) return false;
      req.grantUsed = true;
    }
    return true;
  }

  /** Find a live grant matching agent + category + target (for repeat actions). */
  public findLiveGrant(
    agentId: string,
    category: ApprovalCategory,
    target: string,
    now: number = Date.now(),
  ): ApprovalRequest | undefined {
    for (const req of this.requests.values()) {
      this.expireIfStale(req, now);
      if (req.status !== "approved") continue;
      if (req.agentId !== agentId || req.category !== category || req.target !== target) continue;
      if (req.grantScope === "once" && req.grantUsed) continue;
      if (req.grantExpiresAt !== undefined && now > req.grantExpiresAt) continue;
      return req;
    }
    return undefined;
  }

  /**
   * Interactive CLI approval: notifies (desktop hook) then prompts.
   * Unanswered-within-timeout is handled by the request expiry (fail-closed).
   */
  public async promptInteractive(
    id: string,
    io: ApprovalPromptIO,
    now: number = Date.now(),
  ): Promise<ApprovalRequest | undefined> {
    const req = this.get(id, now);
    if (!req || req.status !== "pending") return req;
    io.notify?.(req);
    const approved = await io.prompt(req);
    return approved ? this.approve(id, "cli-user") : this.reject(id, "cli-user");
  }

  public history(): ApprovalHistoryEntry[] {
    // Lazily expire stale pending entries so history is complete.
    const now = Date.now();
    for (const req of this.requests.values()) this.expireIfStale(req, now);
    return [...this.historyEntries];
  }

  private recordHistory(req: ApprovalRequest): void {
    this.historyEntries.push({
      requestId: req.id,
      category: req.category,
      agentId: req.agentId,
      action: req.action,
      target: req.target,
      status: req.status,
      decidedAt: req.decidedAt,
      decidedBy: req.decidedBy,
    });
  }
}

/** Map a permission-engine decision kind to an approval category. */
export function categoryForKind(kind: string, target = ""): ApprovalCategory {
  if (kind === "command") {
    if (/\b(npm|yarn|pnpm|pip|pip3|brew|apt|dnf|gem|cargo)\s+(install|add|update)\b/i.test(target))
      return "dependency-install";
    return "command";
  }
  if (kind === "network") return "network";
  if (kind === "database" || kind === "dependency") return kind === "database" ? "database-operation" : "dependency-install";
  // filesystem
  if (/\b(rm|del|delete|unlink|rmdir)\b/i.test(target)) return "file-deletion";
  return "sensitive-file";
}
