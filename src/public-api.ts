/**
 * Public REST API + SDK Compatibility (Phase 6)
 *
 * The developer-facing API surface over the Phase 1-5 engines:
 * - API-key authentication (scoped keys: scan / audit:read / policies /
 *   approvals / admin), timing-safe comparison, per-key revocation.
 * - Per-key rate limiting (token bucket per key, burst + refill) with
 *   explicit RateLimit-* headers; over-limit requests fail closed (429).
 * - Endpoints: POST /v1/scan, POST /v1/redact, GET /v1/audit,
 *   GET /v1/policies, GET /v1/approvals, GET /v1/health, GET /v1/version.
 * - Webhook subscriptions delegate to the Phase 5 EnterpriseWebhookStreamer
 *   (HMAC-signed SiemEvent delivery); this module adds subscription CRUD
 *   with API-key scoping.
 * - SDK version compatibility matrix (TS/Python/Go/Rust) so clients can
 *   negotiate the API version deterministically.
 *
 * Transport-independent: `PublicApi.handle(method, path, headers, body)`
 * returns a response object the HTTP server (control-plane) or tests call.
 * No sockets are opened here.
 */

import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import type { SiemEvent } from "./siem.js";
import { EnterpriseWebhookStreamer, type WebhookSubscription } from "./enterprise-sso.js";
import { redactText } from "./core-redactor.js";
import { AgentShieldEngine } from "./engine.js";
import type { AuditSystem } from "./audit-system.js";
import type { EnterpriseApprovalManager } from "./enterprise-approvals.js";
import type { PolicyManager } from "./policy-management.js";
import { assertLicensed, resolveLicenseKey, type LicenseClaims } from "./enterprise-license.js";

export type ApiScope = "scan" | "audit:read" | "policies:read" | "approvals:read" | "admin";

export interface ApiKeyRecord {
  keyId: string;
  /** scrypt "salt:hash" hex of the raw key (raw key shown once at issuance). */
  keyHash: string;
  scopes: ApiScope[];
  orgId?: string;
  createdAt: number;
  revoked: boolean;
  rateLimit: { requestsPerMinute: number; burst: number };
}

export interface RateBucket {
  tokens: number;
  lastRefillAt: number;
}

export interface ApiRequest {
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface ApiResponse {
  status: number;
  body: unknown;
  headers: Record<string, string>;
}

/** Current AgentShield API version + SDK compatibility matrix. */
export const API_VERSION = "v1";
export const SDK_COMPATIBILITY: Record<string, { apiVersions: string[]; minServerVersion: string }> = {
  typescript: { apiVersions: ["v1"], minServerVersion: "0.2.0" },
  python: { apiVersions: ["v1"], minServerVersion: "0.2.0" },
  go: { apiVersions: ["v1"], minServerVersion: "0.2.0" },
  rust: { apiVersions: ["v1"], minServerVersion: "0.2.0" },
};

// API keys are high-entropy random tokens, but stored hashes still use
// scrypt with a per-key salt (CodeQL js/insufficient-password-hash):
// a leaked key table cannot be brute-forced with a fast hash.
const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function hashKey(raw: string): string {
  const salt = randomBytes(16);
  const derived = scryptSync(raw, salt, 32, SCRYPT_OPTS);
  return `${salt.toString("hex")}:${derived.toString("hex")}`;
}

/** Recompute the scrypt hash of `raw` under the stored salt; timing-safe. */
function verifyKeyHash(stored: string, raw: string): boolean {
  const sep = stored.indexOf(":");
  if (sep <= 0) return false;
  const salt = Buffer.from(stored.slice(0, sep), "hex");
  const expected = Buffer.from(stored.slice(sep + 1), "hex");
  if (salt.length === 0 || expected.length === 0) return false;
  const derived = scryptSync(raw, salt, expected.length, SCRYPT_OPTS);
  return derived.length === expected.length && timingSafeEqual(derived, expected);
}

export interface PublicApiDeps {
  engine?: AgentShieldEngine;
  audit?: AuditSystem;
  policies?: PolicyManager;
  approvals?: EnterpriseApprovalManager;
  webhooks?: EnterpriseWebhookStreamer;
  now?: () => number;
  /**
   * Enterprise license key (Phase 2). When supplied — or when
   * AGENTSHIELD_LICENSE_KEY is set — it must verify. Local embedding
   * without license material runs unlicensed (OSS trial).
   */
  licenseKey?: string;
  licensePublicKeyDerB64?: string;
}

export class PublicApi {
  private keys = new Map<string, ApiKeyRecord>(); // keyId -> record
  private buckets = new Map<string, RateBucket>(); // keyId -> bucket
  private subscriptions = new Map<string, WebhookSubscription>();
  private engine: AgentShieldEngine;
  private webhookStreamer: EnterpriseWebhookStreamer;

  /** Verified license claims when licensed; null in unlicensed embedding. */
  public readonly license: LicenseClaims | null;

  constructor(private deps: PublicApiDeps = {}) {
    // Phase 2 license gate: supplied-but-invalid keys fail closed.
    const suppliedKey = resolveLicenseKey(deps.licenseKey);
    this.license = suppliedKey
      ? assertLicensed("publicApi", {
          licenseKey: suppliedKey,
          publicKeyDerB64: deps.licensePublicKeyDerB64,
        })
      : null;
    this.engine = deps.engine ?? new AgentShieldEngine();
    this.webhookStreamer = deps.webhooks ?? new EnterpriseWebhookStreamer();
  }

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  // --- API keys ---

  /** Issue a scoped API key. Returns the raw key once (store the hash only). */
  public issueApiKey(opts: {
    scopes: ApiScope[];
    orgId?: string;
    rateLimit?: { requestsPerMinute: number; burst: number };
  }): { keyId: string; apiKey: string; record: ApiKeyRecord } {
    const raw = `as_${randomBytes(24).toString("base64url")}`;
    const record: ApiKeyRecord = {
      keyId: `key-${randomBytes(6).toString("hex")}`,
      keyHash: hashKey(raw),
      scopes: [...opts.scopes],
      orgId: opts.orgId,
      createdAt: this.now(),
      revoked: false,
      rateLimit: opts.rateLimit ?? { requestsPerMinute: 120, burst: 20 },
    };
    this.keys.set(record.keyId, record);
    this.buckets.set(record.keyId, { tokens: record.rateLimit.burst, lastRefillAt: record.createdAt });
    return { keyId: record.keyId, apiKey: raw, record };
  }

  public revokeApiKey(keyId: string): boolean {
    const record = this.keys.get(keyId);
    if (!record || record.revoked) return false;
    record.revoked = true;
    return true;
  }

  private authenticate(headers: Record<string, string>): ApiKeyRecord | null {
    const auth = headers.authorization ?? headers.Authorization ?? "";
    const raw = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length).trim() : "";
    if (!raw) return null;
    // Salted scrypt hashes cannot be looked up by hash; verify against
    // each non-revoked record (key counts are small; verification is
    // timing-safe per record).
    for (const record of this.keys.values()) {
      if (record.revoked) continue;
      if (verifyKeyHash(record.keyHash, raw)) return record;
    }
    return null;
  }

  private requireScope(record: ApiKeyRecord, scope: ApiScope): boolean {
    return record.scopes.includes(scope) || record.scopes.includes("admin");
  }

  // --- Rate limiting (per-key token bucket) ---

  private consumeToken(record: ApiKeyRecord, now: number): { allowed: boolean; remaining: number; limit: number; resetAt: number } {
    const bucket = this.buckets.get(record.keyId) ?? { tokens: record.rateLimit.burst, lastRefillAt: now };
    const elapsedMs = Math.max(0, now - bucket.lastRefillAt);
    const refill = (elapsedMs / 60_000) * record.rateLimit.requestsPerMinute;
    bucket.tokens = Math.min(record.rateLimit.burst, bucket.tokens + refill);
    bucket.lastRefillAt = now;
    const allowed = bucket.tokens >= 1;
    if (allowed) bucket.tokens -= 1;
    this.buckets.set(record.keyId, bucket);
    const msUntilFull = bucket.tokens >= record.rateLimit.burst ? 0 : ((record.rateLimit.burst - bucket.tokens) / record.rateLimit.requestsPerMinute) * 60_000;
    return {
      allowed,
      remaining: Math.floor(bucket.tokens),
      limit: record.rateLimit.burst,
      resetAt: now + Math.max(0, msUntilFull),
    };
  }

  // --- Webhook subscriptions (over the Phase 5 streamer) ---

  public subscribe(opts: {
    url: string;
    secret: string;
    events: WebhookSubscription["events"];
    format?: WebhookSubscription["format"];
    orgId?: string;
  }): WebhookSubscription {
    const sub: WebhookSubscription = {
      id: `sub-${randomBytes(6).toString("hex")}`,
      orgId: opts.orgId,
      url: opts.url,
      secret: opts.secret,
      events: [...opts.events],
      format: opts.format ?? "json",
      active: true,
    };
    this.subscriptions.set(sub.id, sub);
    this.webhookStreamer.addSubscription(sub);
    return sub;
  }

  public unsubscribe(id: string): boolean {
    const existed = this.subscriptions.delete(id);
    if (existed) this.webhookStreamer.removeSubscription(id);
    return existed;
  }

  public listSubscriptions(orgId?: string): WebhookSubscription[] {
    return [...this.subscriptions.values()].filter((s) => !orgId || s.orgId === orgId);
  }

  /** Dispatch an event through the Phase 5 signed webhook streamer. */
  public async emitWebhook(event: SiemEvent) {
    return this.webhookStreamer.dispatchEvent(event);
  }

  // --- Request handling ---

  private err(status: number, message: string, extraHeaders: Record<string, string> = {}): ApiResponse {
    return { status, body: { error: message }, headers: { "Content-Type": "application/json", ...extraHeaders } };
  }

  private ok(body: unknown, headers: Record<string, string> = {}): ApiResponse {
    return { status: 200, body, headers: { "Content-Type": "application/json", ...headers } };
  }

  public handle(req: ApiRequest): ApiResponse {
    const now = this.now();
    const headers = req.headers ?? {};
    const method = req.method.toUpperCase();
    const path = req.path.split("?")[0] ?? req.path;

    // Public endpoints (no auth): health + version.
    if (method === "GET" && path === "/v1/health") {
      return this.ok({ status: "healthy", apiVersion: API_VERSION, timestamp: now });
    }
    if (method === "GET" && path === "/v1/version") {
      return this.ok({ apiVersion: API_VERSION, sdks: SDK_COMPATIBILITY });
    }

    const record = this.authenticate(headers);
    if (!record) return this.err(401, "missing or invalid API key");

    const rate = this.consumeToken(record, now);
    const rateHeaders = {
      "X-RateLimit-Limit": String(rate.limit),
      "X-RateLimit-Remaining": String(rate.remaining),
      "X-RateLimit-Reset": String(rate.resetAt),
    };
    if (!rate.allowed) return this.err(429, "rate limit exceeded", rateHeaders);

    const body = (req.body ?? {}) as Record<string, unknown>;

    if (method === "POST" && path === "/v1/scan") {
      if (!this.requireScope(record, "scan")) return this.err(403, "scope 'scan' required", rateHeaders);
      const text = typeof body.text === "string" ? (body.text as string) : "";
      if (!text) return this.err(400, "body.text (string) is required", rateHeaders);
      const findings = this.engine.scan(text);
      return this.ok({ findings, count: findings.length }, rateHeaders);
    }

    if (method === "POST" && path === "/v1/redact") {
      if (!this.requireScope(record, "scan")) return this.err(403, "scope 'scan' required", rateHeaders);
      const text = typeof body.text === "string" ? (body.text as string) : "";
      if (!text) return this.err(400, "body.text (string) is required", rateHeaders);
      const result = redactText(text);
      return this.ok({ sanitizedText: result.sanitizedText, findingCount: result.findings.length }, rateHeaders);
    }

    if (method === "GET" && path === "/v1/audit") {
      if (!this.requireScope(record, "audit:read")) return this.err(403, "scope 'audit:read' required", rateHeaders);
      if (!this.deps.audit) return this.err(503, "audit system not configured", rateHeaders);
      const agentId = typeof body.agentId === "string" ? (body.agentId as string) : undefined;
      const events = this.deps.audit.query(agentId ? { agentId } : {});
      return this.ok({ events, count: events.length }, rateHeaders);
    }

    if (method === "GET" && path === "/v1/policies") {
      if (!this.requireScope(record, "policies:read")) return this.err(403, "scope 'policies:read' required", rateHeaders);
      if (!this.deps.policies) return this.err(503, "policy manager not configured", rateHeaders);
      const orgId = typeof body.orgId === "string" ? (body.orgId as string) : record.orgId ?? "";
      const policies = this.deps.policies.listByScope(orgId).map((p) => ({
        policyId: p.policyId,
        name: p.name,
        scope: `${p.scope.kind}:${p.scope.scopeId}`,
        currentVersion: p.currentVersion,
      }));
      return this.ok({ policies, count: policies.length }, rateHeaders);
    }

    if (method === "GET" && path === "/v1/approvals") {
      if (!this.requireScope(record, "approvals:read")) return this.err(403, "scope 'approvals:read' required", rateHeaders);
      if (!this.deps.approvals) return this.err(503, "approval manager not configured", rateHeaders);
      const queue = this.deps.approvals.queue({ orgId: record.orgId });
      return this.ok({ queue, count: queue.length }, rateHeaders);
    }

    return this.err(404, `no route for ${method} ${path}`, rateHeaders);
  }
}
