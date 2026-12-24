import { randomBytes, timingSafeEqual } from "node:crypto";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import type { AuditBadgeTier } from "./badge-generator.js";
import type { FleetAgentTelemetryReport } from "./control-plane.js";
import {
  type AgentShieldRole,
  EnterpriseSsoValidator,
  EnterpriseWebhookStreamer,
  type JwkSet,
  type SsoUserClaims,
  type WebhookSubscription,
} from "./enterprise-sso.js";
import {
  OtlpHttpExporter,
  PrometheusMetrics,
  extractOrCreateRequestId,
} from "./observability/otel.js";
import type { RemotePolicyPayload } from "./remote-policy.js";
import { assertLicensed, resolveLicenseKey, type LicenseClaims } from "./enterprise-license.js";
import { SiemExporter } from "./siem.js";
import { VaultInjector } from "./vault.js";

export interface ControlPlaneIncidentEvent {
  id: string;
  orgId: string;
  agentId: string;
  agentRuntime: string;
  hostname: string;
  command?: string;
  ruleCategory?: string;
  reason?: string;
  severity: "critical" | "high" | "medium" | "info";
  timestamp: string;
}

export interface ScopedApiKeyConfig {
  key: string;
  roles: AgentShieldRole[];
  orgId?: string;
}

export interface ControlPlaneServerOptions {
  port?: number;
  host?: string;
  apiKey?: string;
  roleKeys?: ScopedApiKeyConfig[];
  initialPolicy?: RemotePolicyPayload;
  ssoSigningSecret?: string;
  allowedOrgIds?: string[];
  allowedOrigins?: string[];
  telemetryEncryptionKey?: string;
  expectedSsoIssuer?: string;
  expectedSsoAudience?: string;
  jwks?: JwkSet;
  jwksUri?: string;
  publicKeyPem?: string;
  samlCertPem?: string;
  samlAudience?: string;
  otelTracesEndpoint?: string;
  dependencyChecks?: Array<{ name: string; check: () => Promise<boolean> }>;
  /**
   * Enterprise license key (Phase 2). When supplied — or when
   * AGENTSHIELD_LICENSE_KEY is set, or NODE_ENV=production — the server
   * requires a valid license. Local development without any license
   * material runs as an unlicensed trial (never in production).
   */
  licenseKey?: string;
  licensePublicKeyDerB64?: string;
}

const MAX_REQUEST_BODY_BYTES = 1024 * 1024; // 1 MiB

function isBlockedWebhookHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "169.254.169.254" ||
    host.startsWith("169.254.") ||
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "0.0.0.0" ||
    host === "::"
  ) {
    return true;
  }
  return false;
}

function validateWebhookUrl(rawUrl: string): { valid: boolean; reason?: string } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return { valid: false, reason: "Webhook URL must use http: or https: protocol" };
    }
    if (!parsed.hostname || isBlockedWebhookHost(parsed.hostname)) {
      return {
        valid: false,
        reason: "Webhook URL targets a prohibited metadata or unspecified host",
      };
    }
    return { valid: true };
  } catch {
    return { valid: false, reason: "Malformed webhook URL" };
  }
}

/**
 * Lightweight, zero-external-dependency Enterprise Control Plane Server MVP.
 * Provides REST endpoints for:
 * - GET  /api/v1/health
 * - GET  /api/v1/policies/:orgId
 * - PUT  /api/v1/policies/:orgId
 * - POST /api/v1/telemetry/heartbeat
 * - POST /api/v1/telemetry/incident
 * - GET  /api/v1/incidents
 * - GET  /api/v1/overview
 */
export class ControlPlaneServer {
  private server: Server | null = null;
  private policies: Map<string, RemotePolicyPayload> = new Map();
  private heartbeats: Map<string, FleetAgentTelemetryReport> = new Map();
  private incidents: ControlPlaneIncidentEvent[] = [];
  private sseClients: Map<ServerResponse, { orgId?: string }> = new Map();
  private authFailures: Map<string, number[]> = new Map();
  private apiKey: string;
  private roleKeys: ScopedApiKeyConfig[];
  private port: number;
  private host: string;
  private allowedOrigins: string[];
  private telemetryEncryptionKey: string;
  public webhookStreamer: EnterpriseWebhookStreamer;
  public ssoValidator: EnterpriseSsoValidator;
  public readonly metrics: PrometheusMetrics;
  public readonly otelExporter: OtlpHttpExporter;
  private readonly dependencyChecks: Array<{ name: string; check: () => Promise<boolean> }>;
  /** Verified license claims when licensed; null in unlicensed dev trial. */
  public readonly license: LicenseClaims | null;

  constructor(options: ControlPlaneServerOptions = {}) {
    const isProduction = process.env.NODE_ENV === "production";

    // Phase 2 license gate: fail closed when license material is supplied
    // but invalid, and always in production. Plain local dev construction
    // (no license anywhere) remains available as an unlicensed trial so
    // the existing test suite and OSS usage are unaffected.
    const suppliedKey = resolveLicenseKey(options.licenseKey);
    if (suppliedKey || isProduction) {
      this.license = assertLicensed("server", {
        licenseKey: suppliedKey || undefined,
        publicKeyDerB64: options.licensePublicKeyDerB64,
      });
    } else {
      this.license = null;
    }
    this.port = options.port !== undefined ? options.port : 3000;
    this.host = options.host || "127.0.0.1";
    this.allowedOrigins = options.allowedOrigins || [];

    const resolvedApiKey =
      options.apiKey ||
      process.env.AGENTSHIELD_CONTROL_PLANE_API_KEY ||
      process.env.AGENTSHIELD_API_KEY;
    if (!resolvedApiKey && isProduction) {
      throw new Error(
        "ControlPlaneServer requires an explicit apiKey (or AGENTSHIELD_CONTROL_PLANE_API_KEY / AGENTSHIELD_API_KEY) when NODE_ENV=production.",
      );
    }
    this.apiKey = resolvedApiKey || randomBytes(32).toString("hex");
    this.roleKeys = options.roleKeys || [];

    const resolvedTelemetryKey =
      options.telemetryEncryptionKey ||
      process.env.AGENTSHIELD_TELEMETRY_ENCRYPTION_KEY ||
      process.env.AGENTSHIELD_TELEMETRY_KEY;
    if (!resolvedTelemetryKey && isProduction) {
      throw new Error(
        "ControlPlaneServer requires an explicit telemetryEncryptionKey (or AGENTSHIELD_TELEMETRY_ENCRYPTION_KEY) when NODE_ENV=production.",
      );
    }
    this.telemetryEncryptionKey = resolvedTelemetryKey || randomBytes(32).toString("hex");

    const resolvedSsoSecret =
      options.ssoSigningSecret ||
      process.env.AGENTSHIELD_SSO_SIGNING_SECRET ||
      process.env.AGENTSHIELD_SSO_SECRET;
    if (!resolvedSsoSecret && isProduction) {
      throw new Error(
        "ControlPlaneServer requires an explicit ssoSigningSecret (or AGENTSHIELD_SSO_SIGNING_SECRET) when NODE_ENV=production.",
      );
    }

    this.webhookStreamer = new EnterpriseWebhookStreamer();
    this.metrics = new PrometheusMetrics();
    this.otelExporter = new OtlpHttpExporter({
      serviceName: "agentshield-control-plane",
      tracesEndpoint: options.otelTracesEndpoint,
    });
    this.dependencyChecks = options.dependencyChecks || [];
    this.ssoValidator = new EnterpriseSsoValidator(
      resolvedSsoSecret || randomBytes(32).toString("hex"),
      options.allowedOrgIds || [],
      {
        expectedIssuer: options.expectedSsoIssuer,
        expectedAudience: options.expectedSsoAudience,
        jwks: options.jwks,
        jwksUri: options.jwksUri,
        publicKeyPem: options.publicKeyPem,
        samlCertPem: options.samlCertPem,
        samlAudience: options.samlAudience,
      },
    );

    // Initialize default org policy if provided
    if (options.initialPolicy) {
      this.policies.set(options.initialPolicy.orgId, options.initialPolicy);
    }
  }

  private static readonly AUTH_FAILURE_WINDOW_MS = 60_000;
  private static readonly AUTH_FAILURE_LIMIT = 30;

  private constantTimeEquals(a: string, b: string): boolean {
    const bufA = Buffer.from(a, "utf8");
    const bufB = Buffer.from(b, "utf8");
    const slotSize = Math.max(bufA.length, bufB.length, 64);
    const paddedA = Buffer.alloc(slotSize + 4);
    const paddedB = Buffer.alloc(slotSize + 4);
    paddedA.writeUInt32BE(bufA.length, 0);
    paddedB.writeUInt32BE(bufB.length, 0);
    bufA.copy(paddedA, 4);
    bufB.copy(paddedB, 4);
    return timingSafeEqual(paddedA, paddedB);
  }

  private getClientIp(req: IncomingMessage): string {
    return req.socket?.remoteAddress || "unknown";
  }

  private isAuthRateLimited(clientIp: string): boolean {
    const now = Date.now();
    const entries = this.authFailures.get(clientIp);
    if (!entries || entries.length === 0) return false;
    const recent = entries.filter((ts) => now - ts < ControlPlaneServer.AUTH_FAILURE_WINDOW_MS);
    if (recent.length === 0) {
      this.authFailures.delete(clientIp);
      return false;
    }
    this.authFailures.set(clientIp, recent);
    return recent.length >= ControlPlaneServer.AUTH_FAILURE_LIMIT;
  }

  private recordAuthFailure(clientIp: string): void {
    const now = Date.now();
    if (this.authFailures.size > 1000) {
      this.authFailures.clear();
    }
    const existing = (this.authFailures.get(clientIp) || []).filter(
      (ts) => now - ts < ControlPlaneServer.AUTH_FAILURE_WINDOW_MS,
    );
    existing.push(now);
    this.authFailures.set(clientIp, existing);
  }

  private clearAuthFailures(clientIp: string): void {
    this.authFailures.delete(clientIp);
  }

  private async authenticateRequest(req: IncomingMessage): Promise<{
    authenticated: boolean;
    mode?: "apiKey" | "sso";
    roles: AgentShieldRole[];
    orgId?: string;
    tenantId?: string;
    claims?: SsoUserClaims;
    error?: string;
  }> {
    const authHeader = req.headers.authorization;
    const apiKeyHeader = req.headers["x-api-key"];

    const bearerCredential =
      typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")
        ? authHeader.slice(7).trim()
        : "";
    const apiKeyCredential =
      typeof apiKeyHeader === "string" && apiKeyHeader.trim() ? apiKeyHeader.trim() : "";
    const token = bearerCredential || apiKeyCredential;

    if (!token) {
      return {
        authenticated: false,
        roles: [],
        error: "Missing Authorization Bearer token or X-API-Key",
      };
    }

    if (this.apiKey && this.constantTimeEquals(token, this.apiKey)) {
      return { authenticated: true, mode: "apiKey", roles: ["admin"] };
    }

    for (const entry of this.roleKeys) {
      if (entry.key && this.constantTimeEquals(token, entry.key)) {
        return {
          authenticated: true,
          mode: "apiKey",
          roles: entry.roles,
          orgId: entry.orgId,
          tenantId: entry.orgId,
        };
      }
    }

    if (!bearerCredential) {
      return { authenticated: false, roles: [], error: "Invalid API key" };
    }

    const ssoRes = await this.ssoValidator.verifyTokenAsync(bearerCredential);
    if (ssoRes.valid && ssoRes.claims) {
      return {
        authenticated: true,
        mode: "sso",
        roles: ssoRes.claims.roles,
        orgId: ssoRes.claims.orgId,
        tenantId: ssoRes.claims.tenantId || ssoRes.claims.orgId,
        claims: ssoRes.claims,
      };
    }

    return { authenticated: false, roles: [], error: ssoRes.error || "Unauthorized" };
  }

  private requireRoles(
    auth: { roles: AgentShieldRole[] },
    res: ServerResponse,
    allowedRoles: AgentShieldRole[],
  ): boolean {
    if (auth.roles.some((r) => allowedRoles.includes(r))) {
      return true;
    }
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        error: `Forbidden: requires role in [${allowedRoles.join(", ")}]`,
        roles: auth.roles,
      }),
    );
    return false;
  }

  public setPolicy(orgId: string, policy: RemotePolicyPayload): void {
    this.policies.set(orgId, policy);
  }

  public getPolicy(orgId: string): RemotePolicyPayload | undefined {
    return this.policies.get(orgId);
  }

  public getIncidents(): ControlPlaneIncidentEvent[] {
    return [...this.incidents];
  }

  public getHeartbeats(): FleetAgentTelemetryReport[] {
    return Array.from(this.heartbeats.values());
  }

  public getConnectedStreamsCount(): number {
    return this.sseClients.size;
  }

  /**
   * Broadcasts an audit event in real-time to tenant-matched Server-Sent Events subscribers
   */
  public broadcastEvent(eventType: string, data: unknown, orgId?: string): void {
    const inferredOrgId =
      orgId ??
      (data &&
      typeof data === "object" &&
      "orgId" in data &&
      typeof (data as { orgId?: unknown }).orgId === "string"
        ? (data as { orgId: string }).orgId
        : undefined);
    const message = `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const [client, meta] of this.sseClients.entries()) {
      if (meta.orgId && meta.orgId !== inferredOrgId) {
        continue;
      }
      try {
        client.write(message);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  public async start(): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server = createServer((req, res) => {
        this.handleRequest(req, res).catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      });

      this.server.listen(this.port, this.host, () => {
        const address = this.server?.address();
        const actualPort = typeof address === "object" && address ? address.port : this.port;
        this.port = actualPort;
        resolve(actualPort);
      });

      this.server.on("error", (err) => reject(err));
    });
  }

  public async stop(): Promise<void> {
    return new Promise((resolve) => {
      for (const client of this.sseClients.keys()) {
        try {
          client.end();
        } catch {
          // ignore
        }
      }
      this.sseClients.clear();

      if (this.server) {
        this.server.close(() => {
          this.server = null;
          resolve();
        });
      } else {
        resolve();
      }
    });
  }

  private async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const parsedUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = parsedUrl.pathname;
    const method = req.method || "GET";
    const requestId = extractOrCreateRequestId(req);
    const span = this.otelExporter.startSpan(`${method} ${pathname}`, req.headers.traceparent);
    span.setAttribute("http.method", method);
    span.setAttribute("http.target", pathname);
    span.setAttribute("request.id", requestId);

    res.setHeader("X-Request-Id", requestId);
    res.setHeader("traceparent", span.traceparent);
    res.once("finish", () => {
      this.metrics.inc("agentshield_http_requests_total", {
        method,
        path: pathname,
        status: String(res.statusCode || 200),
      });
      span.setAttribute("http.status_code", res.statusCode || 200);
      void span.end(res.statusCode >= 500 ? 2 : 1);
    });

    // Fail-closed browser CORS policy (restrict wildcard * by default)
    const origin = req.headers.origin;
    const secFetchSite =
      typeof req.headers["sec-fetch-site"] === "string"
        ? req.headers["sec-fetch-site"].toLowerCase()
        : undefined;
    const allowedOrigins = this.allowedOrigins;

    const isOriginAllowed = (orig: string): boolean => {
      const clean = orig.trim();
      if (!clean || clean === "null") return false;
      if (allowedOrigins.includes("*")) return /^https?:\/\/[^/\s]+$/i.test(clean);
      if (allowedOrigins.includes(clean)) return true;
      return false;
    };

    if (secFetchSite === "cross-site" && (!origin || !isOriginAllowed(origin))) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Forbidden: cross-site browser requests are blocked" }));
      return;
    }

    if (origin !== undefined) {
      if (!isOriginAllowed(origin)) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: `Forbidden: Origin '${origin}' is not authorized` }));
        return;
      }
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, X-API-Key, X-AgentShield-Org, X-Request-Id, traceparent",
      );
    } else {
      res.setHeader("Vary", "Origin");
    }

    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    // Read request body helper with size limit
    const readBody = async (): Promise<string> => {
      return new Promise((resolve, reject) => {
        let body = "";
        let totalBytes = 0;
        req.on("data", (chunk: Buffer | string) => {
          totalBytes += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk);
          if (totalBytes > MAX_REQUEST_BODY_BYTES) {
            req.destroy();
            reject(new Error("Payload too large"));
            return;
          }
          body += chunk;
        });
        req.on("end", () => resolve(body));
        req.on("error", (err) => reject(err));
      });
    };

    // Public liveness probes & Prometheus metrics
    if ((pathname === "/api/v1/health" || pathname === "/healthz") && method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "healthy",
          service: "agentshield-control-plane",
          requestId,
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    if (pathname === "/readyz" && method === "GET") {
      const checks: Record<string, boolean> = {};
      let allReady = true;
      for (const dep of this.dependencyChecks) {
        try {
          checks[dep.name] = await dep.check();
        } catch {
          checks[dep.name] = false;
        }
        if (!checks[dep.name]) allReady = false;
      }
      res.writeHead(allReady ? 200 : 503, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: allReady ? "ready" : "not_ready",
          service: "agentshield-control-plane",
          requestId,
          dependencies: checks,
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    if (pathname === "/metrics" && method === "GET") {
      this.metrics.inc("agentshield_metrics_scrapes_total");
      res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
      res.end(this.metrics.toPrometheus());
      return;
    }

    // POST /api/v1/github/webhook (Authenticated via X-Hub-Signature-256 HMAC-SHA256; fail closed if secret unset)
    if (pathname === "/api/v1/github/webhook" && method === "POST") {
      const rawBody = await readBody();
      const signature = req.headers["x-hub-signature-256"] as string | undefined;
      const eventType = req.headers["x-github-event"] as string | undefined;

      const { GitHubAppService } = await import("./github-app.js");
      const appService = new GitHubAppService();

      const secret = process.env.GITHUB_WEBHOOK_SECRET;
      if (!secret) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "GitHub webhook verification failed: GITHUB_WEBHOOK_SECRET is not configured",
          }),
        );
        return;
      }
      if (!appService.verifyWebhookSignature(rawBody, signature, secret)) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid webhook HMAC signature" }));
        return;
      }

      let payload: unknown = {};
      try {
        payload = JSON.parse(rawBody || "{}");
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Malformed JSON payload" }));
        return;
      }

      // Handle GitHub Security Advisory / repository_advisory event
      let advisoryReply:
        | ReturnType<typeof GitHubAppService.buildSecurityAdvisoryAcknowledgement>
        | undefined;
      const ghPayload = payload as import("./github-app.js").GitHubAppWebhookPayload;
      const isAdvisoryEvent =
        eventType === "repository_advisory" ||
        eventType === "security_advisory" ||
        Boolean(ghPayload?.repository_advisory || ghPayload?.security_advisory);

      if (isAdvisoryEvent) {
        const advData = ghPayload?.repository_advisory || ghPayload?.security_advisory || {};
        const repoFullName = ghPayload?.repository?.full_name || "RitualDev-Lab/AgentShield";
        advisoryReply = GitHubAppService.buildSecurityAdvisoryAcknowledgement(
          advData,
          repoFullName,
        );
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          received: true,
          event: eventType || "unknown",
          advisoryAcknowledged: Boolean(advisoryReply),
          advisoryReply,
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    // POST /api/v1/auth/sso/verify (Authenticates presented SSO JWT/JWKS or SAMLResponse via ssoValidator)
    if (pathname === "/api/v1/auth/sso/verify" && method === "POST") {
      const clientIp = this.getClientIp(req);
      if (this.isAuthRateLimited(clientIp)) {
        res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "60" });
        res.end(JSON.stringify({ valid: false, error: "Too many failed authentication attempts" }));
        return;
      }
      try {
        const body = await readBody();
        const parsed = JSON.parse(body) as {
          token?: string;
          samlResponse?: string;
          orgId?: string;
        };
        const result = parsed.samlResponse
          ? this.ssoValidator.verifySamlAssertion(parsed.samlResponse, { orgId: parsed.orgId })
          : await this.ssoValidator.verifyTokenAsync(parsed.token || "");
        if (result.valid && result.claims) {
          this.clearAuthFailures(clientIp);
          const sessionToken = this.ssoValidator.issueSessionToken(result.claims);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ valid: true, claims: result.claims, sessionToken }));
        } else {
          this.recordAuthFailure(clientIp);
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ valid: false, error: result.error }));
        }
      } catch {
        this.recordAuthFailure(clientIp);
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid verification payload" }));
      }
      return;
    }

    // Enforce API Key / SSO authentication on all remaining Control Plane routes (fail closed)
    const clientIp = this.getClientIp(req);
    if (this.isAuthRateLimited(clientIp)) {
      res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "60" });
      res.end(JSON.stringify({ error: "Too many failed authentication attempts" }));
      return;
    }
    const auth = await this.authenticateRequest(req);
    if (!auth.authenticated) {
      this.recordAuthFailure(clientIp);
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: auth.error || "Unauthorized" }));
      return;
    }
    this.clearAuthFailures(clientIp);

    // GET /api/v1/policies/:orgId
    const policyGetMatch = pathname.match(/^\/api\/v1\/policies\/([^/]+)$/);
    if (policyGetMatch && method === "GET") {
      if (!this.requireRoles(auth, res, ["admin", "security_auditor", "developer"])) return;
      const orgId = decodeURIComponent(policyGetMatch[1]);
      if (auth.orgId && auth.orgId !== orgId) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
        return;
      }
      const policy = this.policies.get(orgId);
      if (policy) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(policy));
      } else {
        // Fallback default policy if none explicitly provisioned
        const defaultPolicy: RemotePolicyPayload = {
          policyVersion: "2026.1.0",
          orgId,
          name: "Default Organization Policy",
          allowlist: [],
          entropyThreshold: 4.5,
          maskStyle: "token",
          customPatterns: [],
          enforceKernelSandbox: true,
          quarantineOnCanaryTrip: true,
          updatedAt: new Date().toISOString(),
        };
        this.policies.set(orgId, defaultPolicy);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(defaultPolicy));
      }
      return;
    }

    // PUT /api/v1/policies/:orgId (admin only)
    if (policyGetMatch && method === "PUT") {
      if (!this.requireRoles(auth, res, ["admin"])) return;
      const orgId = decodeURIComponent(policyGetMatch[1]);
      if (auth.orgId && auth.orgId !== orgId) {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
        return;
      }
      try {
        const body = await readBody();
        const payload = JSON.parse(body) as RemotePolicyPayload;
        payload.orgId = orgId;
        payload.updatedAt = new Date().toISOString();
        this.policies.set(orgId, payload);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, policy: payload }));
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid JSON payload" }));
      }
      return;
    }

    // GET /api/v1/events/stream (Real-Time SSE Audit Event Stream - admin & security_auditor)
    if (pathname === "/api/v1/events/stream" && method === "GET") {
      if (!this.requireRoles(auth, res, ["admin", "security_auditor"])) return;
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
      });

      this.sseClients.set(res, { orgId: auth.orgId });
      const scopedSubscriberCount = Array.from(this.sseClients.values()).filter(
        (c) => !auth.orgId || c.orgId === auth.orgId,
      ).length;

      res.write(": connected\n\n");
      res.write(
        `event: connected\ndata: ${JSON.stringify({
          status: "connected",
          subscriberCount: scopedSubscriberCount,
          timestamp: new Date().toISOString(),
        })}\n\n`,
      );

      req.on("close", () => {
        this.sseClients.delete(res);
      });
      return;
    }

    // POST /api/v1/policies/push or POST /api/v1/policies/:orgId/push (Centralized Remote Policy Push - admin only)
    const policyPushMatch = pathname.match(/^\/api\/v1\/policies(?:\/([^/]+))?\/push$/);
    if (policyPushMatch && method === "POST") {
      if (!this.requireRoles(auth, res, ["admin"])) return;
      try {
        const body = await readBody();
        const payload = JSON.parse(body) as {
          orgId?: string;
          policy: RemotePolicyPayload;
          targetAgents?: string[];
        };
        const targetOrg = policyPushMatch[1]
          ? decodeURIComponent(policyPushMatch[1])
          : payload.orgId || payload.policy?.orgId;

        if (!targetOrg || !payload.policy) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Missing required orgId or policy payload" }));
          return;
        }

        if (auth.orgId && auth.orgId !== targetOrg) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
          return;
        }

        payload.policy.orgId = targetOrg;
        payload.policy.updatedAt = new Date().toISOString();
        this.policies.set(targetOrg, payload.policy);

        // Broadcast policy push to tenant-matched real-time SSE streams
        this.broadcastEvent(
          "policy_push",
          {
            orgId: targetOrg,
            policy: payload.policy,
            targetAgents: payload.targetAgents || ["*"],
            timestamp: payload.policy.updatedAt,
          },
          targetOrg,
        );

        const deliveredStreamsCount = Array.from(this.sseClients.values()).filter(
          (c) => !c.orgId || c.orgId === targetOrg,
        ).length;

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            orgId: targetOrg,
            policyVersion: payload.policy.policyVersion,
            deliveredStreamsCount,
            timestamp: payload.policy.updatedAt,
          }),
        );
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid JSON policy push payload" }));
      }
      return;
    }

    // POST /api/v1/telemetry/encrypted (Encrypted Telemetry Aggregation - admin or developer)
    if (pathname === "/api/v1/telemetry/encrypted" && method === "POST") {
      if (!this.requireRoles(auth, res, ["admin", "developer"])) return;
      try {
        const body = await readBody();
        const payload = JSON.parse(body) as {
          orgId?: string;
          encryptedData: string;
          iv: string;
          tag: string;
        };
        if (auth.orgId && payload.orgId && auth.orgId !== payload.orgId) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
          return;
        }

        if (!payload.encryptedData || !payload.iv || !payload.tag) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Missing encryptedData, iv, or tag in telemetry payload",
            }),
          );
          return;
        }

        // Always decrypt with server-configured key; never trust caller-supplied payload.key
        const decrypted = VaultInjector.decryptPayload<Record<string, unknown>>(
          { ciphertext: payload.encryptedData, iv: payload.iv, tag: payload.tag },
          this.telemetryEncryptionKey,
        );

        if (!decrypted) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Telemetry decryption or authentication tag verification failed",
            }),
          );
          return;
        }

        let reportType = "unknown";
        const decryptedOrgId = typeof decrypted.orgId === "string" ? decrypted.orgId : undefined;
        if (auth.orgId && decryptedOrgId && decryptedOrgId !== auth.orgId) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
          return;
        }
        const effectiveOrgId = auth.orgId || decryptedOrgId || payload.orgId;
        if (
          decrypted.agentId &&
          decrypted.hostname &&
          typeof decrypted.totalCommandsExecuted === "number"
        ) {
          const report = {
            ...(decrypted as unknown as FleetAgentTelemetryReport),
            ...(effectiveOrgId ? { orgId: effectiveOrgId } : {}),
          };
          const key = `${report.agentId}@${report.hostname}`;
          this.heartbeats.set(key, report);
          this.broadcastEvent("heartbeat", report, effectiveOrgId);
          reportType = "heartbeat";
        } else if (decrypted.severity || decrypted.command || decrypted.ruleCategory) {
          const event = decrypted as Partial<ControlPlaneIncidentEvent>;
          const incident: ControlPlaneIncidentEvent = {
            id: `inc_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`,
            orgId: effectiveOrgId || "default",
            agentId: event.agentId || "unknown-agent",
            agentRuntime: event.agentRuntime || "generic",
            hostname: event.hostname || "localhost",
            command: event.command,
            ruleCategory: event.ruleCategory,
            reason: event.reason,
            severity: event.severity || "high",
            timestamp: new Date().toISOString(),
          };
          this.incidents.unshift(incident);
          if (this.incidents.length > 500) this.incidents.pop();
          this.broadcastEvent("incident", incident, incident.orgId);
          reportType = "incident";
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            aggregated: true,
            type: reportType,
            timestamp: new Date().toISOString(),
          }),
        );
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid encrypted telemetry request" }));
      }
      return;
    }

    // POST /api/v1/telemetry/heartbeat (admin or developer)
    if (pathname === "/api/v1/telemetry/heartbeat" && method === "POST") {
      if (!this.requireRoles(auth, res, ["admin", "developer"])) return;
      try {
        const body = await readBody();
        const report = JSON.parse(body) as FleetAgentTelemetryReport;
        if (
          auth.orgId &&
          (report as { orgId?: string }).orgId &&
          (report as { orgId?: string }).orgId !== auth.orgId
        ) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
          return;
        }
        const reportOrgId = auth.orgId || (report as { orgId?: string }).orgId;
        const storedReport = reportOrgId ? { ...report, orgId: reportOrgId } : report;
        const key = `${report.agentId}@${report.hostname}`;
        this.heartbeats.set(key, storedReport);
        this.broadcastEvent("heartbeat", storedReport, reportOrgId);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, registeredNodes: this.heartbeats.size }));
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid heartbeat payload" }));
      }
      return;
    }

    // POST /api/v1/telemetry/incident (admin or developer)
    if (pathname === "/api/v1/telemetry/incident" && method === "POST") {
      if (!this.requireRoles(auth, res, ["admin", "developer"])) return;
      try {
        const body = await readBody();
        const event = JSON.parse(body) as Partial<ControlPlaneIncidentEvent>;
        if (auth.orgId && event.orgId && event.orgId !== auth.orgId) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
          return;
        }
        const incident: ControlPlaneIncidentEvent = {
          id: `inc_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`,
          orgId: auth.orgId || event.orgId || "default",
          agentId: event.agentId || "unknown-agent",
          agentRuntime: event.agentRuntime || "generic",
          hostname: event.hostname || "localhost",
          command: event.command,
          ruleCategory: event.ruleCategory,
          reason: event.reason,
          severity: event.severity || "high",
          timestamp: new Date().toISOString(),
        };
        this.incidents.unshift(incident);
        // Retain last 500 incidents in memory
        if (this.incidents.length > 500) this.incidents.pop();

        // Broadcast to tenant-matched connected SSE streams
        this.broadcastEvent("incident", incident, incident.orgId);

        // Stream incident out to subscribed enterprise SIEM webhooks (tenant-scoped)
        const siemEvent = {
          id: incident.id,
          timestamp: incident.timestamp,
          eventType: "COMMAND_BLOCKED" as const,
          severity: incident.severity as "critical" | "high" | "medium" | "low",
          source: incident.hostname,
          actor: incident.agentId,
          orgId: incident.orgId,
          details: {
            command: incident.command,
            ruleName: incident.reason,
          },
        };
        this.webhookStreamer.dispatchEvent(siemEvent).catch(() => {});

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, incidentId: incident.id }));
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid incident payload" }));
      }
      return;
    }

    // POST /api/v1/webhooks/subscribe (admin only)
    if (pathname === "/api/v1/webhooks/subscribe" && method === "POST") {
      if (!this.requireRoles(auth, res, ["admin"])) return;
      try {
        const body = await readBody();
        const sub = JSON.parse(body) as WebhookSubscription;
        if (!sub.id || !sub.url || !sub.secret) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Missing required webhook fields: id, url, secret" }));
          return;
        }
        const urlCheck = validateWebhookUrl(sub.url);
        if (!urlCheck.valid) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: urlCheck.reason || "Invalid webhook URL" }));
          return;
        }
        if (auth.orgId && sub.orgId && sub.orgId !== auth.orgId) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: organization scope mismatch" }));
          return;
        }
        this.webhookStreamer.addSubscription({
          ...sub,
          orgId: auth.orgId || sub.orgId,
          events: sub.events || ["*"],
          format: sub.format || "json",
          active: sub.active !== false,
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, subscriptionId: sub.id }));
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid webhook subscription payload" }));
      }
      return;
    }

    // GET /api/v1/incidents (admin or security_auditor, tenant-scoped)
    if (pathname === "/api/v1/incidents" && method === "GET") {
      if (!this.requireRoles(auth, res, ["admin", "security_auditor"])) return;
      const scopedIncidents = auth.orgId
        ? this.incidents.filter((i) => i.orgId === auth.orgId)
        : this.incidents;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ incidents: scopedIncidents }));
      return;
    }

    // GET /api/v1/overview (admin or security_auditor, tenant-scoped)
    if (pathname === "/api/v1/overview" && method === "GET") {
      if (!this.requireRoles(auth, res, ["admin", "security_auditor"])) return;
      const scopedHeartbeats = Array.from(this.heartbeats.values()).filter(
        (h) => !auth.orgId || (h as { orgId?: string }).orgId === auth.orgId,
      );
      const activeNodes = scopedHeartbeats.length;
      const totalBlocked = scopedHeartbeats.reduce(
        (sum, h) => sum + (h.totalCommandsBlocked || 0),
        0,
      );
      const totalRedacted = scopedHeartbeats.reduce(
        (sum, h) => sum + (h.totalSecretsRedacted || 0),
        0,
      );

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          activeNodes,
          totalBlocked,
          totalRedacted,
          recentIncidentsCount: auth.orgId
            ? this.incidents.filter((i) => i.orgId === auth.orgId).length
            : this.incidents.length,
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    // GET /api/v1/compliance/attestation (admin or security_auditor)
    if (pathname === "/api/v1/compliance/attestation" && method === "GET") {
      if (!this.requireRoles(auth, res, ["admin", "security_auditor"])) return;
      const { EnterpriseComplianceBundleGenerator } = await import("./enterprise-bundle.js");
      const orgName = parsedUrl.searchParams.get("org") || "Enterprise Fleet";
      const pkg = EnterpriseComplianceBundleGenerator.generateBundle(
        Array.from(this.heartbeats.values()),
        [],
        undefined,
        { organizationName: orgName },
      );

      const format = parsedUrl.searchParams.get("format");
      if (format === "markdown" || format === "md") {
        const md = EnterpriseComplianceBundleGenerator.toExecutiveMarkdown(pkg);
        res.writeHead(200, { "Content-Type": "text/markdown; charset=utf-8" });
        res.end(md);
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(pkg, null, 2));
      }
      return;
    }

    // GET /api/v1/badges/:slug.svg (Dynamic SVG badge generator)
    if (pathname.startsWith("/api/v1/badges/") && pathname.endsWith(".svg") && method === "GET") {
      const { VerifiedBadgeGenerator } = await import("./badge-generator.js");
      const filename = pathname.replace("/api/v1/badges/", "").replace(".svg", "");
      const toolName = decodeURIComponent(filename).replace(/[-_]/g, " ");
      const rawTier = parsedUrl.searchParams.get("tier");
      const tier: AuditBadgeTier =
        rawTier === "sponsor"
          ? "sponsor"
          : rawTier === "enterprise"
            ? "enterprise"
            : rawTier === "owasp-llm06"
              ? "owasp-llm06"
              : "verified";
      const svg = VerifiedBadgeGenerator.generateSvgBadge(toolName, { tier });

      res.writeHead(200, {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
      });
      res.end(svg);
      return;
    }

    // GET /api/v1/badges/verify (Cryptographic verification check)
    if (pathname === "/api/v1/badges/verify" && method === "GET") {
      const { VerifiedBadgeGenerator } = await import("./badge-generator.js");
      const tool = parsedUrl.searchParams.get("tool") || "";
      const repo = parsedUrl.searchParams.get("repo") || "";
      const rawTier = parsedUrl.searchParams.get("tier");
      const tier: AuditBadgeTier = rawTier === "sponsor" ? "sponsor" : "verified";
      const hash = parsedUrl.searchParams.get("hash") || "";

      if (!tool || !repo || !hash) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Missing required query parameters: tool, repo, hash" }));
        return;
      }

      const isValid = VerifiedBadgeGenerator.verifyAuditRecord(tool, repo, tier, hash);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          valid: isValid,
          tool,
          tier,
          status: isValid ? "VERIFIED_ZERO_LEAK" : "SIGNATURE_MISMATCH",
          auditedBy: "AgentShield Security Engine",
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    // GET /api/v1/sponsorship/products (List available sponsor & audit tiers)
    if (pathname === "/api/v1/sponsorship/products" && method === "GET") {
      const { DodoPaymentsService } = await import("./dodo-payments.js");
      const dodo = new DodoPaymentsService();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ products: dodo.getAvailableProducts() }));
      return;
    }

    // POST /api/v1/sponsorship/checkout (Create Dodo Payments checkout session - admin only)
    if (pathname === "/api/v1/sponsorship/checkout" && method === "POST") {
      if (!this.requireRoles(auth, res, ["admin"])) return;
      const { DodoPaymentsService } = await import("./dodo-payments.js");
      const dodo = new DodoPaymentsService();
      try {
        const rawBody = await readBody();
        const body = JSON.parse(rawBody || "{}");
        const session = await dodo.createCheckoutSession({
          tierId: body.tierId || "sponsor-verified-badge",
          toolName: body.toolName,
          repoUrl: body.repoUrl,
          customerEmail: body.customerEmail,
          customerName: body.customerName,
          returnUrl: body.returnUrl,
        });

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(session));
      } catch (e: unknown) {
        const errorMsg = e instanceof Error ? e.message : "Failed to create checkout session";
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: errorMsg }));
      }
      return;
    }

    // GET /api/v1/transparency/ledger (Public financial transparency audit ledger)
    if (pathname === "/api/v1/transparency/ledger" && method === "GET") {
      const { PublicTransparencyLedger } = await import("./transparency-ledger.js");
      const ledger = new PublicTransparencyLedger();
      const summary = ledger.getSummary();
      const entries = ledger.getEntries();

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ summary, entries }, null, 2));
      return;
    }

    // GET /api/v1/badges/patron/:username.svg (Dynamic patron backer badge generator)
    if (
      pathname.startsWith("/api/v1/badges/patron/") &&
      pathname.endsWith(".svg") &&
      method === "GET"
    ) {
      const { PublicTransparencyLedger } = await import("./transparency-ledger.js");
      const rawUser = pathname.replace("/api/v1/badges/patron/", "").replace(".svg", "");
      const username = decodeURIComponent(rawUser);

      // Strict validation for username to prevent parameter injection / reflected attacks
      if (!/^[a-zA-Z0-9_\-\.]{1,40}$/.test(username)) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid username format" }));
        return;
      }

      const rawTier = parsedUrl.searchParams.get("tier") || "Supporter";
      const tier = /^[a-zA-Z0-9_\-\s]{1,30}$/.test(rawTier) ? rawTier : "Supporter";
      const svg = PublicTransparencyLedger.generatePatronSvgBadge(username, tier);

      res.writeHead(200, {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
      });
      res.end(svg);
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Endpoint not found" }));
  }
}
