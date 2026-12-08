import {
  type KeyObject,
  X509Certificate,
  createHash,
  createHmac,
  createPublicKey,
  createVerify,
  verify as cryptoVerify,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { type SiemEvent, SiemExporter } from "./siem.js";

function trimTrailingSlash(url: string): string {
  let u = url.trim();
  while (u.endsWith("/")) {
    u = u.slice(0, -1);
  }
  return u;
}

export interface WebhookSubscription {
  id: string;
  orgId?: string;
  url: string;
  secret: string; // HMAC signing secret
  events: Array<"SECRET_LEAK_DETECTED" | "COMMAND_BLOCKED" | "VAULT_INJECTION" | "*">;
  format: "json" | "cef" | "syslog";
  headers?: Record<string, string>;
  active: boolean;
}

export interface WebhookDispatchResult {
  subscriptionId: string;
  url: string;
  delivered: boolean;
  statusCode?: number;
  durationMs: number;
  error?: string;
}

export type AgentShieldRole = "admin" | "security_auditor" | "developer";

export interface SsoUserClaims {
  sub: string;
  email: string;
  name: string;
  orgId: string;
  tenantId?: string;
  roles: AgentShieldRole[];
  groups?: string[];
  provider: "saml" | "oidc" | "google" | "okta" | "azure_ad";
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
}

export interface JwkSet {
  keys: Array<Record<string, unknown>>;
}

export interface EnterpriseSsoValidatorOptions {
  expectedIssuer?: string;
  expectedAudience?: string;
  clockToleranceSeconds?: number;
  jwks?: JwkSet;
  jwksUri?: string;
  publicKeyPem?: string;
  samlCertPem?: string;
  samlAudience?: string;
  enforceReplayProtection?: boolean;
  roleMapping?: Record<string, AgentShieldRole>;
}

export interface SsoTokenVerificationResult {
  valid: boolean;
  claims?: SsoUserClaims;
  error?: string;
}

export function normalizeSsoRoles(
  rawRoles: unknown,
  roleMapping?: Record<string, AgentShieldRole>,
): AgentShieldRole[] {
  const list = Array.isArray(rawRoles) ? rawRoles : typeof rawRoles === "string" ? [rawRoles] : [];
  const normalized = new Set<AgentShieldRole>();
  for (const item of list) {
    const raw = String(item).trim();
    if (!raw) continue;
    const mapped = roleMapping?.[raw] ?? roleMapping?.[raw.toLowerCase()];
    if (mapped) {
      normalized.add(mapped);
      continue;
    }
    const lower = raw.toLowerCase();
    if (lower === "admin" || lower === "administrator" || lower === "owner") {
      normalized.add("admin");
    } else if (
      lower === "security_auditor" ||
      lower === "security-auditor" ||
      lower === "auditor" ||
      lower === "secops"
    ) {
      normalized.add("security_auditor");
    } else if (lower === "developer" || lower === "dev" || lower === "member" || lower === "user") {
      normalized.add("developer");
    }
  }
  if (normalized.size === 0) {
    normalized.add("developer");
  }
  return Array.from(normalized);
}

/**
 * Enterprise Webhook Streamer & SIEM Dispatcher:
 * Delivers cryptographic HMAC-SHA256 signed incident streams to enterprise SIEM platforms:
 * - Datadog, Splunk (HEC), AWS EventBridge, Slack/Teams webhooks.
 */
export class EnterpriseWebhookStreamer {
  private subscriptions: Map<string, WebhookSubscription> = new Map();

  constructor(initialSubscriptions: WebhookSubscription[] = []) {
    for (const sub of initialSubscriptions) {
      this.subscriptions.set(sub.id, sub);
    }
  }

  public addSubscription(sub: WebhookSubscription): void {
    this.subscriptions.set(sub.id, sub);
  }

  public removeSubscription(id: string): boolean {
    return this.subscriptions.delete(id);
  }

  public getSubscriptions(): WebhookSubscription[] {
    return Array.from(this.subscriptions.values());
  }

  /**
   * Generates HMAC-SHA256 signature header for webhook payloads
   */
  public static signPayload(payload: string, secret: string): string {
    return createHmac("sha256", secret).update(payload).digest("hex");
  }

  /**
   * Dispatches an event to all matched active webhook subscriptions
   */
  public async dispatchEvent(event: SiemEvent): Promise<WebhookDispatchResult[]> {
    const results: WebhookDispatchResult[] = [];
    const activeSubs = Array.from(this.subscriptions.values()).filter((s) => s.active);

    for (const sub of activeSubs) {
      if (!sub.events.includes("*") && !sub.events.includes(event.eventType)) {
        continue;
      }
      if (sub.orgId && event.orgId !== sub.orgId) {
        continue;
      }

      const exporter = new SiemExporter({ format: sub.format });
      const serialized = exporter.exportEvent(event, sub.format);
      const signature = EnterpriseWebhookStreamer.signPayload(serialized, sub.secret);

      const startTime = Date.now();
      try {
        const response = await fetch(sub.url, {
          method: "POST",
          headers: {
            "Content-Type": sub.format === "json" ? "application/json" : "text/plain",
            "X-AgentShield-Signature": `sha256=${signature}`,
            "X-AgentShield-Event": event.eventType,
            "User-Agent": "AgentShield-SIEM-Streamer",
            ...(sub.headers || {}),
          },
          body: serialized,
        });

        results.push({
          subscriptionId: sub.id,
          url: sub.url,
          delivered: response.ok,
          statusCode: response.status,
          durationMs: Date.now() - startTime,
        });
      } catch (err: unknown) {
        results.push({
          subscriptionId: sub.id,
          url: sub.url,
          delivered: false,
          durationMs: Date.now() - startTime,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    return results;
  }
}

const JWKS_CACHE_TTL_MS = 300_000;
const MAX_REPLAY_ENTRIES = 10_000;

function normalizePemCertificate(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.includes("-----BEGIN")) {
    return trimmed;
  }
  const clean = trimmed.replace(/\s+/g, "");
  const wrapped = clean.match(/.{1,64}/g)?.join("\n") || clean;
  return `-----BEGIN CERTIFICATE-----\n${wrapped}\n-----END CERTIFICATE-----`;
}

function normalizeXmlForC14n(xml: string): string {
  return xml.replace(/\r\n?/g, "\n").replace(/>\s+</g, "><").trim();
}

function stripEnvelopedSignature(xml: string): string {
  return xml.replace(/<(?:[\w-]+:)?Signature\b[^>]*>[\s\S]*?<\/(?:[\w-]+:)?Signature>/i, "");
}

function findUniqueElementById(xml: string, targetId: string): string | null {
  const escapedId = targetId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const openRe = new RegExp(
    `<((?:[\\w-]+:)?(?:Assertion|Response))\\b[^>]*\\bID=["']${escapedId}["'][^>]*>`,
    "gi",
  );
  const matches = Array.from(xml.matchAll(openRe));
  if (matches.length !== 1) return null;

  const match = matches[0];
  const tagName = match[1];
  const startIdx = match.index ?? 0;
  const closeTag = `</${tagName}>`;
  const closeIdx = xml.indexOf(closeTag, startIdx);
  if (closeIdx === -1) return null;
  return xml.slice(startIdx, closeIdx + closeTag.length);
}

/**
 * Enterprise Single Sign-On (SSO) & RBAC Validator:
 * Validates corporate bearer tokens (HMAC HS256, OIDC/JWKS RS256/RS384/RS512/ES256/ES384, SAML 2.0)
 * and extracts tenant-scoped RBAC roles for Okta, Azure AD, and Google Workspace.
 */
export class EnterpriseSsoValidator {
  private signingSecret: string;
  private allowedOrgIds: Set<string>;
  private expectedIssuer?: string;
  private expectedAudience?: string;
  private clockToleranceSeconds: number;
  private jwks?: JwkSet;
  private jwksUri?: string;
  private publicKeyPem?: string;
  private samlCertPem?: string;
  private samlAudience?: string;
  private enforceReplayProtection: boolean;
  private roleMapping?: Record<string, AgentShieldRole>;
  private jwksCache: {
    uri: string;
    keys: Array<Record<string, unknown>>;
    expiresAt: number;
  } | null = null;
  private consumedReplayIds = new Map<string, number>();

  constructor(
    signingSecret: string,
    allowedOrgIds: string[] = [],
    options: EnterpriseSsoValidatorOptions = {},
  ) {
    this.signingSecret = signingSecret;
    this.allowedOrgIds = new Set(allowedOrgIds);
    this.expectedIssuer = options.expectedIssuer;
    this.expectedAudience = options.expectedAudience;
    this.clockToleranceSeconds = options.clockToleranceSeconds ?? 0;
    this.jwks = options.jwks;
    this.jwksUri = options.jwksUri;
    this.publicKeyPem = options.publicKeyPem;
    this.samlCertPem = options.samlCertPem;
    this.samlAudience = options.samlAudience ?? options.expectedAudience;
    this.enforceReplayProtection = options.enforceReplayProtection ?? true;
    this.roleMapping = options.roleMapping;
  }

  public consumeReplayId(replayKey: string, ttlSeconds = 3600): boolean {
    const now = Date.now();
    for (const [k, expMs] of this.consumedReplayIds.entries()) {
      if (expMs <= now) {
        this.consumedReplayIds.delete(k);
      }
    }
    if (this.consumedReplayIds.has(replayKey)) {
      return false;
    }
    if (this.consumedReplayIds.size >= MAX_REPLAY_ENTRIES) {
      const oldest = this.consumedReplayIds.keys().next().value;
      if (oldest) this.consumedReplayIds.delete(oldest);
    }
    this.consumedReplayIds.set(replayKey, now + Math.max(60, ttlSeconds) * 1000);
    return true;
  }

  private resolveStaticAsymmetricKey(kid?: string): KeyObject | null {
    if (this.publicKeyPem) {
      try {
        return createPublicKey(this.publicKeyPem);
      } catch {
        return null;
      }
    }
    const keys = this.jwks?.keys ?? this.jwksCache?.keys;
    if (!keys || keys.length === 0) return null;
    const jwk = kid
      ? keys.find((k) => k.kid === kid)
      : keys.find((k) => k.use === "sig") || keys[0];
    if (!jwk) return null;
    try {
      return createPublicKey({
        key: jwk as unknown as import("node:crypto").webcrypto.JsonWebKey,
        format: "jwk",
      });
    } catch {
      return null;
    }
  }

  private async resolveAsyncAsymmetricKey(
    kid?: string,
    options: EnterpriseSsoValidatorOptions = {},
  ): Promise<KeyObject | null> {
    const staticPem = options.publicKeyPem ?? this.publicKeyPem;
    if (staticPem) {
      return createPublicKey(staticPem);
    }
    let keys = options.jwks?.keys ?? this.jwks?.keys;
    const uri = options.jwksUri ?? this.jwksUri;
    if (!keys && uri) {
      const now = Date.now();
      if (this.jwksCache && this.jwksCache.uri === uri && this.jwksCache.expiresAt > now) {
        const cachedMatch = kid
          ? this.jwksCache.keys.find((k) => k.kid === kid)
          : this.jwksCache.keys[0];
        if (cachedMatch) keys = this.jwksCache.keys;
      }
      if (!keys) {
        const res = await fetch(uri, { headers: { Accept: "application/json" } });
        if (!res.ok) return null;
        const body = (await res.json()) as { keys?: Array<Record<string, unknown>> };
        if (Array.isArray(body.keys)) {
          keys = body.keys;
          this.jwksCache = { uri, keys, expiresAt: now + JWKS_CACHE_TTL_MS };
        }
      }
    }
    if (!keys || keys.length === 0) return null;
    const jwk = kid
      ? keys.find((k) => k.kid === kid)
      : keys.find((k) => k.use === "sig") || keys[0];
    if (!jwk) return null;
    return createPublicKey({
      key: jwk as unknown as import("node:crypto").webcrypto.JsonWebKey,
      format: "jwk",
    });
  }

  private verifyAsymmetricJwtSignature(
    alg: string,
    signingInput: Buffer,
    providedSig: Buffer,
    keyObj: KeyObject,
  ): boolean {
    const rsaMap: Record<string, string> = {
      RS256: "sha256",
      RS384: "sha384",
      RS512: "sha512",
    };
    const ecMap: Record<string, string> = {
      ES256: "sha256",
      ES384: "sha384",
      ES512: "sha512",
    };
    try {
      if (rsaMap[alg]) {
        return cryptoVerify(rsaMap[alg], signingInput, keyObj, providedSig);
      }
      if (ecMap[alg]) {
        return cryptoVerify(
          ecMap[alg],
          signingInput,
          { key: keyObj, dsaEncoding: "ieee-p1363" },
          providedSig,
        );
      }
    } catch {
      return false;
    }
    return false;
  }

  private validateJwtClaimsAndExtract(
    payloadB64: string,
    options: EnterpriseSsoValidatorOptions,
  ): SsoTokenVerificationResult {
    let rawClaims: Record<string, unknown>;
    try {
      const payloadJson = Buffer.from(payloadB64, "base64url").toString("utf8");
      const parsedPayload = JSON.parse(payloadJson);
      if (!parsedPayload || typeof parsedPayload !== "object" || Array.isArray(parsedPayload)) {
        return { valid: false, error: "Malformed JWT payload structure" };
      }
      rawClaims = parsedPayload as Record<string, unknown>;
    } catch {
      return { valid: false, error: "Malformed JWT payload structure" };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const leeway = options.clockToleranceSeconds ?? this.clockToleranceSeconds;

    if (typeof rawClaims.exp !== "number" || !Number.isFinite(rawClaims.exp)) {
      return { valid: false, error: "Token missing required expiration claim (exp)" };
    }
    if (nowSec >= rawClaims.exp + leeway) {
      return { valid: false, error: "Token has expired (exp)" };
    }

    if (rawClaims.nbf !== undefined) {
      if (typeof rawClaims.nbf !== "number" || !Number.isFinite(rawClaims.nbf)) {
        return { valid: false, error: "Invalid not-before claim (nbf)" };
      }
      if (nowSec + leeway < rawClaims.nbf) {
        return { valid: false, error: "Token is not yet valid (nbf)" };
      }
    }

    if (rawClaims.iss !== undefined && typeof rawClaims.iss !== "string") {
      return { valid: false, error: "Invalid issuer claim (iss)" };
    }
    const requiredIssuer = options.expectedIssuer ?? this.expectedIssuer;
    if (requiredIssuer && rawClaims.iss !== requiredIssuer) {
      return { valid: false, error: "Invalid token issuer (iss)" };
    }

    if (
      rawClaims.aud !== undefined &&
      typeof rawClaims.aud !== "string" &&
      !(Array.isArray(rawClaims.aud) && rawClaims.aud.every((a) => typeof a === "string"))
    ) {
      return { valid: false, error: "Invalid audience claim (aud)" };
    }
    const requiredAudience = options.expectedAudience ?? this.expectedAudience;
    if (requiredAudience) {
      const audiences = Array.isArray(rawClaims.aud)
        ? (rawClaims.aud as string[])
        : typeof rawClaims.aud === "string"
          ? [rawClaims.aud]
          : [];
      if (!audiences.includes(requiredAudience)) {
        return { valid: false, error: "Invalid token audience (aud)" };
      }
    }

    const orgId = String(rawClaims.orgId || rawClaims.tenantId || rawClaims.org_id || "").trim();
    if (this.allowedOrgIds.size > 0 && !this.allowedOrgIds.has(orgId)) {
      return { valid: false, error: `Organization '${orgId}' is not authorized` };
    }

    const enforceReplay = options.enforceReplayProtection ?? this.enforceReplayProtection;
    if (enforceReplay && typeof rawClaims.jti === "string" && rawClaims.jti.trim()) {
      const ttl = Math.max(60, Math.ceil((rawClaims.exp as number) - nowSec));
      if (!this.consumeReplayId(`jwt:${orgId}:${rawClaims.jti.trim()}`, ttl)) {
        return { valid: false, error: "SSO token replay detected (duplicate jti)" };
      }
    }

    const roleInput =
      rawClaims.roles !== undefined
        ? rawClaims.roles
        : rawClaims.groups !== undefined
          ? rawClaims.groups
          : undefined;
    const normalizedRoles = normalizeSsoRoles(roleInput, options.roleMapping ?? this.roleMapping);

    const claims: SsoUserClaims = {
      sub: String(rawClaims.sub || ""),
      email: String(rawClaims.email || ""),
      name: String(rawClaims.name || rawClaims.email || rawClaims.sub || ""),
      orgId,
      tenantId: typeof rawClaims.tenantId === "string" ? rawClaims.tenantId : orgId || undefined,
      roles: normalizedRoles,
      groups: Array.isArray(rawClaims.groups) ? rawClaims.groups.map(String) : undefined,
      provider: (rawClaims.provider as SsoUserClaims["provider"]) || "oidc",
      iss: typeof rawClaims.iss === "string" ? rawClaims.iss : undefined,
      aud: rawClaims.aud as SsoUserClaims["aud"],
      exp: rawClaims.exp as number,
      nbf: typeof rawClaims.nbf === "number" ? rawClaims.nbf : undefined,
      iat: typeof rawClaims.iat === "number" ? rawClaims.iat : undefined,
      jti: typeof rawClaims.jti === "string" ? rawClaims.jti : undefined,
    };

    return { valid: true, claims };
  }

  /**
   * Validates corporate SSO authentication token synchronously (HS256, static JWKS/PEM RSA/ECDSA)
   */
  public verifyToken(
    token: string,
    options: EnterpriseSsoValidatorOptions = {},
  ): SsoTokenVerificationResult {
    if (!token || typeof token !== "string") {
      return { valid: false, error: "Missing or invalid token string" };
    }

    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { valid: false, error: "Unsupported token format: Expected standard compact JWT" };
    }

    const [headerB64, payloadB64, sigB64] = parts;

    let header: Record<string, unknown>;
    try {
      const headerJson = Buffer.from(headerB64, "base64url").toString("utf8");
      const parsedHeader = JSON.parse(headerJson);
      if (!parsedHeader || typeof parsedHeader !== "object" || Array.isArray(parsedHeader)) {
        return { valid: false, error: "Malformed JWT header structure" };
      }
      header = parsedHeader as Record<string, unknown>;
    } catch {
      return { valid: false, error: "Malformed JWT header structure" };
    }

    const alg = typeof header.alg === "string" ? header.alg : "";
    const providedSig = Buffer.from(sigB64, "base64url");
    if (providedSig.toString("base64url") !== sigB64) {
      return { valid: false, error: "Invalid cryptographic token signature" };
    }

    if (alg === "HS256") {
      if (!this.signingSecret) {
        return { valid: false, error: "SSO signing secret is not configured" };
      }
      const expectedSig = createHmac("sha256", this.signingSecret)
        .update(`${headerB64}.${payloadB64}`)
        .digest();
      if (providedSig.length !== expectedSig.length || !timingSafeEqual(providedSig, expectedSig)) {
        return { valid: false, error: "Invalid cryptographic token signature" };
      }
    } else if (/^(?:RS|ES)(?:256|384|512)$/.test(alg)) {
      const keyObj = this.resolveStaticAsymmetricKey(
        typeof header.kid === "string" ? header.kid : undefined,
      );
      if (!keyObj) {
        return {
          valid: false,
          error: `Missing verification key for asymmetric JWT algorithm '${alg}'`,
        };
      }
      const ok = this.verifyAsymmetricJwtSignature(
        alg,
        Buffer.from(`${headerB64}.${payloadB64}`, "utf8"),
        providedSig,
        keyObj,
      );
      if (!ok) {
        return { valid: false, error: "Invalid cryptographic token signature" };
      }
    } else {
      return {
        valid: false,
        error: `Unsupported or insecure JWT algorithm '${String(header.alg ?? "none")}': expected HS256, RS*, or ES*`,
      };
    }

    return this.validateJwtClaimsAndExtract(payloadB64, options);
  }

  /**
   * Async token verification supporting remote OIDC JWKS fetches (`jwksUri`) plus cached/static keys.
   */
  public async verifyTokenAsync(
    token: string,
    options: EnterpriseSsoValidatorOptions = {},
  ): Promise<SsoTokenVerificationResult> {
    if (!token || typeof token !== "string") {
      return { valid: false, error: "Missing or invalid token string" };
    }
    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { valid: false, error: "Unsupported token format: Expected standard compact JWT" };
    }
    const [headerB64, payloadB64, sigB64] = parts;
    let header: Record<string, unknown>;
    try {
      header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
    } catch {
      return { valid: false, error: "Malformed JWT header structure" };
    }
    const alg = typeof header?.alg === "string" ? header.alg : "";
    if (alg === "HS256" || (!this.jwksUri && !options.jwksUri)) {
      return this.verifyToken(token, options);
    }
    if (!/^(?:RS|ES)(?:256|384|512)$/.test(alg)) {
      return { valid: false, error: `Unsupported or insecure JWT algorithm '${alg}'` };
    }
    const providedSig = Buffer.from(sigB64, "base64url");
    if (providedSig.toString("base64url") !== sigB64) {
      return { valid: false, error: "Invalid cryptographic token signature" };
    }
    const keyObj = await this.resolveAsyncAsymmetricKey(
      typeof header.kid === "string" ? header.kid : undefined,
      options,
    );
    if (!keyObj) {
      return { valid: false, error: "Unable to resolve OIDC JWKS public key" };
    }
    if (
      !this.verifyAsymmetricJwtSignature(
        alg,
        Buffer.from(`${headerB64}.${payloadB64}`, "utf8"),
        providedSig,
        keyObj,
      )
    ) {
      return { valid: false, error: "Invalid cryptographic token signature" };
    }
    return this.validateJwtClaimsAndExtract(payloadB64, options);
  }

  /**
   * Verifies a base64-encoded SAML 2.0 Response/Assertion against an X.509 IdP certificate.
   * Enforces XMLDSig signature + digest integrity, Conditions timestamps, AudienceRestriction, and replay protection.
   */
  public verifySamlAssertion(
    samlResponseB64: string,
    options: {
      samlCertPem?: string;
      orgId?: string;
      expectedAudience?: string;
    } = {},
  ): SsoTokenVerificationResult {
    const certPem = options.samlCertPem ?? this.samlCertPem;
    if (!certPem) {
      return { valid: false, error: "SAML IdP X.509 certificate is not configured" };
    }
    let x509: X509Certificate;
    try {
      x509 = new X509Certificate(normalizePemCertificate(certPem));
    } catch {
      return { valid: false, error: "Configured SAML IdP certificate is invalid" };
    }
    const nowMs = Date.now();
    if (nowMs < x509.validFromDate.getTime() || nowMs > x509.validToDate.getTime()) {
      return { valid: false, error: "Configured SAML IdP certificate is expired or not yet valid" };
    }

    let xml: string;
    try {
      xml = Buffer.from(samlResponseB64, "base64").toString("utf8");
    } catch {
      return { valid: false, error: "Invalid base64 SAMLResponse" };
    }
    if (!xml || !/<(?:[\w-]+:)?(?:Response|Assertion)\b/i.test(xml)) {
      return { valid: false, error: "Malformed SAMLResponse XML" };
    }

    const sigMatch = xml.match(
      /<(?:[\w-]+:)?Signature\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?Signature>/i,
    );
    if (!sigMatch) {
      return { valid: false, error: "SAMLResponse missing XML Signature" };
    }
    const sigBlock = sigMatch[0];
    const embeddedCertMatch = sigBlock.match(
      /<(?:[\w-]+:)?X509Certificate\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?X509Certificate>/i,
    );
    if (embeddedCertMatch) {
      try {
        const embeddedCert = new X509Certificate(normalizePemCertificate(embeddedCertMatch[1]));
        if (
          embeddedCert.raw.length !== x509.raw.length ||
          !timingSafeEqual(embeddedCert.raw, x509.raw)
        ) {
          return {
            valid: false,
            error: "SAML embedded X509Certificate does not match configured IdP certificate",
          };
        }
      } catch {
        return { valid: false, error: "Malformed embedded X509Certificate in SAMLResponse" };
      }
    }

    const signedInfoMatch = sigBlock.match(
      /<(?:[\w-]+:)?SignedInfo\b[^>]*>[\s\S]*?<\/(?:[\w-]+:)?SignedInfo>/i,
    );
    const sigValueMatch = sigBlock.match(
      /<(?:[\w-]+:)?SignatureValue\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?SignatureValue>/i,
    );
    const sigMethodMatch = sigBlock.match(
      /<(?:[\w-]+:)?SignatureMethod\b[^>]*Algorithm=["']([^"']+)["']/i,
    );
    const refMatch = sigBlock.match(
      /<(?:[\w-]+:)?Reference\b[^>]{0,200}URI=["']([^"']*)["'][^>]{0,200}>([\s\S]*?)<\/(?:[\w-]+:)?Reference>/i,
    );
    if (!signedInfoMatch || !sigValueMatch || !sigMethodMatch || !refMatch) {
      return { valid: false, error: "Incomplete XMLDSig structure in SAMLResponse" };
    }

    const sigAlgUri = sigMethodMatch[1].toLowerCase();
    const sigAlg = sigAlgUri.includes("rsa-sha256")
      ? "RSA-SHA256"
      : sigAlgUri.includes("rsa-sha384")
        ? "RSA-SHA384"
        : sigAlgUri.includes("rsa-sha512")
          ? "RSA-SHA512"
          : sigAlgUri.includes("rsa-sha1")
            ? "RSA-SHA1"
            : null;
    if (!sigAlg) {
      return { valid: false, error: `Unsupported SAML SignatureMethod: ${sigMethodMatch[1]}` };
    }

    const sigBytes = Buffer.from(sigValueMatch[1].replace(/\s+/g, ""), "base64");
    const signedInfoXml = signedInfoMatch[0];
    const checkSig = (candidate: string): boolean => {
      try {
        const v = createVerify(sigAlg);
        v.update(candidate, "utf8");
        return v.verify(x509.publicKey, sigBytes);
      } catch {
        return false;
      }
    };
    if (!checkSig(normalizeXmlForC14n(signedInfoXml)) && !checkSig(signedInfoXml)) {
      return { valid: false, error: "Invalid SAMLResponse XML signature" };
    }

    const refUri = refMatch[1];
    const refBody = refMatch[2];
    const digestMethodMatch = refBody.match(
      /<(?:[\w-]+:)?DigestMethod\b[^>]*Algorithm=["']([^"']+)["']/i,
    );
    const digestValMatch = refBody.match(
      /<(?:[\w-]+:)?DigestValue\b[^>]*>([\s\S]*?)<\/(?:[\w-]+:)?DigestValue>/i,
    );
    if (!digestMethodMatch || !digestValMatch) {
      return { valid: false, error: "Missing DigestMethod or DigestValue in SAML Reference" };
    }
    const digestUri = digestMethodMatch[1].toLowerCase();
    const digestAlg = digestUri.includes("sha256")
      ? "sha256"
      : digestUri.includes("sha512")
        ? "sha512"
        : digestUri.includes("sha1")
          ? "sha1"
          : null;
    if (!digestAlg) {
      return { valid: false, error: `Unsupported SAML DigestMethod: ${digestMethodMatch[1]}` };
    }
    const expectedDigest = Buffer.from(digestValMatch[1].replace(/\s+/g, ""), "base64");

    let signedTarget: string | null = null;
    if (refUri === "") {
      signedTarget = stripEnvelopedSignature(xml);
    } else if (refUri.startsWith("#")) {
      const found = findUniqueElementById(xml, refUri.slice(1));
      if (found) signedTarget = stripEnvelopedSignature(found);
    }
    if (!signedTarget) {
      return { valid: false, error: "Unable to uniquely resolve signed SAML Reference target" };
    }
    const digestMatches = (candidate: string): boolean => {
      const actual = createHash(digestAlg).update(candidate, "utf8").digest();
      return actual.length === expectedDigest.length && timingSafeEqual(actual, expectedDigest);
    };
    if (!digestMatches(normalizeXmlForC14n(signedTarget)) && !digestMatches(signedTarget)) {
      return { valid: false, error: "SAMLResponse Reference digest mismatch" };
    }

    const assertionMatch = signedTarget.match(
      /<(?:[\w-]+:)?Assertion\b[^>]*>[\s\S]*?<\/(?:[\w-]+:)?Assertion>/i,
    );
    const assertionXml = assertionMatch ? assertionMatch[0] : signedTarget;
    const assertionId = assertionXml.match(
      /<(?:[\w-]+:)?Assertion\b[^>]*\bID=["']([^"']+)["']/i,
    )?.[1];

    const condMatch = assertionXml.match(/<(?:[\w-]+:)?Conditions\b([^>]*)>/i);
    if (condMatch) {
      const attrs = condMatch[1];
      const notBefore = attrs.match(/\bNotBefore=["']([^"']+)["']/i)?.[1];
      const notOnOrAfter = attrs.match(/\bNotOnOrAfter=["']([^"']+)["']/i)?.[1];
      const leewayMs = this.clockToleranceSeconds * 1000;
      if (notBefore && nowMs + leewayMs < Date.parse(notBefore)) {
        return { valid: false, error: "SAML Assertion not yet valid (NotBefore)" };
      }
      if (notOnOrAfter && nowMs >= Date.parse(notOnOrAfter) + leewayMs) {
        return { valid: false, error: "SAML Assertion expired (NotOnOrAfter)" };
      }
    }

    const expectedAud = options.expectedAudience ?? this.samlAudience ?? this.expectedAudience;
    if (expectedAud) {
      const audMatch = assertionXml.match(
        /<(?:[\w-]+:)?Audience\b[^>]*>([^<]+)<\/(?:[\w-]+:)?Audience>/i,
      );
      if (audMatch && audMatch[1].trim() !== expectedAud) {
        return { valid: false, error: "SAML Assertion Audience mismatch" };
      }
    }

    const nameIdMatch = assertionXml.match(
      /<(?:[\w-]+:)?NameID\b[^>]*>([^<]+)<\/(?:[\w-]+:)?NameID>/i,
    );
    const email = nameIdMatch?.[1]?.trim();
    if (!email) {
      return { valid: false, error: "Verified SAML Assertion missing NameID claim" };
    }

    const orgAttrMatch = assertionXml.match(
      /<(?:[\w-]+:)?Attribute\b[^>]*Name=["'](?:orgId|tenantId|organization)["'][^>]*>[\s\S]*?<(?:[\w-]+:)?AttributeValue\b[^>]*>([^<]+)<\/(?:[\w-]+:)?AttributeValue>/i,
    );
    const assertionOrgId = (orgAttrMatch?.[1]?.trim() || "").trim();
    const requestedOrgId = (options.orgId || "").trim();
    if (requestedOrgId && requestedOrgId !== assertionOrgId) {
      return {
        valid: false,
        error: "Requested orgId does not match signed SAML assertion organization",
      };
    }
    const orgId = assertionOrgId;
    if (this.allowedOrgIds.size > 0 && !this.allowedOrgIds.has(orgId)) {
      return { valid: false, error: `Organization '${orgId}' is not authorized` };
    }

    if (this.enforceReplayProtection) {
      const replayKey = `saml:${orgId}:${assertionId || createHash("sha256").update(assertionXml).digest("hex")}`;
      if (!this.consumeReplayId(replayKey, 3600)) {
        return { valid: false, error: "SAML assertion replay detected" };
      }
    }

    const extractedRoles: string[] = [];
    for (const attr of assertionXml.matchAll(
      /<(?:[\w-]+:)?Attribute\b[^>]{0,200}Name=["'](?:roles?|groups?)["'][^>]{0,200}>([\s\S]*?)<\/(?:[\w-]+:)?Attribute>/gi,
    )) {
      for (const vm of attr[1].matchAll(
        /<(?:[\w-]+:)?AttributeValue\b[^>]*>([^<]+)<\/(?:[\w-]+:)?AttributeValue>/gi,
      )) {
        if (vm[1].trim()) extractedRoles.push(vm[1].trim());
      }
    }

    return {
      valid: true,
      claims: {
        sub: email,
        email,
        name: email.split("@")[0],
        orgId,
        tenantId: orgId || undefined,
        roles: normalizeSsoRoles(extractedRoles, this.roleMapping),
        provider: "saml",
        jti: assertionId,
      },
    };
  }

  /**
   * Issues a tenant-scoped HS256 session token from verified IdP claims or test fixtures.
   */
  public issueSessionToken(claims: SsoUserClaims, ttlSeconds = 3600): string {
    const nowSec = Math.floor(Date.now() / 1000);
    const enrichedClaims: SsoUserClaims = {
      ...claims,
      tenantId: claims.tenantId ?? (claims.orgId || undefined),
      roles: normalizeSsoRoles(claims.roles, this.roleMapping),
      iat: claims.iat ?? nowSec,
      exp: claims.exp ?? nowSec + ttlSeconds,
      ...(this.expectedIssuer && claims.iss === undefined ? { iss: this.expectedIssuer } : {}),
      ...(this.expectedAudience && claims.aud === undefined ? { aud: this.expectedAudience } : {}),
    };

    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify(enrichedClaims)).toString("base64url");
    const signature = createHmac("sha256", this.signingSecret)
      .update(`${header}.${payload}`)
      .digest("base64url");

    return `${header}.${payload}.${signature}`;
  }

  public verifySessionToken(
    token: string,
    expectedOrgOrTenantId?: string,
  ): SsoTokenVerificationResult {
    const res = this.verifyToken(token, { enforceReplayProtection: false });
    if (!res.valid || !res.claims) return res;
    if (
      expectedOrgOrTenantId &&
      res.claims.orgId !== expectedOrgOrTenantId &&
      res.claims.tenantId !== expectedOrgOrTenantId
    ) {
      return { valid: false, error: "Session token tenant/organization mismatch" };
    }
    return res;
  }

  /**
   * Helper to sign an SSO token for testing, staging, and local cluster development
   */
  public issueMockToken(claims: SsoUserClaims): string {
    return this.issueSessionToken(claims, 3600);
  }
}

export interface DeviceAuthorizationResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

export interface DeviceTokenPollResult {
  status: "pending" | "slow_down" | "approved" | "expired" | "access_denied";
  token?: string;
  claims?: SsoUserClaims;
  error?: string;
}

/**
 * OAuth 2.0 Device Authorization Grant (RFC 8628) Manager:
 * Enables terminal CLI users to authenticate via browser SSO with Okta, Google Workspace, Azure AD.
 */
export class DeviceAuthorizationFlow {
  private static readonly CHARSET = "BCDFGHJKLMNPQRSTVWXZ23456789";

  /**
   * Generates a standard RFC 8628 user code in format XXXX-XXXX
   * Uses cryptographically secure randomInt to eliminate modulo reduction bias.
   */
  public static generateUserCode(): string {
    const { randomInt } = require("node:crypto");
    let part1 = "";
    let part2 = "";
    for (let i = 0; i < 4; i++) {
      part1 += this.CHARSET[randomInt(0, this.CHARSET.length)];
      part2 += this.CHARSET[randomInt(0, this.CHARSET.length)];
    }
    return `${part1}-${part2}`;
  }

  /**
   * Initiates the device authorization flow.
   * If remote endpoint is specified, issues POST to oauth endpoint.
   * Otherwise provisions standard RitualDev SSO verification session.
   */
  public static async initiate(
    options: {
      endpoint?: string;
      orgId?: string;
      provider?: string;
    } = {},
  ): Promise<DeviceAuthorizationResponse> {
    const { randomBytes } = await import("node:crypto");
    const deviceCode = `ashield_dev_${randomBytes(24).toString("hex")}`;
    const userCode = this.generateUserCode();
    const verificationUri = "https://ritualdev.in/device";
    const verificationUriComplete = `${verificationUri}?user_code=${userCode}`;

    if (options.endpoint) {
      try {
        const res = await fetch(
          `${trimTrailingSlash(options.endpoint)}/oauth/v2/device/authorize`,
          {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              client_id: "agentshield-cli",
              scope: "openid profile email rbac:rules",
              ...(options.orgId ? { org_id: options.orgId } : {}),
            }),
          },
        );
        if (res.ok) {
          return (await res.json()) as DeviceAuthorizationResponse;
        }
      } catch {
        // Fall back to default portal flow
      }
    }

    return {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verificationUri,
      verification_uri_complete: verificationUriComplete,
      expires_in: 900, // 15 minutes
      interval: 3, // 3 seconds
    };
  }

  /**
   * Polls token endpoint until user approves in browser or token expires
   */
  public static async pollToken(
    deviceCode: string,
    options: {
      endpoint?: string;
      interval?: number;
      timeoutMs?: number;
      onPoll?: () => void;
    } = {},
  ): Promise<DeviceTokenPollResult> {
    const intervalSec = options.interval || 3;
    const timeoutMs = options.timeoutMs || 300_000; // 5 min default
    const startTime = Date.now();

    const targetUrl = options.endpoint
      ? `${trimTrailingSlash(options.endpoint)}/oauth/v2/token`
      : "https://ritualdev.in/api/device";

    while (Date.now() - startTime < timeoutMs) {
      if (options.onPoll) options.onPoll();
      await new Promise((resolve) => setTimeout(resolve, intervalSec * 1000));

      try {
        const res = await fetch(targetUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            device_code: deviceCode,
            client_id: "agentshield-cli",
          }),
        });

        if (res.ok) {
          const data = (await res.json()) as { access_token?: string; claims?: SsoUserClaims };
          if (data.access_token) {
            return {
              status: "approved",
              token: data.access_token,
              claims: data.claims,
            };
          }
        }

        const errData = (await res.json().catch(() => ({}))) as { error?: string };
        if (errData.error === "authorization_pending") {
          continue;
        } else if (errData.error === "slow_down") {
          await new Promise((resolve) => setTimeout(resolve, 2000));
          continue;
        } else if (errData.error === "expired_token") {
          return { status: "expired", error: "Device code expired. Please initiate login again." };
        } else if (errData.error === "access_denied") {
          return { status: "access_denied", error: "Authentication was rejected in the browser." };
        }
      } catch {
        // network retry
        continue;
      }
    }

    return { status: "expired", error: "Polling timed out waiting for browser authorization." };
  }
}
