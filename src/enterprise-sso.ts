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

interface ParsedXmlElement {
  full: string;
  attrs: string;
  inner: string;
  start: number;
  end: number;
}

function findXmlElements(xml: string, localTagName: string): ParsedXmlElement[] {
  const results: ParsedXmlElement[] = [];
  const targetLower = localTagName.toLowerCase();
  const len = xml.length;
  let i = 0;

  while (i < len) {
    const openIdx = xml.indexOf("<", i);
    if (openIdx === -1) break;
    if (xml.startsWith("<!--", openIdx)) {
      const endComment = xml.indexOf("-->", openIdx + 4);
      i = endComment === -1 ? len : endComment + 3;
      continue;
    }
    if (
      openIdx + 1 < len &&
      (xml[openIdx + 1] === "/" || xml[openIdx + 1] === "?" || xml[openIdx + 1] === "!")
    ) {
      const gt = xml.indexOf(">", openIdx + 2);
      i = gt === -1 ? len : gt + 1;
      continue;
    }

    let nameEnd = openIdx + 1;
    while (nameEnd < len && /[\w:.-]/.test(xml[nameEnd])) nameEnd++;
    const fullTag = xml.slice(openIdx + 1, nameEnd);
    const colonIdx = fullTag.indexOf(":");
    const localName = (colonIdx === -1 ? fullTag : fullTag.slice(colonIdx + 1)).toLowerCase();

    const gtIdx = xml.indexOf(">", nameEnd);
    if (gtIdx === -1) break;

    if (localName !== targetLower || (nameEnd < gtIdx && !/[\s/>]/.test(xml[nameEnd]))) {
      i = gtIdx + 1;
      continue;
    }

    const attrs = xml.slice(nameEnd, gtIdx).replace(/\/$/, "");
    if (xml[gtIdx - 1] === "/") {
      results.push({
        full: xml.slice(openIdx, gtIdx + 1),
        attrs,
        inner: "",
        start: openIdx,
        end: gtIdx + 1,
      });
      i = gtIdx + 1;
      continue;
    }

    let depth = 1;
    let cursor = gtIdx + 1;
    let closedEnd = -1;
    while (cursor < len && depth > 0) {
      const nextLt = xml.indexOf("<", cursor);
      if (nextLt === -1) break;
      const isClose = xml[nextLt + 1] === "/";
      const tagStart = isClose ? nextLt + 2 : nextLt + 1;
      let tEnd = tagStart;
      while (tEnd < len && /[\w:.-]/.test(xml[tEnd])) tEnd++;
      const tagToken = xml.slice(tagStart, tEnd);
      const cIdx = tagToken.indexOf(":");
      const lName = (cIdx === -1 ? tagToken : tagToken.slice(cIdx + 1)).toLowerCase();
      const nextGt = xml.indexOf(">", tEnd);
      if (nextGt === -1) break;
      if (lName === targetLower && (tEnd === nextGt || /[\s/>]/.test(xml[tEnd]))) {
        if (isClose) {
          depth--;
          if (depth === 0) {
            closedEnd = nextGt + 1;
            results.push({
              full: xml.slice(openIdx, closedEnd),
              attrs,
              inner: xml.slice(gtIdx + 1, nextLt),
              start: openIdx,
              end: closedEnd,
            });
            break;
          }
        } else if (xml[nextGt - 1] !== "/") {
          depth++;
        }
      }
      cursor = nextGt + 1;
    }
    i = closedEnd !== -1 ? closedEnd : gtIdx + 1;
  }

  return results;
}

function readXmlAttr(attrs: string, attrName: string): string | undefined {
  const escaped = attrName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`(?:^|\\s)${escaped}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i").exec(attrs);
  if (!match) return undefined;
  return match[1] ?? match[2] ?? "";
}

function hasUnsafeXmlConstructs(xml: string): boolean {
  if (/<!--|<!DOCTYPE|<!ENTITY|<!ELEMENT|<!ATTLIST|<!\[CDATA\[/i.test(xml)) {
    return true;
  }
  const strippedLeadingDecl = xml.replace(/^\s*<\?xml\b[^?>]*\?>/i, "");
  return /<\?/.test(strippedLeadingDecl);
}

function isAllowedXmlTransform(algUri: string): boolean {
  const lower = algUri.trim().toLowerCase();
  return (
    lower === "http://www.w3.org/2000/09/xmldsig#enveloped-signature" ||
    lower === "http://www.w3.org/2001/10/xml-exc-c14n#" ||
    lower === "http://www.w3.org/2001/10/xml-exc-c14n#withcomments" ||
    lower === "http://www.w3.org/tr/2001/rec-xml-c14n-20010315" ||
    lower === "http://www.w3.org/tr/2001/rec-xml-c14n-20010315#withcomments"
  );
}

function stripEnvelopedSignature(xml: string, expectedSig?: ParsedXmlElement): string | null {
  const sigs = findXmlElements(xml, "Signature");
  if (sigs.length === 0) return xml;
  if (sigs.length > 1) return null;
  const sig = sigs[0];
  if (expectedSig && sig.full !== expectedSig.full) {
    return null;
  }
  return xml.slice(0, sig.start) + xml.slice(sig.end);
}

function findUniqueElementById(xml: string, targetId: string): string | null {
  const escapedId = targetId.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const openRe = new RegExp(
    `<((?:[\\w-]+:)?(?:Assertion|Response))\\b[^>]*\\bID=["']${escapedId}["'][^>]*>`,
    "gi",
  );
  const matches = Array.from(xml.matchAll(openRe));
  if (matches.length !== 1) return null;

  // Reject duplicate ID attributes anywhere else in the XML document
  const anyIdRe = new RegExp(`\\bID=["']${escapedId}["']`, "gi");
  if (Array.from(xml.matchAll(anyIdRe)).length !== 1) return null;

  const match = matches[0];
  const tagName = match[1];
  const colonIdx = tagName.indexOf(":");
  const localTag = colonIdx === -1 ? tagName : tagName.slice(colonIdx + 1);
  const startIdx = match.index ?? 0;

  for (const el of findXmlElements(xml, localTag)) {
    if (el.start === startIdx) {
      return el.full;
    }
  }
  return null;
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
    if (!xml || xml.length > 512 * 1024 || !/<(?:[\w-]+:)?(?:Response|Assertion)\b/i.test(xml)) {
      return { valid: false, error: "Malformed SAMLResponse XML" };
    }
    if (hasUnsafeXmlConstructs(xml)) {
      return {
        valid: false,
        error: "SAMLResponse contains disallowed XML comments, DTD/entities, CDATA, or processing instructions",
      };
    }

    // Require exactly one Signature and one Assertion across the entire document (anti-XSW)
    const allSignatures = findXmlElements(xml, "Signature");
    if (allSignatures.length !== 1) {
      return {
        valid: false,
        error:
          allSignatures.length === 0
            ? "SAMLResponse missing XML Signature"
            : "SAMLResponse contains multiple XML Signatures (rejected)",
      };
    }
    const allAssertions = findXmlElements(xml, "Assertion");
    if (allAssertions.length !== 1) {
      return { valid: false, error: "SAMLResponse must contain exactly one Assertion element" };
    }

    const sigEl = allSignatures[0];
    const sigBlock = sigEl.full;
    if (findXmlElements(sigEl.inner, "Assertion").length > 0) {
      return { valid: false, error: "Unexpected Assertion nested inside XML Signature" };
    }

    const embeddedCerts = findXmlElements(sigBlock, "X509Certificate");
    if (embeddedCerts.length > 1) {
      return { valid: false, error: "Multiple X509Certificate elements in SAMLResponse" };
    }
    const embeddedCertEl = embeddedCerts[0];
    if (embeddedCertEl) {
      try {
        const embeddedCert = new X509Certificate(normalizePemCertificate(embeddedCertEl.inner));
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

    // Parse SignedInfo strictly within Signature, and SignatureMethod/Reference strictly within SignedInfo.
    // Prevents placing an unsigned <Reference> before <SignedInfo> to hijack digest verification.
    const signedInfoEls = findXmlElements(sigEl.inner, "SignedInfo");
    const sigValueEls = findXmlElements(sigEl.inner, "SignatureValue");
    if (signedInfoEls.length !== 1 || sigValueEls.length !== 1) {
      return { valid: false, error: "Incomplete or ambiguous XMLDSig SignedInfo/SignatureValue" };
    }
    const signedInfoEl = signedInfoEls[0];
    const sigValueEl = sigValueEls[0];

    const sigMethodEls = findXmlElements(signedInfoEl.inner, "SignatureMethod");
    const refEls = findXmlElements(signedInfoEl.inner, "Reference");
    const totalRefsInSig = findXmlElements(sigEl.inner, "Reference");
    if (sigMethodEls.length !== 1 || refEls.length !== 1 || totalRefsInSig.length !== 1) {
      return {
        valid: false,
        error: "XMLDSig SignedInfo must contain exactly one SignatureMethod and one Reference",
      };
    }

    const sigMethodAlg = readXmlAttr(sigMethodEls[0].attrs, "Algorithm");
    const refEl = refEls[0];
    const refUri = readXmlAttr(refEl.attrs, "URI");
    if (!sigMethodAlg || refUri === undefined) {
      return { valid: false, error: "Incomplete XMLDSig structure in SAMLResponse" };
    }

    for (const transformEl of findXmlElements(refEl.inner, "Transform")) {
      const tAlg = readXmlAttr(transformEl.attrs, "Algorithm") || "";
      if (!isAllowedXmlTransform(tAlg)) {
        return { valid: false, error: `Unsupported XMLDSig Transform Algorithm: ${tAlg}` };
      }
    }

    const sigAlgUri = sigMethodAlg.toLowerCase();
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
      return { valid: false, error: `Unsupported SAML SignatureMethod: ${sigMethodAlg}` };
    }

    const sigBytes = Buffer.from(sigValueEl.inner.replace(/\s+/g, ""), "base64");
    const signedInfoXml = signedInfoEl.full;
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

    const digestMethodEls = findXmlElements(refEl.inner, "DigestMethod");
    const digestValEls = findXmlElements(refEl.inner, "DigestValue");
    if (digestMethodEls.length !== 1 || digestValEls.length !== 1) {
      return { valid: false, error: "Missing DigestMethod or DigestValue in SAML Reference" };
    }
    const digestAlgAttr = readXmlAttr(digestMethodEls[0].attrs, "Algorithm");
    if (!digestAlgAttr) {
      return { valid: false, error: "Missing DigestMethod Algorithm attribute in SAML Reference" };
    }
    const digestUri = digestAlgAttr.toLowerCase();
    const digestAlg = digestUri.includes("sha256")
      ? "sha256"
      : digestUri.includes("sha384")
        ? "sha384"
        : digestUri.includes("sha512")
          ? "sha512"
          : digestUri.includes("sha1")
            ? "sha1"
            : null;
    if (!digestAlg) {
      return { valid: false, error: `Unsupported SAML DigestMethod: ${digestAlgAttr}` };
    }
    const expectedDigest = Buffer.from(digestValEls[0].inner.replace(/\s+/g, ""), "base64");

    let signedTarget: string | null = null;
    if (refUri === "") {
      signedTarget = stripEnvelopedSignature(xml, sigEl);
    } else if (refUri.startsWith("#") && refUri.length > 1) {
      const found = findUniqueElementById(xml, refUri.slice(1));
      if (found) signedTarget = stripEnvelopedSignature(found, sigEl);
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

    const verifiedAssertions = findXmlElements(signedTarget, "Assertion");
    if (verifiedAssertions.length !== 1) {
      return { valid: false, error: "Verified SAML target must contain exactly one Assertion" };
    }
    const assertionEl = verifiedAssertions[0];
    const assertionXml = assertionEl.full;
    const assertionId = readXmlAttr(assertionEl.attrs, "ID");

    const condEl = findXmlElements(assertionXml, "Conditions")[0];
    if (condEl) {
      const notBefore = readXmlAttr(condEl.attrs, "NotBefore");
      const notOnOrAfter = readXmlAttr(condEl.attrs, "NotOnOrAfter");
      const leewayMs = this.clockToleranceSeconds * 1000;
      if (notBefore) {
        const nbMs = Date.parse(notBefore);
        if (Number.isNaN(nbMs) || nowMs + leewayMs < nbMs) {
          return { valid: false, error: "SAML Assertion not yet valid (NotBefore)" };
        }
      }
      if (notOnOrAfter) {
        const noaMs = Date.parse(notOnOrAfter);
        if (Number.isNaN(noaMs) || nowMs >= noaMs + leewayMs) {
          return { valid: false, error: "SAML Assertion expired (NotOnOrAfter)" };
        }
      }
    }

    const expectedAud = options.expectedAudience ?? this.samlAudience ?? this.expectedAudience;
    if (expectedAud) {
      const audiences = findXmlElements(assertionXml, "Audience").map((a) => a.inner.trim());
      if (audiences.length > 0 && !audiences.includes(expectedAud)) {
        return { valid: false, error: "SAML Assertion Audience mismatch" };
      }
    }

    const subjectEl = findXmlElements(assertionXml, "Subject")[0];
    const nameIdEl = subjectEl
      ? findXmlElements(subjectEl.inner, "NameID")[0]
      : findXmlElements(assertionXml, "NameID")[0];
    const email = nameIdEl?.inner?.trim();
    if (!email) {
      return { valid: false, error: "Verified SAML Assertion missing NameID claim" };
    }

    let assertionOrgId = "";
    const extractedRoles: string[] = [];
    for (const stmtEl of findXmlElements(assertionXml, "AttributeStatement")) {
      for (const attrEl of findXmlElements(stmtEl.inner, "Attribute")) {
        const attrName = (readXmlAttr(attrEl.attrs, "Name") || "").trim().toLowerCase();
        if (attrName === "orgid" || attrName === "tenantid" || attrName === "organization") {
          const val = findXmlElements(attrEl.inner, "AttributeValue")[0]?.inner?.trim() || "";
          if (val && !assertionOrgId) assertionOrgId = val;
        } else if (
          attrName === "role" ||
          attrName === "roles" ||
          attrName === "group" ||
          attrName === "groups"
        ) {
          for (const valEl of findXmlElements(attrEl.inner, "AttributeValue")) {
            if (valEl.inner.trim()) extractedRoles.push(valEl.inner.trim());
          }
        }
      }
    }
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
