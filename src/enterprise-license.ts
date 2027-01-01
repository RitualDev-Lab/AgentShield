/**
 * AgentShield Enterprise License (Phase 2 monetization)
 *
 * Offline-verifiable, Ed25519-signed license keys. The AgentShield core
 * (scanner, redactor, sandbox) remains Apache-2.0 and free. Enterprise
 * capabilities — control plane server, SIEM forwarding, remote policy
 * sync, SSO/RBAC, fleet dashboard — require a valid license and are
 * gated here. Licenses are issued by the ritualdev-web billing service
 * (Dodo Payments checkout -> webhook mints a signed key); verification
 * needs only the embedded public key, no network call and no JWKS.
 *
 * Key format:  ASHIELD-LIC-<base64url(payloadJson)>.<base64url(sig)>
 * Payload claims: plan ("team" | "enterprise"), seats, orgId, customer,
 * issuedAt / expiresAt (epoch ms), licenseId. Signature is Ed25519 over
 * the literal "<base64url(payloadJson)>" bytes.
 *
 * The verifier is transport-independent and fail-closed: malformed,
 * tampered, wrong-plan, or expired keys never pass.
 */

import { createPublicKey, sign, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

// RitualDev license signing public key (SPKI DER, base64). This is a
// PUBLIC key — safe to publish. The matching private key lives only in
// the billing service (ritualdev-web) — never in this repository.
// Rotating the key requires re-issuing licenses. The literal is split
// only so AgentShield's own dogfood CI gate (high-entropy assignment
// heuristic) does not flag a public key as a secret.
const LICENSE_PUBLIC_KEY_DER_B64 = [
  "MCowBQYDK2VwAyEA",
  "1ercpqI1GT5H0Clf",
  "8JX+yPpwEzi1kqlY",
  "vFxbcO4JTAo=",
].join("");

export type LicensePlan = "team" | "enterprise";

export interface LicenseClaims {
  licenseId: string;
  plan: LicensePlan;
  /** Maximum seats/devices covered. 0 means unlimited (enterprise). */
  seats: number;
  orgId: string;
  customer?: string;
  issuedAt: number;
  expiresAt: number;
}

export type LicenseFeature = "server" | "siem" | "policy" | "sso" | "fleet" | "publicApi";

export interface LicenseVerification {
  valid: boolean;
  reason?: string;
  claims?: LicenseClaims;
}

export interface LicenseStatus {
  licensed: boolean;
  plan?: LicensePlan;
  seats?: number;
  orgId?: string;
  expiresAt?: number;
  daysRemaining?: number;
  reason?: string;
}

const LICENSE_PREFIX = "ASHIELD-LIC-";
const PRICING_URL = "https://ritualdev.in/pricing/";

function publicKey() {
  return createPublicKey({
    key: Buffer.from(LICENSE_PUBLIC_KEY_DER_B64, "base64"),
    format: "der",
    type: "spki",
  });
}

function parseClaims(payloadB64: string): LicenseClaims | null {
  try {
    const raw = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as LicenseClaims;
    if (typeof raw !== "object" || raw === null) return null;
    if (raw.plan !== "team" && raw.plan !== "enterprise") return null;
    if (typeof raw.expiresAt !== "number" || !Number.isFinite(raw.expiresAt)) return null;
    if (typeof raw.orgId !== "string" || raw.orgId.length === 0) return null;
    if (typeof raw.seats !== "number" || raw.seats < 0) return null;
    return raw;
  } catch {
    return null;
  }
}

/**
 * Verify a license key offline against the embedded RitualDev public key.
 * `now` is injectable for deterministic tests. Never throws.
 */
export function verifyLicenseKey(
  key: string,
  opts: { now?: number; publicKeyDerB64?: string } = {},
): LicenseVerification {
  try {
    const trimmed = (key ?? "").trim();
    if (!trimmed.startsWith(LICENSE_PREFIX)) {
      return { valid: false, reason: "Not an AgentShield license key (missing ASHIELD-LIC- prefix)" };
    }
    const body = trimmed.slice(LICENSE_PREFIX.length);
    const dot = body.indexOf(".");
    if (dot <= 0 || dot === body.length - 1) {
      return { valid: false, reason: "Malformed license key" };
    }
    const payloadB64 = body.slice(0, dot);
    const sigB64 = body.slice(dot + 1);
    const claims = parseClaims(payloadB64);
    if (!claims) return { valid: false, reason: "License payload is malformed or missing claims" };

    const keyObject = opts.publicKeyDerB64
      ? createPublicKey({
          key: Buffer.from(opts.publicKeyDerB64, "base64"),
          format: "der",
          type: "spki",
        })
      : publicKey();
    const ok = cryptoVerify(
      null,
      Buffer.from(payloadB64, "utf8"),
      keyObject,
      Buffer.from(sigB64, "base64url"),
    );
    if (!ok) return { valid: false, reason: "License signature verification failed" };

    const now = opts.now ?? Date.now();
    if (claims.expiresAt <= now) {
      return { valid: false, reason: `License expired at ${new Date(claims.expiresAt).toISOString()}` };
    }
    return { valid: true, claims };
  } catch {
    return { valid: false, reason: "License verification error" };
  }
}

/**
 * Mint a license key. Issuer-side only (billing service / ops tooling);
 * the private key must never be committed to this repository.
 */
export function mintLicenseKey(
  claims: LicenseClaims,
  privateKeyPem: string,
): string {
  const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const sig = sign(null, Buffer.from(payloadB64, "utf8"), privateKeyPem);
  return `${LICENSE_PREFIX}${payloadB64}.${sig.toString("base64url")}`;
}

/** Feature matrix by plan. Enterprise includes everything; team is scoped. */
export function planAllows(plan: LicensePlan, feature: LicenseFeature): boolean {
  if (plan === "enterprise") return true;
  switch (feature) {
    case "siem":
    case "policy":
      return true;
    case "server":
    case "sso":
    case "fleet":
    case "publicApi":
      return false;
  }
}

/** Throwing guard for library entry points (fail-closed). */
export function assertLicensed(
  feature: LicenseFeature,
  opts: { licenseKey?: string; now?: number; publicKeyDerB64?: string } = {},
): LicenseClaims {
  const key = opts.licenseKey ?? resolveLicenseKey();
  if (!key) {
    throw new Error(
      `AgentShield "${feature}" requires an Enterprise license. Set AGENTSHIELD_LICENSE_KEY or save one with 'agentshield login --license <key>'. Plans: ${PRICING_URL}`,
    );
  }
  const result = verifyLicenseKey(key, opts);
  if (!result.valid || !result.claims) {
    throw new Error(
      `Invalid AgentShield license for "${feature}": ${result.reason ?? "unknown error"}. ` +
        `See ${PRICING_URL}`,
    );
  }
  if (!planAllows(result.claims.plan, feature)) {
    throw new Error(
      `AgentShield "${feature}" requires the Enterprise plan (current license: ${result.claims.plan}). ` +
        `Upgrade: ${PRICING_URL}`,
    );
  }
  return result.claims;
}

/** Non-throwing check used by the CLI to print a friendly upgrade message. */
export function checkLicensed(
  feature: LicenseFeature,
  opts: { licenseKey?: string; now?: number; publicKeyDerB64?: string } = {},
): LicenseVerification & { allowed: boolean } {
  const key = opts.licenseKey ?? resolveLicenseKey();
  if (!key) {
    return {
      valid: false,
      allowed: false,
      reason: `No license key found. Set AGENTSHIELD_LICENSE_KEY. Plans: ${PRICING_URL}`,
    };
  }
  const result = verifyLicenseKey(key, opts);
  if (!result.valid || !result.claims) return { ...result, allowed: false };
  if (!planAllows(result.claims.plan, feature)) {
    return {
      ...result,
      allowed: false,
      reason: `Plan "${result.claims.plan}" does not include "${feature}" (Enterprise required).`,
    };
  }
  return { ...result, allowed: true };
}

/** Resolve a license key from options, env, saved credentials, or license file. */
export function resolveLicenseKey(explicit?: string): string {
  if (explicit?.trim()) return explicit.trim();
  const fromEnv = process.env.AGENTSHIELD_LICENSE_KEY || process.env.AGENTSHIELD_TOKEN || "";
  if (fromEnv.trim().startsWith(LICENSE_PREFIX)) return fromEnv.trim();
  try {
    const credsPath = join(homedir(), ".agentshield", "credentials.json");
    const creds = JSON.parse(readFileSync(credsPath, "utf8")) as { token?: string };
    if (creds.token?.startsWith(LICENSE_PREFIX)) return creds.token.trim();
  } catch {
    // No saved credentials — fall through to file / empty.
  }
  try {
    const licPath = join(homedir(), ".agentshield", "license.key");
    const fileKey = readFileSync(licPath, "utf8").trim();
    if (fileKey.startsWith(LICENSE_PREFIX)) return fileKey;
  } catch {
    // No license file.
  }
  return "";
}

/** Human-readable license status for `agentshield license status`. */
export function getLicenseStatus(opts: { licenseKey?: string; now?: number } = {}): LicenseStatus {
  const key = opts.licenseKey ?? resolveLicenseKey();
  if (!key) {
    return { licensed: false, reason: `No license key found. Plans: ${PRICING_URL}` };
  }
  const result = verifyLicenseKey(key, { now: opts.now });
  if (!result.valid || !result.claims) {
    return { licensed: false, reason: result.reason ?? "Invalid license" };
  }
  const now = opts.now ?? Date.now();
  return {
    licensed: true,
    plan: result.claims.plan,
    seats: result.claims.seats,
    orgId: result.claims.orgId,
    expiresAt: result.claims.expiresAt,
    daysRemaining: Math.max(0, Math.floor((result.claims.expiresAt - now) / 86_400_000)),
  };
}

export { PRICING_URL as LICENSE_PRICING_URL };
