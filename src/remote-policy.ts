import { createHmac, verify as cryptoVerify, timingSafeEqual } from "node:crypto";
import { setDefaultResultOrder } from "node:dns";
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { AgentShieldConfig, PolicyCustomPattern } from "./config.js";

try {
  setDefaultResultOrder("ipv4first");
} catch {
  // Ignore on runtimes without dns.setDefaultResultOrder
}

export interface RemotePolicyCredentials {
  orgId: string;
  token: string;
  endpoint?: string;
  publicKeyPem?: string;
  signingSecret?: string;
  lastLogin?: string;
}

export interface RemoteBreakGlassState {
  active: boolean;
  durationHours?: number;
  activatedBy?: string;
  reason?: string;
  activatedAt?: string;
  expiresAt?: string;
}

export interface RemotePolicyPayload {
  policyVersion: string;
  orgId: string;
  name?: string;
  locked?: boolean;
  auditOnly?: boolean;
  enforcementMode?: "enforce" | "audit-only";
  breakGlass?: RemoteBreakGlassState;
  allowlist?: string[];
  blockedPatterns?: PolicyCustomPattern[];
  deniedCommands?: string[];
  entropyThreshold?: number;
  maskStyle?: "token" | "hash" | "asterisk";
  customPatterns?: PolicyCustomPattern[];
  enforceKernelSandbox?: boolean;
  quarantineOnCanaryTrip?: boolean;
  updatedAt: string;
}

export interface FetchPolicyOptions {
  timeoutMs?: number;
  offlineFallback?: boolean;
  signingSecret?: string;
  publicKeyPem?: string;
  requireSignature?: boolean;
}

export interface PolicySignatureMetadata {
  rawPayload?: string;
  signature?: string;
  keyId?: string;
  publicKeyPem?: string;
}

export interface SignedCachedPolicyEnvelope {
  format: "ritualdev-signed-policy-v1";
  rawPayload: string;
  policy: RemotePolicyPayload;
  signature?: string;
  keyId?: string;
  publicKeyPem?: string;
  cachedAt: string;
}

export const AGENTSHIELD_GLOBAL_DIR = join(homedir(), ".agentshield");
export const CREDENTIALS_FILE = join(AGENTSHIELD_GLOBAL_DIR, "credentials.json");
export const CACHED_POLICY_FILE = join(AGENTSHIELD_GLOBAL_DIR, "policies.cache.json");

export function getMdmEnrollmentPath(): string {
  if (process.env.RITUALDEV_MDM_PATH) {
    return process.env.RITUALDEV_MDM_PATH;
  }
  if (process.platform === "win32") {
    const programData = process.env.ProgramData || "C:\\ProgramData";
    return join(programData, "RitualDev", "enroll.json");
  }
  return "/etc/ritualdev/enroll.json";
}

export function signPolicyPayloadHmac(payloadText: string, secret: string): string {
  const hex = createHmac("sha256", secret).update(payloadText, "utf8").digest("hex");
  return `hmac-sha256=${hex}`;
}

export function verifyPolicySignature(
  payloadText: string,
  signatureHeader: string | null | undefined,
  keyMaterial: { publicKeyPem?: string; signingSecret?: string } = {},
): boolean {
  if (!signatureHeader || typeof signatureHeader !== "string") return false;
  const trimmed = signatureHeader.trim();
  const payloadBuf = Buffer.from(payloadText, "utf8");

  if (trimmed.startsWith("hmac-sha256=") || trimmed.startsWith("sha256=")) {
    const secret = keyMaterial.signingSecret || process.env.AGENTSHIELD_POLICY_SECRET;
    if (!secret) return false;
    const providedHex = trimmed.slice(trimmed.indexOf("=") + 1).trim();
    if (!/^[0-9a-f]+$/i.test(providedHex)) return false;
    const expectedHex = createHmac("sha256", secret).update(payloadBuf).digest("hex");
    const a = Buffer.from(providedHex, "hex");
    const b = Buffer.from(expectedHex, "hex");
    return a.length === b.length && timingSafeEqual(a, b);
  }

  const publicKey = keyMaterial.publicKeyPem || process.env.AGENTSHIELD_POLICY_PUBLIC_KEY;
  if (!publicKey) return false;

  if (trimmed.startsWith("ecdsa-p256-sha256=")) {
    const sigB64 = trimmed.slice("ecdsa-p256-sha256=".length).trim();
    const sigBuf = Buffer.from(sigB64, "base64");
    if (sigBuf.length === 0) return false;
    try {
      if (
        cryptoVerify("sha256", payloadBuf, { key: publicKey, dsaEncoding: "ieee-p1363" }, sigBuf)
      ) {
        return true;
      }
      return cryptoVerify("sha256", payloadBuf, publicKey, sigBuf);
    } catch {
      return false;
    }
  }

  if (trimmed.startsWith("ed25519=")) {
    const sigB64 = trimmed.slice("ed25519=".length).trim();
    const sigBuf = Buffer.from(sigB64, "base64");
    if (sigBuf.length === 0) return false;
    try {
      return cryptoVerify(null, payloadBuf, publicKey, sigBuf);
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Saves remote enterprise organization credentials locally in ~/.agentshield/credentials.json
 */
export function saveCredentials(creds: RemotePolicyCredentials): void {
  if (!existsSync(AGENTSHIELD_GLOBAL_DIR)) {
    mkdirSync(AGENTSHIELD_GLOBAL_DIR, { recursive: true, mode: 0o700 });
  }
  const payload: RemotePolicyCredentials = {
    orgId: creds.orgId,
    token: creds.token,
    endpoint: creds.endpoint || "https://shield.ritualdev.in",
    ...(creds.publicKeyPem ? { publicKeyPem: creds.publicKeyPem } : {}),
    ...(creds.signingSecret ? { signingSecret: creds.signingSecret } : {}),
    lastLogin: new Date().toISOString(),
  };
  writeFileSync(CREDENTIALS_FILE, JSON.stringify(payload, null, 2), {
    encoding: "utf8",
    mode: 0o600,
  });
}

/**
 * Loads remote enterprise organization credentials from ~/.agentshield/credentials.json or env vars
 */
export function loadCredentials(): RemotePolicyCredentials | null {
  // 1. Environment variables take highest precedence (CI/CD and containers)
  const envOrg = process.env.AGENTSHIELD_ORG_ID;
  const envToken = process.env.AGENTSHIELD_TOKEN || process.env.AGENTSHIELD_API_KEY;
  const envEndpoint = process.env.AGENTSHIELD_ENDPOINT;

  if (envOrg && envToken) {
    return {
      orgId: envOrg,
      token: envToken,
      endpoint: envEndpoint || "https://shield.ritualdev.in",
    };
  }

  // 2. Global file storage (~/.agentshield/credentials.json)
  if (existsSync(CREDENTIALS_FILE)) {
    try {
      const raw = readFileSync(CREDENTIALS_FILE, "utf8");
      const parsed = JSON.parse(raw) as RemotePolicyCredentials;
      if (parsed?.orgId && parsed?.token) {
        return parsed;
      }
    } catch {
      // fall through to MDM enrollment
    }
  }

  // 3. System-wide zero-touch MDM enrollment (/etc/ritualdev/enroll.json or %ProgramData%\RitualDev\enroll.json)
  const mdmPath = getMdmEnrollmentPath();
  if (existsSync(mdmPath)) {
    try {
      const rawMdm = readFileSync(mdmPath, "utf8");
      const mdm = JSON.parse(rawMdm) as {
        orgId?: string;
        org?: string;
        token?: string;
        endpoint?: string;
        publicKeyPem?: string;
      };
      const orgId = mdm.orgId || mdm.org;
      if (orgId && mdm.token) {
        return {
          orgId,
          token: mdm.token,
          endpoint: mdm.endpoint || "https://shield.ritualdev.in",
          ...(mdm.publicKeyPem ? { publicKeyPem: mdm.publicKeyPem } : {}),
        };
      }
    } catch {
      return null;
    }
  }

  return null;
}

/**
 * Invalidates and purges the local persistent remote policy cache from disk
 */
export function clearCachedPolicy(): boolean {
  if (existsSync(CACHED_POLICY_FILE)) {
    try {
      unlinkSync(CACHED_POLICY_FILE);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Clears saved organization credentials on logout and purges the cached policy
 */
export function clearCredentials(): boolean {
  let cleared = false;
  if (existsSync(CREDENTIALS_FILE)) {
    try {
      writeFileSync(CREDENTIALS_FILE, "{}", "utf8");
      cleared = true;
    } catch {
      cleared = false;
    }
  }
  // Invalidate cached enterprise policy on logout to prevent de-authenticated privilege leakage
  clearCachedPolicy();
  return cleared;
}

/**
 * Saves fetched remote policy (and optional cryptographic signature metadata)
 * to local cache for resilient air-gapped / offline fallback.
 */
export function cacheRemotePolicy(
  policy: RemotePolicyPayload,
  signatureMeta?: PolicySignatureMetadata,
): void {
  if (!existsSync(AGENTSHIELD_GLOBAL_DIR)) {
    mkdirSync(AGENTSHIELD_GLOBAL_DIR, { recursive: true, mode: 0o700 });
  }
  if (signatureMeta?.signature || signatureMeta?.rawPayload) {
    const envelope: SignedCachedPolicyEnvelope = {
      format: "ritualdev-signed-policy-v1",
      rawPayload: signatureMeta.rawPayload ?? JSON.stringify(policy),
      policy,
      ...(signatureMeta.signature ? { signature: signatureMeta.signature } : {}),
      ...(signatureMeta.keyId ? { keyId: signatureMeta.keyId } : {}),
      ...(signatureMeta.publicKeyPem ? { publicKeyPem: signatureMeta.publicKeyPem } : {}),
      cachedAt: new Date().toISOString(),
    };
    writeFileSync(CACHED_POLICY_FILE, JSON.stringify(envelope, null, 2), {
      encoding: "utf8",
      mode: 0o600,
    });
    return;
  }
  writeFileSync(CACHED_POLICY_FILE, JSON.stringify(policy, null, 2), {
    encoding: "utf8",
    mode: 0o600,
  });
}

/**
 * Reads cached remote policy from local disk if remote fetch is unreachable.
 * If signature metadata or verification keys exist, validates integrity & signature
 * before returning cached rules, and evicts tampered or stale cache files.
 */
export function getCachedRemotePolicy(
  maxAgeMs?: number,
  verifyOpts: { signingSecret?: string; publicKeyPem?: string; requireSignature?: boolean } = {},
): RemotePolicyPayload | null {
  if (existsSync(CACHED_POLICY_FILE)) {
    try {
      const raw = readFileSync(CACHED_POLICY_FILE, "utf8");
      const parsedJson = JSON.parse(raw) as RemotePolicyPayload | SignedCachedPolicyEnvelope;
      let policy: RemotePolicyPayload;

      if (
        parsedJson &&
        typeof parsedJson === "object" &&
        "format" in parsedJson &&
        parsedJson.format === "ritualdev-signed-policy-v1"
      ) {
        const envelope = parsedJson as SignedCachedPolicyEnvelope;
        const parsedRaw = JSON.parse(envelope.rawPayload) as RemotePolicyPayload;
        if (JSON.stringify(parsedRaw) !== JSON.stringify(envelope.policy)) {
          clearCachedPolicy();
          return null;
        }
        const signingSecret = verifyOpts.signingSecret || process.env.AGENTSHIELD_POLICY_SECRET;
        const publicKeyPem =
          verifyOpts.publicKeyPem ||
          process.env.AGENTSHIELD_POLICY_PUBLIC_KEY ||
          envelope.publicKeyPem;
        if (envelope.signature && (signingSecret || publicKeyPem || verifyOpts.requireSignature)) {
          if (
            !verifyPolicySignature(envelope.rawPayload, envelope.signature, {
              signingSecret,
              publicKeyPem,
            })
          ) {
            clearCachedPolicy();
            return null;
          }
        } else if (verifyOpts.requireSignature) {
          clearCachedPolicy();
          return null;
        }
        policy = parsedRaw;
      } else {
        if (verifyOpts.requireSignature) {
          clearCachedPolicy();
          return null;
        }
        policy = parsedJson as RemotePolicyPayload;
      }

      if (maxAgeMs !== undefined && maxAgeMs > 0) {
        const updateTime = policy.updatedAt ? new Date(policy.updatedAt).getTime() : 0;
        if (updateTime > 0 && Date.now() - updateTime > maxAgeMs) {
          clearCachedPolicy();
          return null;
        }
      }
      return policy;
    } catch {
      clearCachedPolicy();
      return null;
    }
  }
  return null;
}

/**
 * Fetches organization policy from remote control plane with timeout,
 * X-Shield-Signature verification, and resilient offline fallback.
 */
export async function fetchRemotePolicy(
  creds?: RemotePolicyCredentials | null,
  options: FetchPolicyOptions = {},
): Promise<{
  policy: RemotePolicyPayload | null;
  isCached: boolean;
  verified?: boolean;
  signature?: string;
  error?: string;
}> {
  const activeCreds = creds || loadCredentials();
  if (!activeCreds?.orgId || !activeCreds?.token) {
    return { policy: null, isCached: false };
  }

  const isAirGapped =
    process.env.AGENTSHIELD_AIR_GAPPED === "1" || process.env.RITUAL_AIR_GAPPED === "1";
  if (isAirGapped) {
    const cached =
      options.offlineFallback !== false
        ? getCachedRemotePolicy(undefined, {
            signingSecret:
              options.signingSecret ||
              activeCreds.signingSecret ||
              process.env.AGENTSHIELD_POLICY_SECRET,
            publicKeyPem:
              options.publicKeyPem ||
              activeCreds.publicKeyPem ||
              process.env.AGENTSHIELD_POLICY_PUBLIC_KEY,
            requireSignature: options.requireSignature,
          })
        : null;
    return {
      policy: cached,
      isCached: Boolean(cached),
      error: "air-gapped mode enabled",
    };
  }

  const endpoint = (activeCreds.endpoint || "https://shield.ritualdev.in").replace(/\/$/, "");
  const url = `${endpoint}/api/v1/policies/${encodeURIComponent(activeCreds.orgId)}`;
  const timeoutMs = options.timeoutMs ?? 10000;
  const signingSecret =
    options.signingSecret || activeCreds.signingSecret || process.env.AGENTSHIELD_POLICY_SECRET;
  let publicKeyPem =
    options.publicKeyPem || activeCreds.publicKeyPem || process.env.AGENTSHIELD_POLICY_PUBLIC_KEY;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    const response = await fetch(url, {
      method: "GET",
      headers: {
        Authorization: `Bearer ${activeCreds.token}`,
        "X-AgentShield-Org": activeCreds.orgId,
        "User-Agent": "AgentShield-CLI",
        Accept: "application/json",
      },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!response.ok) {
      throw new Error(
        `Remote policy endpoint returned HTTP ${response.status}: ${response.statusText}`,
      );
    }

    const sigHeader = response.headers.get("X-Shield-Signature") || undefined;
    const keyId = response.headers.get("X-Shield-Key-Id") || undefined;
    const rawText = await response.text();
    const data = JSON.parse(rawText) as RemotePolicyPayload;

    // Best-effort auto-fetch of ECDSA public key when server sends an asymmetric signature
    if (
      sigHeader &&
      !publicKeyPem &&
      !signingSecret &&
      (sigHeader.startsWith("ecdsa-") || sigHeader.startsWith("ed25519="))
    ) {
      try {
        const pkCtrl = new AbortController();
        const pkTimer = setTimeout(() => pkCtrl.abort(), Math.min(timeoutMs, 5000));
        const pkRes = await fetch(`${endpoint}/api/v1/policies/public-key`, {
          signal: pkCtrl.signal,
        });
        clearTimeout(pkTimer);
        if (pkRes.ok) {
          const pkBody = (await pkRes.json()) as { publicKeyPem?: string };
          if (pkBody.publicKeyPem) {
            publicKeyPem = pkBody.publicKeyPem;
          }
        }
      } catch {
        // Keep verification outcome strict below if requireSignature or pinned key exists
      }
    }

    let verified = false;
    const hasKeyMaterial = Boolean(signingSecret || publicKeyPem);
    if (options.requireSignature && !sigHeader) {
      throw new Error("Remote policy response missing required X-Shield-Signature header");
    }
    if (sigHeader && (hasKeyMaterial || options.requireSignature)) {
      if (!verifyPolicySignature(rawText, sigHeader, { signingSecret, publicKeyPem })) {
        throw new Error("Remote policy X-Shield-Signature verification failed");
      }
      verified = true;
    }

    cacheRemotePolicy(
      data,
      sigHeader || hasKeyMaterial
        ? { rawPayload: rawText, signature: sigHeader, keyId, publicKeyPem }
        : undefined,
    );
    return {
      policy: data,
      isCached: false,
      verified,
      ...(sigHeader ? { signature: sigHeader } : {}),
    };
  } catch (err: unknown) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    if (options.offlineFallback !== false) {
      const cached = getCachedRemotePolicy(undefined, {
        signingSecret,
        publicKeyPem,
        requireSignature: options.requireSignature,
      });
      if (cached) {
        return {
          policy: cached,
          isCached: true,
          verified: Boolean(signingSecret || publicKeyPem),
          error: errorMsg,
        };
      }
    }
    return { policy: null, isCached: false, error: errorMsg };
  }
}

/**
 * Merges local workspace config with remote enterprise policy.
 * When `remotePolicy.locked` is enabled (or org guardrails / enterprise strictMode are active),
 * local allowlists, looser entropy thresholds, and shadow pattern IDs are rejected and logged.
 */
export function mergeRemotePolicyIntoConfig(
  localConfig: AgentShieldConfig | null,
  remotePolicy: RemotePolicyPayload | null,
): AgentShieldConfig {
  if (!remotePolicy) {
    return localConfig || {};
  }

  const isLocked =
    remotePolicy.locked === true ||
    Boolean(remotePolicy.blockedPatterns?.length) ||
    Boolean(remotePolicy.deniedCommands?.length) ||
    Boolean(localConfig?.enterprise?.compliance?.strictMode);

  // 1. Allowlist: locked org policy rejects any extra local allowlist entries
  const remoteAllow = remotePolicy.allowlist || [];
  const localAllow = localConfig?.allowlist || [];
  let mergedAllowlist: string[];

  if (isLocked) {
    const remoteSet = new Set(remoteAllow);
    const rejectedLocalAllow = localAllow.filter((entry) => !remoteSet.has(entry));
    if (rejectedLocalAllow.length > 0) {
      console.warn(
        `🛡️ [AgentShield Policy] Rejected ${rejectedLocalAllow.length} local allowlist override(s) under locked org policy: ${rejectedLocalAllow.join(", ")}`,
      );
    }
    mergedAllowlist = Array.from(remoteSet);
  } else {
    mergedAllowlist = Array.from(new Set([...localAllow, ...remoteAllow]));
  }

  // 2. Entropy threshold: locked org policy forbids raising (loosening) threshold locally
  let resolvedEntropy = remotePolicy.entropyThreshold ?? localConfig?.entropyThreshold;
  if (
    isLocked &&
    remotePolicy.entropyThreshold !== undefined &&
    localConfig?.entropyThreshold !== undefined
  ) {
    if (localConfig.entropyThreshold > remotePolicy.entropyThreshold) {
      console.warn(
        `🛡️ [AgentShield Policy] Rejected local entropyThreshold=${localConfig.entropyThreshold} (looser than locked org threshold ${remotePolicy.entropyThreshold}).`,
      );
      resolvedEntropy = remotePolicy.entropyThreshold;
    } else {
      resolvedEntropy = localConfig.entropyThreshold;
    }
  }

  // 3. Mask style: remote policy takes precedence when set
  if (
    isLocked &&
    localConfig?.maskStyle &&
    remotePolicy.maskStyle &&
    localConfig.maskStyle !== remotePolicy.maskStyle
  ) {
    console.warn(
      `🛡️ [AgentShield Policy] Overrode local maskStyle='${localConfig.maskStyle}' with locked org maskStyle='${remotePolicy.maskStyle}'.`,
    );
  }
  const resolvedMaskStyle = remotePolicy.maskStyle ?? localConfig?.maskStyle ?? "token";

  // 4. Patterns: remote blockedPatterns + remote customPatterns take mandatory precedence;
  // under locked mode, local patterns cannot shadow remote IDs
  const remoteBlockedPatterns = remotePolicy.blockedPatterns || [];
  const remoteCustomPatterns = remotePolicy.customPatterns || [];
  const remoteIds = new Set([...remoteBlockedPatterns, ...remoteCustomPatterns].map((p) => p.id));
  const filteredLocalCustom = (localConfig?.customPatterns || []).filter((p) => {
    if (isLocked && remoteIds.has(p.id)) {
      console.warn(
        `🛡️ [AgentShield Policy] Rejected local pattern '${p.id}' colliding with locked org pattern ID.`,
      );
      return false;
    }
    return true;
  });

  const mergedCustomPatterns = [
    ...remoteBlockedPatterns,
    ...remoteCustomPatterns,
    ...filteredLocalCustom,
  ];
  const mergedBlockedPatterns = Array.from(
    new Map(
      [...remoteBlockedPatterns, ...(localConfig?.blockedPatterns || [])].map((p) => [p.id, p]),
    ).values(),
  );

  // 5. Denied commands: additive union (local can add restrictions, never remove org rules)
  const mergedDeniedCommands = Array.from(
    new Set([...(remotePolicy.deniedCommands || []), ...(localConfig?.deniedCommands || [])]),
  );

  // 6. Break-Glass Audit-Only Override: strictly controlled by signed remote org policy
  const bg = remotePolicy.breakGlass;
  const bgNotExpired = !bg?.expiresAt || Date.parse(bg.expiresAt) > Date.now();
  const breakGlassActive = Boolean(
    (bg?.active && bgNotExpired) ||
      remotePolicy.auditOnly === true ||
      remotePolicy.enforcementMode === "audit-only",
  );
  if (breakGlassActive) {
    console.warn(
      `🚨 [AgentShield Break-Glass] Org audit-only mode ACTIVE${bg?.expiresAt ? ` (expires ${bg.expiresAt})` : ""}. Violations will log and alert without blocking execution.`,
    );
  }

  return {
    ...localConfig,
    ...(isLocked ? { locked: true } : {}),
    auditOnly: breakGlassActive,
    ...(breakGlassActive && bg ? { breakGlass: bg } : {}),
    allowlist: mergedAllowlist,
    entropyThreshold: resolvedEntropy,
    maskStyle: resolvedMaskStyle,
    customPatterns: mergedCustomPatterns,
    ...(mergedBlockedPatterns.length > 0 ? { blockedPatterns: mergedBlockedPatterns } : {}),
    ...(mergedDeniedCommands.length > 0 ? { deniedCommands: mergedDeniedCommands } : {}),
    ...(remotePolicy.enforceKernelSandbox !== undefined
      ? { enforceKernelSandbox: remotePolicy.enforceKernelSandbox }
      : {}),
    ...(remotePolicy.quarantineOnCanaryTrip !== undefined
      ? { quarantineOnCanaryTrip: remotePolicy.quarantineOnCanaryTrip }
      : {}),
  };
}
