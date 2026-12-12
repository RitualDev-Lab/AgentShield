/**
 * Security Intelligence & Threat Updates (Phase 7 — Feature 31)
 *
 * Signed, versioned threat-intelligence feeds that keep every scanner
 * current without trusting the network blindly:
 * - Security rule updates: new/changed detection rules (with pattern +
 *   severity), applied only after Ed25519 signature verification.
 * - Threat signature updates: IOC-style signatures (hosts, commands,
 *   package names) for the behavioral/threat engines.
 * - Vulnerability intelligence: advisories shaped for the Phase 4
 *   DependencySecurityScanner `Advisory` feed.
 * - Malicious package intelligence: known-bad package name+version pins.
 * - MCP threat intelligence: malicious MCP server fingerprints/publishers.
 * - Agent skill threat intelligence: malicious skill fingerprints.
 * - Security advisory notifications: structured advisories with affected
 *   components + fixed-in guidance.
 * - Signed update verification: every feed carries an Ed25519 signature
 *   over its canonical JSON; `verifyFeed()` fail-closes — an invalid or
 *   missing signature, stale timestamp, or version rollback is REJECTED
 *   (never partially applied).
 *
 * Offline-deterministic: feeds are injected (files/fixtures/tests);
 * production wiring fetches them over the existing control plane.
 * Applying a feed returns a diff (added/updated/removed counts) and is
 * idempotent for a repeated version.
 */

import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import type { Advisory } from "./dependency-security.js";

export type IntelFeedKind =
  | "security-rules"
  | "threat-signatures"
  | "vulnerability-intelligence"
  | "malicious-packages"
  | "mcp-threats"
  | "skill-threats"
  | "advisories";

export interface IntelRule {
  id: string;
  pattern: string;
  severity: "low" | "medium" | "high" | "critical";
  description?: string;
  /** true = this feed version retracts the rule. */
  retracted?: boolean;
}

export interface IntelSignature {
  id: string;
  /** e.g. host substring, command substring, package name. */
  indicator: string;
  kind: "host" | "command" | "package" | "publisher" | "fingerprint";
  severity: "low" | "medium" | "high" | "critical";
  description?: string;
  retracted?: boolean;
}

export interface MaliciousPackage {
  name: string;
  ecosystem: "npm" | "pypi" | "generic";
  /** Malicious versions pinned (exact) or "*" for all. */
  versions: string[];
  reason?: string;
  retracted?: boolean;
}

export interface McpThreat {
  /** Server identity fingerprint (sha256 hex) or publisher name. */
  indicator: string;
  kind: "fingerprint" | "publisher";
  severity: "medium" | "high" | "critical";
  reason?: string;
  retracted?: boolean;
}

export interface SkillThreat {
  /** Skill content sha256 fingerprint. */
  fingerprint: string;
  severity: "medium" | "high" | "critical";
  reason?: string;
  retracted?: boolean;
}

export interface SecurityAdvisory {
  id: string;
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  /** Affected component names (agentshield, mcp, skill, dependency...). */
  affectedComponents: string[];
  description: string;
  fixedIn?: string;
  publishedAt: number;
}

export interface IntelFeed {
  kind: IntelFeedKind;
  /** Monotonic per kind; rollback (<= applied) is rejected unless re-applied idempotently. */
  version: number;
  issuedAt: number;
  /** Optional expiry; stale feeds rejected when `maxAgeMs` is configured. */
  expiresAt?: number;
  /** Ed25519 signature (hex) over canonical payload JSON. */
  signature: string;
  /** Hex-encoded Ed25519 public key of the feed signer. */
  signerPublicKeyHex: string;
  payload: {
    rules?: IntelRule[];
    signatures?: IntelSignature[];
    advisories?: Advisory[];
    maliciousPackages?: MaliciousPackage[];
    mcpThreats?: McpThreat[];
    skillThreats?: SkillThreat[];
    securityAdvisories?: SecurityAdvisory[];
  };
}

export interface FeedApplyResult {
  applied: boolean;
  kind: IntelFeedKind;
  version: number;
  /** Rejection reason when applied=false (fail-closed, nothing mutated). */
  reason?: string;
  diff?: { added: number; updated: number; removed: number };
}

/** Canonical JSON (sorted keys) — the exact bytes that get signed. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson((value as Record<string, unknown>)[k])}`).join(",")}}`;
}

function payloadDigest(feed: Omit<IntelFeed, "signature" | "signerPublicKeyHex">): Buffer {
  return createHash("sha256").update(canonicalJson({ kind: feed.kind, version: feed.version, issuedAt: feed.issuedAt, expiresAt: feed.expiresAt, payload: feed.payload })).digest();
}

/** Sign a feed payload (publisher side / tests). Returns the complete feed. */
export function signFeed(
  feed: Omit<IntelFeed, "signature" | "signerPublicKeyHex">,
  privateKeyPem: string,
  publicKeyPem: string,
): IntelFeed {
  const signature = cryptoSign(null, payloadDigest(feed), privateKeyPem).toString("hex");
  const pubHex = Buffer.from(publicKeyPem, "utf8").toString("hex");
  return { ...feed, signature, signerPublicKeyHex: pubHex };
}

/** Generate an Ed25519 keypair (PEM) for feed signing in tests/tooling. */
export function generateFeedKeypair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: publicKey as string, privateKeyPem: privateKey as string };
}

export interface IntelStore {
  rules: Map<string, IntelRule>;
  signatures: Map<string, IntelSignature>;
  maliciousPackages: Map<string, MaliciousPackage>;
  mcpThreats: Map<string, McpThreat>;
  skillThreats: Map<string, SkillThreat>;
  securityAdvisories: Map<string, SecurityAdvisory>;
  /** Dependency advisories by id (Phase 4 Advisory shape). */
  advisories: Map<string, Advisory>;
}

export class ThreatIntelManager {
  private store: IntelStore = {
    rules: new Map(),
    signatures: new Map(),
    maliciousPackages: new Map(),
    mcpThreats: new Map(),
    skillThreats: new Map(),
    securityAdvisories: new Map(),
    advisories: new Map(),
  };
  private appliedVersions = new Map<IntelFeedKind, number>();
  private appliedSigners = new Map<IntelFeedKind, string>();

  constructor(private opts: { trustedSignerPublicKeyHex?: string; maxAgeMs?: number } = {}) {}

  /** Verify a feed's signature (and signer trust, when configured). */
  public verifyFeed(feed: IntelFeed, now: number = Date.now()): { valid: boolean; reason?: string } {
    if (feed.expiresAt !== undefined && now > feed.expiresAt) return { valid: false, reason: `feed expired at ${new Date(feed.expiresAt).toISOString()}` };
    if (this.opts.maxAgeMs !== undefined && now - feed.issuedAt > this.opts.maxAgeMs) return { valid: false, reason: `feed stale: issued ${now - feed.issuedAt}ms ago exceeds maxAgeMs ${this.opts.maxAgeMs}` };
    if (this.opts.trustedSignerPublicKeyHex && feed.signerPublicKeyHex !== this.opts.trustedSignerPublicKeyHex)
      return { valid: false, reason: "signer public key does not match the trusted publisher key" };
    let publicKeyPem: string;
    try {
      publicKeyPem = Buffer.from(feed.signerPublicKeyHex, "hex").toString("utf8");
    } catch {
      return { valid: false, reason: "signerPublicKeyHex is not valid hex" };
    }
    let ok = false;
    try {
      ok = cryptoVerify(null, payloadDigest(feed), publicKeyPem, Buffer.from(feed.signature, "hex"));
    } catch {
      return { valid: false, reason: "signature verification errored (malformed key/signature)" };
    }
    if (!ok) return { valid: false, reason: "Ed25519 signature mismatch — feed was tampered with or signed by the wrong key" };
    return { valid: true };
  }

  /**
   * Apply a feed atomically: verification + version monotonicity are
   * checked BEFORE any mutation. Re-applying the same version is an
   * idempotent no-op (diff all zeros); an older version is a rollback
   * attempt and is rejected.
   */
  public applyFeed(feed: IntelFeed, now: number = Date.now()): FeedApplyResult {
    const verdict = this.verifyFeed(feed, now);
    if (!verdict.valid) return { applied: false, kind: feed.kind, version: feed.version, reason: verdict.reason };

    const current = this.appliedVersions.get(feed.kind) ?? 0;
    if (feed.version < current) {
      return { applied: false, kind: feed.kind, version: feed.version, reason: `rollback attempt: feed v${feed.version} < applied v${current}` };
    }
    if (feed.version === current && current > 0) {
      return { applied: true, kind: feed.kind, version: feed.version, diff: { added: 0, updated: 0, removed: 0 } };
    }

    const diff = { added: 0, updated: 0, removed: 0 };
    const upsert = <T extends object & { retracted?: boolean }>(map: Map<string, T>, id: string, item: T) => {
      if (item.retracted === true) {
        if (map.delete(id)) diff.removed++;
        return;
      }
      if (map.has(id)) diff.updated++;
      else diff.added++;
      map.set(id, item);
    };

    const p = feed.payload;
    for (const r of p.rules ?? []) upsert(this.store.rules, r.id, r);
    for (const s of p.signatures ?? []) upsert(this.store.signatures, s.id, s);
    for (const mp of p.maliciousPackages ?? []) upsert(this.store.maliciousPackages, `${mp.ecosystem}:${mp.name}`, mp);
    for (const t of p.mcpThreats ?? []) upsert(this.store.mcpThreats, `${t.kind}:${t.indicator}`, t);
    for (const t of p.skillThreats ?? []) upsert(this.store.skillThreats, t.fingerprint, t);
    for (const a of p.advisories ?? []) upsert(this.store.advisories, a.id, a);
    for (const a of p.securityAdvisories ?? []) upsert(this.store.securityAdvisories, a.id, a);

    this.appliedVersions.set(feed.kind, feed.version);
    this.appliedSigners.set(feed.kind, feed.signerPublicKeyHex);
    return { applied: true, kind: feed.kind, version: feed.version, diff };
  }

  // --- Query surface (wired into scanners/engines) ---

  public rules(): IntelRule[] {
    return [...this.store.rules.values()].filter((r) => !r.retracted);
  }

  public signatureHit(indicator: string, kind: IntelSignature["kind"]): IntelSignature | undefined {
    const needle = indicator.toLowerCase();
    return [...this.store.signatures.values()].find((s) => !s.retracted && s.kind === kind && needle.includes(s.indicator.toLowerCase()));
  }

  public dependencyAdvisories(): Advisory[] {
    return [...this.store.advisories.values()];
  }

  public isMaliciousPackage(name: string, version: string, ecosystem: "npm" | "pypi" | "generic"): boolean {
    const entry = this.store.maliciousPackages.get(`${ecosystem}:${name}`);
    if (!entry || entry.retracted) return false;
    return entry.versions.includes("*") || entry.versions.some((v) => v.replace(/^=/, "") === version.replace(/^=/, ""));
  }

  public mcpThreatHit(fingerprintOrPublisher: string): McpThreat | undefined {
    return this.store.mcpThreats.get(`fingerprint:${fingerprintOrPublisher}`) ?? this.store.mcpThreats.get(`publisher:${fingerprintOrPublisher}`);
  }

  public skillThreatHit(fingerprint: string): SkillThreat | undefined {
    return this.store.skillThreats.get(fingerprint);
  }

  public securityAdvisories(): SecurityAdvisory[] {
    return [...this.store.securityAdvisories.values()].sort((a, b) => b.publishedAt - a.publishedAt);
  }

  public appliedVersion(kind: IntelFeedKind): number {
    return this.appliedVersions.get(kind) ?? 0;
  }

  public snapshot(): { versions: Partial<Record<IntelFeedKind, number>>; counts: Record<string, number> } {
    return {
      versions: Object.fromEntries(this.appliedVersions.entries()),
      counts: {
        rules: this.store.rules.size,
        signatures: this.store.signatures.size,
        maliciousPackages: this.store.maliciousPackages.size,
        mcpThreats: this.store.mcpThreats.size,
        skillThreats: this.store.skillThreats.size,
        advisories: this.store.advisories.size,
        securityAdvisories: this.store.securityAdvisories.size,
      },
    };
  }
}
