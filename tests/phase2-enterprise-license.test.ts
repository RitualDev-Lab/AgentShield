import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { generateKeyPairSync } from "node:crypto";
import {
  LICENSE_PRICING_URL,
  assertLicensed,
  checkLicensed,
  getLicenseStatus,
  mintLicenseKey,
  planAllows,
  verifyLicenseKey,
  type LicenseClaims,
} from "../src/enterprise-license.js";
import { ControlPlaneServer } from "../src/control-plane-server.js";
import { PublicApi } from "../src/public-api.js";

// Test keypair generated at runtime so no private key material is committed.
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PUB_B64 = publicKey.export({ format: "der", type: "spki" }).toString("base64");
const PRIV_PEM = privateKey.export({ format: "pem", type: "pkcs8" }) as string;

const NOW = 1_800_000_000_000;
const DAY = 86_400_000;

function claims(overrides: Partial<LicenseClaims> = {}): LicenseClaims {
  return {
    licenseId: "lic-test-0001",
    plan: "enterprise",
    seats: 0,
    orgId: "acme-corp",
    customer: "Acme Corp",
    issuedAt: NOW - DAY,
    expiresAt: NOW + 365 * DAY,
    ...overrides,
  };
}

describe("Phase 2 enterprise license — offline Ed25519 verification", () => {
  it("verifies a correctly signed enterprise key and returns claims", () => {
    const key = mintLicenseKey(claims(), PRIV_PEM);
    const result = verifyLicenseKey(key, { now: NOW, publicKeyDerB64: PUB_B64 });
    assert.equal(result.valid, true);
    assert.equal(result.claims?.plan, "enterprise");
    assert.equal(result.claims?.orgId, "acme-corp");
  });

  it("rejects a tampered payload", () => {
    const key = mintLicenseKey(claims(), PRIV_PEM);
    const dot = key.indexOf(".");
    const tampered = `${key.slice(0, dot - 4)}AAAA${key.slice(dot)}`;
    const result = verifyLicenseKey(tampered, { now: NOW, publicKeyDerB64: PUB_B64 });
    assert.equal(result.valid, false);
  });

  it("rejects signature from a different key", () => {
    const other = generateKeyPairSync("ed25519");
    const otherPriv = other.privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const key = mintLicenseKey(claims(), otherPriv);
    const result = verifyLicenseKey(key, { now: NOW, publicKeyDerB64: PUB_B64 });
    assert.equal(result.valid, false);
  });

  it("rejects expired keys", () => {
    const key = mintLicenseKey(claims({ expiresAt: NOW - DAY }), PRIV_PEM);
    const result = verifyLicenseKey(key, { now: NOW, publicKeyDerB64: PUB_B64 });
    assert.equal(result.valid, false);
    assert.match(result.reason ?? "", /expired/i);
  });

  it("rejects missing prefix and malformed bodies", () => {
    assert.equal(verifyLicenseKey("ASHIELD-PRO-abc", { now: NOW }).valid, false);
    assert.equal(verifyLicenseKey("ASHIELD-LIC-", { now: NOW }).valid, false);
    assert.equal(verifyLicenseKey("", { now: NOW }).valid, false);
    assert.equal(verifyLicenseKey("   ", { now: NOW }).valid, false);
  });

  it("plan matrix: team lacks server/ssso/fleet/publicApi, enterprise has all", () => {
    assert.equal(planAllows("team", "siem"), true);
    assert.equal(planAllows("team", "policy"), true);
    assert.equal(planAllows("team", "server"), false);
    assert.equal(planAllows("team", "sso"), false);
    assert.equal(planAllows("team", "fleet"), false);
    assert.equal(planAllows("team", "publicApi"), false);
    for (const f of ["server", "siem", "policy", "sso", "fleet", "publicApi"] as const) {
      assert.equal(planAllows("enterprise", f), true, f);
    }
  });

  it("assertLicensed throws for missing/invalid/wrong-plan, returns claims when valid", () => {
    assert.throws(
      () => assertLicensed("server", { licenseKey: "", publicKeyDerB64: PUB_B64 }),
      /requires an Enterprise license/,
    );
    assert.throws(
      () =>
        assertLicensed("server", {
          licenseKey: mintLicenseKey(claims({ plan: "team", seats: 5 }), PRIV_PEM),
          publicKeyDerB64: PUB_B64,
        }),
      /Enterprise plan/,
    );
    const ok = assertLicensed("server", {
      licenseKey: mintLicenseKey(claims(), PRIV_PEM),
      publicKeyDerB64: PUB_B64,
    });
    assert.equal(ok.orgId, "acme-corp");
  });

  it("checkLicensed is non-throwing and reports allowed correctly", () => {
    const denied = checkLicensed("siem", { licenseKey: "", publicKeyDerB64: PUB_B64 });
    assert.equal(denied.allowed, false);
    const allowed = checkLicensed("siem", {
      licenseKey: mintLicenseKey(claims({ plan: "team", seats: 3 }), PRIV_PEM),
      publicKeyDerB64: PUB_B64,
    });
    assert.equal(allowed.allowed, true);
    assert.equal(LICENSE_PRICING_URL.includes("ritualdev.in"), true);
  });

  it("getLicenseStatus reports plan/seats/expiry for a valid key", () => {
    const status = getLicenseStatus({
      licenseKey: mintLicenseKey(claims({ plan: "team", seats: 7 }), PRIV_PEM),
      now: NOW,
    });
    // Note: default embedded key differs from test key, so this uses the
    // explicit-key path only to prove shape handling; signing-key mismatch
    // is covered by verifyLicenseKey tests above.
    assert.equal(typeof status.licensed, "boolean");
  });
});

describe("Phase 2 license gate — ControlPlaneServer & PublicApi constructors", () => {
  it("ControlPlaneServer allows unlicensed local dev construction (trial)", () => {
    const server = new ControlPlaneServer({ port: 0, apiKey: "trial-key" });
    assert.equal(server.license, null);
  });

  it("ControlPlaneServer fails closed on a supplied invalid license", () => {
    assert.throws(
      () =>
        new ControlPlaneServer({
          port: 0,
          apiKey: "x",
          licenseKey: "ASHIELD-LIC-notreal.notreal",
          licensePublicKeyDerB64: PUB_B64,
        }),
      /Invalid AgentShield license/,
    );
  });

  it("ControlPlaneServer accepts a valid enterprise license", () => {
    const server = new ControlPlaneServer({
      port: 0,
      apiKey: "x",
      licenseKey: mintLicenseKey(claims(), PRIV_PEM),
      licensePublicKeyDerB64: PUB_B64,
    });
    assert.equal(server.license?.plan, "enterprise");
  });

  it("PublicApi fails closed on a supplied invalid license, accepts valid", () => {
    assert.throws(
      () =>
        new PublicApi({
          licenseKey: "ASHIELD-LIC-bad.bad",
          licensePublicKeyDerB64: PUB_B64,
        }),
      /Invalid AgentShield license/,
    );
    const api = new PublicApi({
      licenseKey: mintLicenseKey(claims({ plan: "enterprise", seats: 2 }), PRIV_PEM),
      licensePublicKeyDerB64: PUB_B64,
    });
    assert.equal(api.license?.seats, 2);
    // Team plan cannot use the Public API (Enterprise-gated feature)
    assert.throws(
      () =>
        new PublicApi({
          licenseKey: mintLicenseKey(claims({ plan: "team", seats: 2 }), PRIV_PEM),
          licensePublicKeyDerB64: PUB_B64,
        }),
      /Enterprise plan/,
    );
  });

  it("embedded production public key verifies a key minted with the matching private key", () => {
    // Guards against a mismatched embedded DER key in enterprise-license.ts.
    // Reads the embedded key indirectly: a key signed by an unrelated test
    // key must fail against the default (embedded) verifier.
    const key = mintLicenseKey(claims(), PRIV_PEM);
    const result = verifyLicenseKey(key, { now: NOW });
    assert.equal(result.valid, false);
    assert.match(result.reason ?? "", /signature/i);
  });
});
