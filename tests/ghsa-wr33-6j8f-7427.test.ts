import assert from "node:assert/strict";
import { type KeyObject, createHash, createSign, generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { ControlPlaneServer } from "../src/control-plane-server.js";
import { EnterpriseSsoValidator } from "../src/enterprise-sso.js";

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(value.length), value]);
}

function createSelfSignedCert(): { privateKey: KeyObject; certPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const sha256RsaAlgId = derTlv(
    0x30,
    Buffer.concat([
      Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
      Buffer.from([0x05, 0x00]),
    ]),
  );
  const dn = derTlv(
    0x30,
    derTlv(
      0x31,
      derTlv(
        0x30,
        Buffer.concat([
          Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]),
          derTlv(0x0c, Buffer.from("idp.security.test")),
        ]),
      ),
    ),
  );
  const fmtUtc = (d: Date) =>
    Buffer.from(
      `${String(d.getUTCFullYear()).slice(-2)}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(d.getUTCDate()).padStart(2, "0")}${String(d.getUTCHours()).padStart(2, "0")}${String(d.getUTCMinutes()).padStart(2, "0")}${String(d.getUTCSeconds()).padStart(2, "0")}Z`,
    );
  const now = new Date(Date.now() - 60_000);
  const exp = new Date(Date.now() + 86_400_000);
  const tbs = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0xa0, derTlv(0x02, Buffer.from([2]))),
      derTlv(0x02, Buffer.from([1])),
      sha256RsaAlgId,
      dn,
      derTlv(0x30, Buffer.concat([derTlv(0x17, fmtUtc(now)), derTlv(0x17, fmtUtc(exp))])),
      dn,
      spki,
    ]),
  );
  const signer = createSign("sha256");
  signer.update(tbs);
  const sig = signer.sign(privateKey);
  const certDer = derTlv(
    0x30,
    Buffer.concat([tbs, sha256RsaAlgId, derTlv(0x03, Buffer.concat([Buffer.from([0]), sig]))]),
  );
  const b64 =
    certDer
      .toString("base64")
      .match(/.{1,64}/g)
      ?.join("\n") || certDer.toString("base64");
  return {
    privateKey,
    certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----`,
  };
}

function buildSignedSamlResponse(opts: {
  privateKey: KeyObject;
  certPem: string;
  assertionId: string;
  email: string;
  orgAttr?: string;
}): string {
  const certBody = opts.certPem
    .replace(/-----BEGIN CERTIFICATE-----/, "")
    .replace(/-----END CERTIFICATE-----/, "")
    .replace(/\s+/g, "");
  const exp = new Date(Date.now() + 300_000).toISOString();
  const orgAttrXml = opts.orgAttr
    ? `<saml:Attribute Name="orgId"><saml:AttributeValue>${opts.orgAttr}</saml:AttributeValue></saml:Attribute>`
    : "";

  const unsignedAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${opts.assertionId}" Version="2.0" IssueInstant="${new Date().toISOString()}"><saml:Issuer>https://idp.security.test</saml:Issuer><saml:Subject><saml:NameID>${opts.email}</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="${exp}"><saml:AudienceRestriction><saml:Audience>agentshield-cp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement>${orgAttrXml}<saml:Attribute Name="roles"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;

  const canonical = unsignedAssertion.replace(/\r\n/g, "\n").replace(/>\s+</g, "><").trim();
  const digestValue = createHash("sha256").update(canonical, "utf8").digest("base64");
  const signedInfo = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#${opts.assertionId}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${digestValue}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const canonicalSignedInfo = signedInfo.replace(/\r\n/g, "\n").replace(/>\s+</g, "><").trim();
  const signer = createSign("RSA-SHA256");
  signer.update(canonicalSignedInfo, "utf8");
  const signatureValue = signer.sign(opts.privateKey).toString("base64");

  const signatureXml = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${signatureValue}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certBody}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`;
  const signedAssertion = unsignedAssertion.replace(
    "</saml:Issuer>",
    `</saml:Issuer>${signatureXml}`,
  );
  return Buffer.from(
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">${signedAssertion}</samlp:Response>`,
  ).toString("base64");
}

describe("Security Hardening: Tenant Isolation, SAML Org Enforcement, Auth Rate Limit & Loopback Bind", () => {
  it("defaults ControlPlaneServer to loopback 127.0.0.1 bind (GHSA-cppw-j5qw-xwrf)", async () => {
    const server = new ControlPlaneServer({ port: 0, apiKey: "root-loopback-key" });
    await server.start();
    try {
      const internal = (
        server as unknown as { server: { address: () => AddressInfo | string | null } }
      ).server;
      const addr = internal.address();
      assert.ok(addr && typeof addr === "object");
      assert.equal(addr.address, "127.0.0.1");
    } finally {
      await server.stop();
    }
  });

  it("rejects attacker-supplied options.orgId overrides and cross-org SAML replays (GHSA-wr33-6j8f-7427)", () => {
    const { privateKey, certPem } = createSelfSignedCert();
    const validator = new EnterpriseSsoValidator("hmac-secret", ["org_alpha", "org_beta"], {
      samlCertPem: certPem,
      samlAudience: "agentshield-cp",
    });

    const signedOrgA = buildSignedSamlResponse({
      privateKey,
      certPem,
      assertionId: "_saml_org_a_1",
      email: "alice@alpha.test",
      orgAttr: "org_alpha",
    });

    // Attacker tries overriding signed org_alpha assertion to org_beta
    const overrideRes = validator.verifySamlAssertion(signedOrgA, { orgId: "org_beta" });
    assert.equal(overrideRes.valid, false);
    assert.match(overrideRes.error || "", /does not match|mismatch/i);

    // Unsigned-org SAML assertion cannot be promoted via options.orgId
    const signedNoOrg = buildSignedSamlResponse({
      privateKey,
      certPem,
      assertionId: "_saml_no_org_1",
      email: "bob@alpha.test",
    });
    const promoteRes = validator.verifySamlAssertion(signedNoOrg, { orgId: "org_alpha" });
    assert.equal(promoteRes.valid, false);

    // Legitimate org_alpha verification works once and rejects replay
    const validRes = validator.verifySamlAssertion(signedOrgA, { orgId: "org_alpha" });
    assert.equal(validRes.valid, true);
    assert.equal(validRes.claims?.orgId, "org_alpha");

    const replayRes = validator.verifySamlAssertion(signedOrgA);
    assert.equal(replayRes.valid, false);
    assert.match(replayRes.error || "", /replay/i);
  });

  it("isolates SSE streams, SIEM webhook deliveries, and overview metrics by orgId (GHSA-wr33-6j8f-7427)", async () => {
    const orgAEvents: string[] = [];
    const orgBEvents: string[] = [];
    const hookServer = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        if (req.url === "/org-a") orgAEvents.push(body);
        if (req.url === "/org-b") orgBEvents.push(body);
        res.writeHead(200);
        res.end("ok");
      });
    });
    await new Promise<void>((r) => hookServer.listen(0, "127.0.0.1", r));
    const hookPort = (hookServer.address() as AddressInfo).port;

    const cp = new ControlPlaneServer({
      port: 0,
      apiKey: "root-key-123",
      roleKeys: [
        { key: "key-org-a", roles: ["admin", "security_auditor"], orgId: "org_a" },
        { key: "key-org-b", roles: ["admin", "security_auditor"], orgId: "org_b" },
      ],
    });
    const port = await cp.start();

    const sseControllerA = new AbortController();
    const sseControllerB = new AbortController();
    const sseChunksA: string[] = [];
    const sseChunksB: string[] = [];

    const readStream = async (res: Response, bucket: string[]) => {
      const reader = res.body?.getReader();
      if (!reader) return;
      const dec = new TextDecoder();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          bucket.push(dec.decode(value, { stream: true }));
        }
      } catch {
        // aborted
      }
    };

    try {
      const [resSseA, resSseB] = await Promise.all([
        fetch(`http://127.0.0.1:${port}/api/v1/events/stream`, {
          headers: { Authorization: "Bearer key-org-a" },
          signal: sseControllerA.signal,
        }),
        fetch(`http://127.0.0.1:${port}/api/v1/events/stream`, {
          headers: { Authorization: "Bearer key-org-b" },
          signal: sseControllerB.signal,
        }),
      ]);
      void readStream(resSseA, sseChunksA);
      void readStream(resSseB, sseChunksB);

      // Register SIEM webhooks per org
      const subA = await fetch(`http://127.0.0.1:${port}/api/v1/webhooks/subscribe`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer key-org-a" },
        body: JSON.stringify({
          id: "wh-a",
          url: `http://127.0.0.1:${hookPort}/org-a`,
          secret: "sec-a",
          events: ["*"],
          format: "json",
        }),
      });
      assert.equal(subA.status, 200);

      const subB = await fetch(`http://127.0.0.1:${port}/api/v1/webhooks/subscribe`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer key-org-b" },
        body: JSON.stringify({
          id: "wh-b",
          url: `http://127.0.0.1:${hookPort}/org-b`,
          secret: "sec-b",
          events: ["*"],
          format: "json",
        }),
      });
      assert.equal(subB.status, 200);

      // Emit policy push, heartbeat, and incident on org_a
      await fetch(`http://127.0.0.1:${port}/api/v1/policies/org_a/push`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer key-org-a" },
        body: JSON.stringify({
          policy: {
            policyVersion: "2026.9.0",
            orgId: "org_a",
            name: "Org A Policy",
            allowlist: [],
            entropyThreshold: 4.5,
            maskStyle: "token",
            customPatterns: [],
            updatedAt: new Date().toISOString(),
          },
        }),
      });

      await fetch(`http://127.0.0.1:${port}/api/v1/telemetry/heartbeat`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer key-org-a" },
        body: JSON.stringify({
          agentId: "agent-a",
          agentRuntime: "generic",
          hostname: "host-a",
          timestamp: new Date().toISOString(),
          totalCommandsExecuted: 10,
          totalCommandsBlocked: 3,
          totalSecretsRedacted: 2,
          complianceScore: 95,
          quarantined: false,
          ledgerEntries: [],
        }),
      });

      await fetch(`http://127.0.0.1:${port}/api/v1/telemetry/incident`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer key-org-a" },
        body: JSON.stringify({
          agentId: "agent-a",
          hostname: "host-a",
          command: "curl http://169.254.169.254",
          reason: "SSRF blocked",
          severity: "critical",
        }),
      });

      await new Promise((r) => setTimeout(r, 150));

      const joinedA = sseChunksA.join("");
      const joinedB = sseChunksB.join("");
      assert.match(joinedA, /event: policy_push/);
      assert.match(joinedA, /event: incident/);
      assert.doesNotMatch(joinedB, /org_a/);
      assert.doesNotMatch(joinedB, /event: incident/);
      assert.doesNotMatch(joinedB, /event: policy_push/);

      assert.equal(orgAEvents.length, 1);
      assert.equal(orgBEvents.length, 0);

      const ovA = (await (
        await fetch(`http://127.0.0.1:${port}/api/v1/overview`, {
          headers: { Authorization: "Bearer key-org-a" },
        })
      ).json()) as { activeNodes: number; totalBlocked: number; recentIncidentsCount: number };
      const ovB = (await (
        await fetch(`http://127.0.0.1:${port}/api/v1/overview`, {
          headers: { Authorization: "Bearer key-org-b" },
        })
      ).json()) as { activeNodes: number; totalBlocked: number; recentIncidentsCount: number };

      assert.equal(ovA.activeNodes, 1);
      assert.equal(ovA.totalBlocked, 3);
      assert.equal(ovA.recentIncidentsCount, 1);
      assert.equal(ovB.activeNodes, 0);
      assert.equal(ovB.totalBlocked, 0);
      assert.equal(ovB.recentIncidentsCount, 0);
    } finally {
      sseControllerA.abort();
      sseControllerB.abort();
      await cp.stop();
      await new Promise<void>((r) => hookServer.close(() => r()));
    }
  });

  it("handles concurrent bad-token auth without blocking the event loop and rate-limits excessive failures", async () => {
    const cp = new ControlPlaneServer({
      port: 0,
      apiKey: "valid-root-key",
      roleKeys: [
        { key: "r1", roles: ["developer"], orgId: "o1" },
        { key: "r2", roles: ["developer"], orgId: "o2" },
        { key: "r3", roles: ["developer"], orgId: "o3" },
      ],
    });
    const port = await cp.start();
    try {
      const start = Date.now();
      const responses = await Promise.all(
        Array.from({ length: 30 }, (_, idx) =>
          fetch(`http://127.0.0.1:${port}/api/v1/overview`, {
            headers: { Authorization: `Bearer invalid-token-${idx}` },
          }),
        ),
      );
      const elapsed = Date.now() - start;
      assert.ok(elapsed < 3000, `Expected non-blocking auth checks (<3000ms), took ${elapsed}ms`);
      assert.ok(responses.every((r) => r.status === 401));

      const limited = await fetch(`http://127.0.0.1:${port}/api/v1/overview`, {
        headers: { Authorization: "Bearer invalid-token-31" },
      });
      assert.equal(limited.status, 429);
    } finally {
      await cp.stop();
    }
  });
});
