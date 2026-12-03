import assert from "node:assert/strict";
import { type KeyObject, createHash, createSign, generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { ControlPlaneServer } from "../src/control-plane-server.js";
import { AgentShieldDaemon } from "../src/daemon.js";
import { EnterpriseSsoValidator, normalizeSsoRoles } from "../src/enterprise-sso.js";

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

function createSelfSignedX509Cert(): { privateKey: KeyObject; certPem: string } {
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
          derTlv(0x0c, Buffer.from("idp.agentshield.test")),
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
  const validity = derTlv(
    0x30,
    Buffer.concat([derTlv(0x17, fmtUtc(now)), derTlv(0x17, fmtUtc(exp))]),
  );
  const tbs = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0xa0, derTlv(0x02, Buffer.from([2]))),
      derTlv(0x02, Buffer.from([1])),
      sha256RsaAlgId,
      dn,
      validity,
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

function sendIpcSequence(
  socketPath: string,
  commands: Array<Record<string, unknown>>,
): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolve, reject) => {
    const client = net.createConnection(socketPath);
    const responses: Array<Record<string, unknown>> = [];
    let buf = "";
    const timer = setTimeout(() => {
      client.destroy();
      reject(new Error("Daemon IPC test timeout"));
    }, 3000);

    client.on("connect", () => {
      for (const cmd of commands) {
        client.write(`${JSON.stringify(cmd)}\n`);
      }
    });

    client.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl = buf.indexOf("\n");
      while (nl !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (line) responses.push(JSON.parse(line) as Record<string, unknown>);
        nl = buf.indexOf("\n");
      }
      if (responses.length >= commands.length) {
        clearTimeout(timer);
        client.destroy();
        resolve(responses);
      }
    });

    client.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

describe("Phase 3 (AgentShield): OIDC JWKS, SAML 2.0, Replay Protection & RBAC Enforcement", () => {
  it("verifies RS256 OIDC JWTs via remote JWKS endpoint, enforces jti replay cache, and scopes session tokens", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
    jwk.kid = "kid-rsa-2026";
    jwk.use = "sig";
    jwk.alg = "RS256";

    const jwksServer = createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((res) => jwksServer.listen(0, "127.0.0.1", res));
    const jwksPort = (jwksServer.address() as net.AddressInfo).port;

    try {
      const validator = new EnterpriseSsoValidator("session-hmac-secret-2026", ["org_alpha"], {
        jwksUri: `http://127.0.0.1:${jwksPort}/.well-known/jwks.json`,
        expectedIssuer: "https://idp.alpha.test",
        expectedAudience: "agentshield-cp",
      });

      const now = Math.floor(Date.now() / 1000);
      const header = Buffer.from(
        JSON.stringify({ alg: "RS256", typ: "JWT", kid: "kid-rsa-2026" }),
      ).toString("base64url");
      const payload = Buffer.from(
        JSON.stringify({
          sub: "usr_oidc_1",
          email: "secops@alpha.test",
          name: "SecOps Lead",
          orgId: "org_alpha",
          groups: ["secops"],
          iss: "https://idp.alpha.test",
          aud: "agentshield-cp",
          iat: now,
          exp: now + 600,
          jti: "jti-unique-001",
        }),
      ).toString("base64url");
      const signer = createSign("RSA-SHA256");
      signer.update(`${header}.${payload}`);
      const sig = signer.sign(privateKey).toString("base64url");
      const idToken = `${header}.${payload}.${sig}`;

      const first = await validator.verifyTokenAsync(idToken);
      assert.equal(first.valid, true);
      assert.deepEqual(first.claims?.roles, ["security_auditor"]);
      assert.equal(first.claims?.tenantId, "org_alpha");

      // Replaying same jti must be rejected
      const replay = await validator.verifyTokenAsync(idToken);
      assert.equal(replay.valid, false);
      assert.match(replay.error || "", /replay/i);

      // Tenant-scoped session token round-trip
      assert.ok(first.claims);
      const sessionTok = validator.issueSessionToken(first.claims);
      assert.equal(validator.verifySessionToken(sessionTok, "org_alpha").valid, true);
      assert.equal(validator.verifySessionToken(sessionTok, "org_beta").valid, false);
    } finally {
      await new Promise<void>((res) => jwksServer.close(() => res()));
    }
  });

  it("verifies SAML 2.0 XMLDSig assertions and blocks assertion replay", () => {
    const { privateKey, certPem } = createSelfSignedX509Cert();
    const validator = new EnterpriseSsoValidator("session-hmac-secret", ["org_saml"], {
      samlCertPem: certPem,
      samlAudience: "agentshield-sp",
      roleMapping: { "platform-admins": "admin" },
    });

    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 300_000).toISOString();
    const assertionXml = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_saml_id_777" IssueInstant="${nowIso}" Version="2.0"><saml:Issuer>idp.agentshield.test</saml:Issuer><saml:Subject><saml:NameID>dana@saml.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nowIso}" NotOnOrAfter="${expIso}"><saml:AudienceRestriction><saml:Audience>agentshield-sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="orgId"><saml:AttributeValue>org_saml</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups"><saml:AttributeValue>platform-admins</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
    const digestB64 = createHash("sha256").update(assertionXml, "utf8").digest("base64");
    const signedInfo = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_saml_id_777"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${digestB64}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
    const signer = createSign("RSA-SHA256");
    signer.update(signedInfo);
    const sigB64 = signer.sign(privateKey).toString("base64");
    const responseXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${assertionXml}</samlp:Response>`;
    const samlB64 = Buffer.from(responseXml, "utf8").toString("base64");

    const okRes = validator.verifySamlAssertion(samlB64);
    assert.equal(okRes.valid, true);
    assert.equal(okRes.claims?.email, "dana@saml.test");
    assert.deepEqual(okRes.claims?.roles, ["admin"]);
    assert.equal(okRes.claims?.orgId, "org_saml");

    const replayRes = validator.verifySamlAssertion(samlB64);
    assert.equal(replayRes.valid, false);
    assert.match(replayRes.error || "", /replay/i);
    assert.deepEqual(normalizeSsoRoles(["auditor"]), ["security_auditor"]);
  });

  it("enforces admin, security_auditor, and developer RBAC on ControlPlaneServer endpoints", async () => {
    const server = new ControlPlaneServer({
      port: 0,
      apiKey: "root-admin-key",
      ssoSigningSecret: "cp-sso-secret-2026",
      allowedOrgIds: ["org_acme"],
    });
    const port = await server.start();

    try {
      const devToken = server.ssoValidator.issueSessionToken({
        sub: "u_dev",
        email: "dev@acme.test",
        name: "Dev",
        orgId: "org_acme",
        roles: ["developer"],
        provider: "oidc",
      });
      const auditorToken = server.ssoValidator.issueSessionToken({
        sub: "u_aud",
        email: "aud@acme.test",
        name: "Auditor",
        orgId: "org_acme",
        roles: ["security_auditor"],
        provider: "oidc",
      });
      const adminToken = server.ssoValidator.issueSessionToken({
        sub: "u_adm",
        email: "adm@acme.test",
        name: "Admin",
        orgId: "org_acme",
        roles: ["admin"],
        provider: "oidc",
      });

      // developer can read org policy and post incident telemetry, but cannot mutate policies or read incidents/audit
      const devGetPolicy = await fetch(`http://127.0.0.1:${port}/api/v1/policies/org_acme`, {
        headers: { Authorization: `Bearer ${devToken}` },
      });
      assert.equal(devGetPolicy.status, 200);

      const devPostIncident = await fetch(`http://127.0.0.1:${port}/api/v1/telemetry/incident`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${devToken}` },
        body: JSON.stringify({ orgId: "org_acme", agentId: "a1", severity: "high" }),
      });
      assert.equal(devPostIncident.status, 200);

      const devPutPolicy = await fetch(`http://127.0.0.1:${port}/api/v1/policies/org_acme`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${devToken}` },
        body: JSON.stringify({ policyVersion: "2.0.0", name: "Bypass" }),
      });
      assert.equal(devPutPolicy.status, 403);

      const devReadIncidents = await fetch(`http://127.0.0.1:${port}/api/v1/incidents`, {
        headers: { Authorization: `Bearer ${devToken}` },
      });
      assert.equal(devReadIncidents.status, 403);

      // security_auditor can read incidents and overview, cannot subscribe webhooks or write policies
      const audReadIncidents = await fetch(`http://127.0.0.1:${port}/api/v1/incidents`, {
        headers: { Authorization: `Bearer ${auditorToken}` },
      });
      assert.equal(audReadIncidents.status, 200);

      const audWebhook = await fetch(`http://127.0.0.1:${port}/api/v1/webhooks/subscribe`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${auditorToken}` },
        body: JSON.stringify({ id: "w1", url: "https://siem.acme.test/hook", secret: "s1" }),
      });
      assert.equal(audWebhook.status, 403);

      // admin can update policy for own org, but blocked from foreign org
      const admPutOwn = await fetch(`http://127.0.0.1:${port}/api/v1/policies/org_acme`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ policyVersion: "2026.9.0", name: "Hardened", allowlist: [] }),
      });
      assert.equal(admPutOwn.status, 200);

      const admGetForeign = await fetch(`http://127.0.0.1:${port}/api/v1/policies/org_other`, {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      assert.equal(admGetForeign.status, 403);
    } finally {
      await server.stop();
    }
  });

  it("enforces admin/security_auditor/developer RBAC roles over AgentShieldDaemon IPC", async () => {
    const id = `${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    const socketPath =
      process.platform === "win32"
        ? `\\\\.\\pipe\\agentshield-rbac-${id}`
        : path.join(os.tmpdir(), `agentshield-rbac-${id}.sock`);

    const daemon = new AgentShieldDaemon({
      socketPath,
      authSecret: "daemon-root-secret-0123456789",
    });
    await daemon.start();

    try {
      const devToken = daemon.issueScopedToken("developer", "org_acme");
      const auditorToken = daemon.issueScopedToken("security_auditor", "org_acme");
      const adminToken = daemon.issueScopedToken("admin", "org_acme");

      const devRes = await sendIpcSequence(socketPath, [
        { id: "1", action: "AUTH", token: devToken },
        { id: "2", action: "STREAM_OTEL", metricName: "m.test", value: 1 },
        { id: "3", action: "GET_METRICS" },
        { id: "4", action: "POLICY_SET", policy: { strict: false } },
      ]);
      assert.equal(devRes[0].ok, true);
      assert.equal(devRes[0].role, "developer");
      assert.equal(devRes[1].ok, true);
      assert.equal(devRes[2].ok, false);
      assert.equal(devRes[2].code, "EACCES");
      assert.equal(devRes[3].ok, false);
      assert.equal(devRes[3].code, "EACCES");

      const audRes = await sendIpcSequence(socketPath, [
        { id: "1", action: "AUTH", token: auditorToken },
        { id: "2", action: "GET_METRICS" },
        { id: "3", action: "POLICY_SET", policy: { strict: false } },
      ]);
      assert.equal(audRes[0].ok, true);
      assert.equal(audRes[1].ok, true);
      assert.equal(audRes[2].ok, false);
      assert.equal(audRes[2].code, "EACCES");

      const admRes = await sendIpcSequence(socketPath, [
        { id: "1", action: "AUTH", token: adminToken },
        { id: "2", action: "POLICY_SET", policy: { strict: true } },
      ]);
      assert.equal(admRes[0].ok, true);
      assert.equal(admRes[1].ok, true);
    } finally {
      await daemon.stop();
    }
  });
});
