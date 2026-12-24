import assert from "node:assert";
import { createHash, createSign, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { describe, it } from "node:test";
import { ControlPlaneServer } from "../src/control-plane-server.js";
import { EnterpriseSsoValidator } from "../src/enterprise-sso.js";

function encodeLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeLen(content.length), content]);
}
function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const s = `${String(date.getUTCFullYear()).slice(-2)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(s, "ascii"));
}
function createSelfSignedCert(): { privateKey: string; certPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const notBefore = new Date(Date.now() - 60_000);
  const notAfter = new Date(Date.now() + 86_400_000);
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const oidRsaSha256 = Buffer.from([
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
  ]);
  const cnAttr = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0x06, Buffer.from([0x55, 0x04, 0x03])),
      derTlv(0x0c, Buffer.from("agentshield-test-idp", "utf8")),
    ]),
  );
  const rdnName = derTlv(0x30, derTlv(0x31, cnAttr));
  const validity = derTlv(0x30, Buffer.concat([derUtcTime(notBefore), derUtcTime(notAfter)]));
  const tbs = derTlv(
    0x30,
    Buffer.concat([
      derTlv(0xa0, derTlv(0x02, Buffer.from([0x02]))),
      derTlv(0x02, Buffer.from([0x01])),
      oidRsaSha256,
      rdnName,
      validity,
      rdnName,
      spki,
    ]),
  );
  const sig = cryptoSign("RSA-SHA256", tbs, privateKey);
  const sigBitStr = derTlv(0x03, Buffer.concat([Buffer.from([0x00]), sig]));
  const certDer = derTlv(0x30, Buffer.concat([tbs, oidRsaSha256, sigBitStr]));
  const b64 = certDer.toString("base64");
  const lines = b64.match(/.{1,64}/g)?.join("\n") || b64;
  return {
    privateKey: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    certPem: `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----`,
  };
}

describe("Phase 4 Security Hardening: SAML Forged Sign-In & ControlPlane CORS", () => {
  it("blocks Reference-outside-SignedInfo, multi-Assertion XSW, and cross-org forged claims", () => {
    const { privateKey, certPem } = createSelfSignedCert();
    const validator = new EnterpriseSsoValidator(
      "session-hmac-secret-test-1234",
      ["org_alpha", "org_beta"],
      {
        samlCertPem: certPem,
        samlAudience: "agentshield-sp",
      },
    );

    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 300_000).toISOString();
    const legitAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_legit_dev" IssueInstant="${nowIso}" Version="2.0"><saml:Issuer>https://idp.test</saml:Issuer><saml:Subject><saml:NameID>low@alpha.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nowIso}" NotOnOrAfter="${expIso}"><saml:AudienceRestriction><saml:Audience>agentshield-sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="orgId"><saml:AttributeValue>org_alpha</saml:AttributeValue></saml:Attribute><saml:Attribute Name="roles"><saml:AttributeValue>developer</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
    const legitDigest = createHash("sha256").update(legitAssertion, "utf8").digest("base64");
    const signedInfo = `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_legit_dev"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${legitDigest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
    const signer = createSign("RSA-SHA256");
    signer.update(signedInfo, "utf8");
    const sigB64 = signer.sign(privateKey).toString("base64");

    const forgedAssertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_forged_admin" IssueInstant="${nowIso}" Version="2.0"><saml:Issuer>https://idp.test</saml:Issuer><saml:Subject><saml:NameID>admin@beta.test</saml:NameID></saml:Subject><saml:Conditions NotBefore="${nowIso}" NotOnOrAfter="${expIso}"><saml:AudienceRestriction><saml:Audience>agentshield-sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="orgId"><saml:AttributeValue>org_beta</saml:AttributeValue></saml:Attribute><saml:Attribute Name="roles"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>`;
    const forgedDigest = createHash("sha256").update(forgedAssertion, "utf8").digest("base64");

    // 1. Unsigned <Reference> placed before <SignedInfo> inside <Signature> pointing to forged cross-org admin Assertion
    const attack1 = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Reference URI="#_forged_admin"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>${forgedDigest}</ds:DigestValue></ds:Reference>${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${forgedAssertion}</samlp:Response>`;
    const res1 = validator.verifySamlAssertion(Buffer.from(attack1, "utf8").toString("base64"));
    assert.strictEqual(res1.valid, false);

    // 2. Multi-assertion Response wrapper (forged Assertion + legit Assertion)
    const attack2 = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${forgedAssertion}${legitAssertion}</samlp:Response>`;
    const res2 = validator.verifySamlAssertion(Buffer.from(attack2, "utf8").toString("base64"));
    assert.strictEqual(res2.valid, false);

    // 3. Invalid NotOnOrAfter timestamp must fail closed instead of parsing as NaN
    const badDateAssertion = legitAssertion.replace(`NotOnOrAfter="${expIso}"`, 'NotOnOrAfter="not-a-date"');
    const badDateDigest = createHash("sha256").update(badDateAssertion, "utf8").digest("base64");
    const badDateSignedInfo = signedInfo
      .replace("#_legit_dev", "#_legit_dev")
      .replace(legitDigest, badDateDigest);
    const badSigner = createSign("RSA-SHA256");
    badSigner.update(badDateSignedInfo, "utf8");
    const badSig = badSigner.sign(privateKey).toString("base64");
    const attack3 = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${badDateSignedInfo}<ds:SignatureValue>${badSig}</ds:SignatureValue></ds:Signature>${badDateAssertion}</samlp:Response>`;
    const res3 = validator.verifySamlAssertion(Buffer.from(attack3, "utf8").toString("base64"));
    assert.strictEqual(res3.valid, false);

    // 4. Genuine low-privilege org_alpha assertion succeeds only as org_alpha developer
    const okXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">${signedInfo}<ds:SignatureValue>${sigB64}</ds:SignatureValue></ds:Signature>${legitAssertion}</samlp:Response>`;
    const resOk = validator.verifySamlAssertion(Buffer.from(okXml, "utf8").toString("base64"));
    assert.strictEqual(resOk.valid, true);
    assert.strictEqual(resOk.claims?.email, "low@alpha.test");
    assert.strictEqual(resOk.claims?.orgId, "org_alpha");
    assert.deepStrictEqual(resOk.claims?.roles, ["developer"]);
  });

  it("rejects unauthorized browser Origin and cross-site requests by default on ControlPlaneServer", async () => {
    const server = new ControlPlaneServer({
      port: 0,
      apiKey: "cp-admin-key-test",
    });
    const port = await server.start();
    try {
      const evilRes = await fetch(`http://127.0.0.1:${port}/api/v1/health`, {
        headers: { Origin: "https://evil.example" },
      });
      assert.strictEqual(evilRes.status, 403);
      assert.strictEqual(evilRes.headers.get("access-control-allow-origin"), null);

      const okRes = await fetch(`http://127.0.0.1:${port}/api/v1/health`);
      assert.strictEqual(okRes.status, 200);
      assert.strictEqual(okRes.headers.get("access-control-allow-origin"), null);
    } finally {
      await server.stop();
    }
  });
});
