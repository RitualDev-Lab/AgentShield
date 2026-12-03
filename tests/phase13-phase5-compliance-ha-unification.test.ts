import assert from "node:assert";
import http from "node:http";
import net from "node:net";
import { describe, it } from "node:test";
import { SecretControlAssessmentEngine } from "../src/compliance.js";
import { DevPulseUnifiedExporter } from "../src/devpulse-exporter.js";
import { EnterpriseComplianceBundleGenerator } from "../src/enterprise-bundle.js";
import type { AuditLedgerEntry } from "../src/ledger.js";
import { ResilientHttpClient } from "../src/resilient-http.js";

function verifyPdfXrefOffsets(pdfText: string): { objCount: number; xrefOffset: number } {
  const startxrefMatch = pdfText.match(/startxref\r?\n(\d+)\r?\n%%EOF/);
  assert.ok(startxrefMatch, "PDF must contain startxref and %%EOF");
  const xrefOffset = Number(startxrefMatch[1]);
  const buf = Buffer.from(pdfText, "utf8");
  assert.strictEqual(buf.subarray(xrefOffset, xrefOffset + 4).toString("utf8"), "xref");

  const xrefSection = pdfText.slice(xrefOffset);
  const entryLines = xrefSection.match(/^\d{10} 00000 n $/gm) || [];
  assert.ok(entryLines.length >= 5, "PDF must have at least 5 active xref entries");

  for (let i = 0; i < entryLines.length; i++) {
    const bytePos = Number(entryLines[i].slice(0, 10));
    const expectedHeader = `${i + 1} 0 obj`;
    const actualSlice = buf.subarray(bytePos, bytePos + expectedHeader.length).toString("utf8");
    assert.strictEqual(actualSlice, expectedHeader, `Object ${i + 1} offset mismatch`);
  }
  return { objCount: entryLines.length, xrefOffset };
}

describe("Phase 5 (AgentShield): GDPR/EU AI Act Packs, Dynamic PDF Xref, Date Filtering & HA Telemetry", () => {
  it("evaluates GDPR and EU AI Act controls from runtime posture, filters by date range, and generates valid PDF xref", () => {
    const oldEntry: AuditLedgerEntry = {
      sequence: 1,
      timestamp: "2026-01-01T00:00:00.000Z",
      actor: "agent-a",
      command: "echo old",
      verdict: "ALLOWED",
      reason: "ok",
      previousHash: "0",
      hash: "h1",
    };
    const inWindowEntry: AuditLedgerEntry = {
      sequence: 2,
      timestamp: "2026-06-15T12:00:00.000Z",
      actor: "agent-a",
      command: "echo safe",
      verdict: "ALLOWED",
      reason: "ok",
      previousHash: "h1",
      hash: "h2",
    };

    const disabledPosture = SecretControlAssessmentEngine.evaluate([], 0, ["eu_ai_act", "gdpr"], {
      kernelSandboxActive: false,
      ledgerVerified: false,
      auditEntryCount: 0,
      siemEnabled: false,
    });
    assert.strictEqual(disabledPosture.status, "FINDINGS_DETECTED");
    assert.ok(disabledPosture.score < 100);

    const bundle = EnterpriseComplianceBundleGenerator.generateBundle(
      [],
      [oldEntry, inWindowEntry],
      "strong-signing-key-32chars-minimum!",
      {
        organizationName: "RitualDev Enterprise",
        frameworks: ["soc2", "pci_dss", "hipaa", "iso27001", "gdpr", "eu_ai_act"],
        startDate: "2026-06-01T00:00:00.000Z",
        endDate: "2026-06-30T23:59:59.000Z",
        runtimePosture: {
          kernelSandboxActive: true,
          siemEnabled: true,
        },
      },
    );
    assert.strictEqual(bundle.cryptographicEvidence.totalVerifiedBlocks, 1);

    const pdf = EnterpriseComplianceBundleGenerator.toPdf(bundle);
    verifyPdfXrefOffsets(pdf);
  });

  it("supports HTTP CONNECT proxy, circuit breaker, multi-region failover, and unified DevPulse telemetry", async () => {
    const received: unknown[] = [];
    const targetServer = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        received.push(JSON.parse(body));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
    const targetPort = (targetServer.address() as net.AddressInfo).port;

    let connectCount = 0;
    const proxyServer = http.createServer();
    proxyServer.on("connect", (req, clientSock, head) => {
      connectCount++;
      const [host, portStr] = (req.url || "").split(":");
      const upstream = net.connect(Number(portStr) || 80, host, () => {
        clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        upstream.pipe(clientSock);
        clientSock.pipe(upstream);
      });
      upstream.on("error", () => clientSock.destroy());
    });
    await new Promise<void>((resolve) => proxyServer.listen(0, "127.0.0.1", resolve));
    const proxyPort = (proxyServer.address() as net.AddressInfo).port;

    try {
      const exporter = new DevPulseUnifiedExporter({
        endpoints: [
          "http://127.0.0.1:1/api/v1/ingest/unified",
          `http://127.0.0.1:${targetPort}/api/v1/ingest/unified`,
        ],
        apiKey: "dp-key",
      });
      const res = await exporter.publish({
        source: "agentshield",
        eventType: "egress_redaction",
        severity: "high",
        action: "REDACTED",
        projectId: "proj-1",
      });
      assert.strictEqual(res.delivered, true);
      assert.strictEqual(received.length, 1);

      const client = new ResilientHttpClient({
        proxyUrl: `http://127.0.0.1:${proxyPort}`,
        failureThreshold: 1,
        maxRetries: 1,
      });
      const pRes = await client.request([`http://127.0.0.1:${targetPort}/api/v1/ingest/unified`], {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ events: [{ proxied: true }] }),
      });
      assert.strictEqual(pRes.statusCode, 200);
      assert.strictEqual(connectCount, 1);

      await assert.rejects(() =>
        client.request(["http://127.0.0.1:1/x"], { method: "POST", body: "{}" }),
      );
      assert.strictEqual(client.breaker.isOpen("http://127.0.0.1:1/x"), true);
    } finally {
      proxyServer.closeAllConnections?.();
      await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
      targetServer.closeAllConnections?.();
      await new Promise<void>((resolve) => targetServer.close(() => resolve()));
    }
  });
});
