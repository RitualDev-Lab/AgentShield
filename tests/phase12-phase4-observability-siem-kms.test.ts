import assert from "node:assert";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { afterEach, describe, it } from "node:test";
import { ControlPlaneServer } from "../src/control-plane-server.js";
import { KmsKeyBrokerProvider, VaultKeyBrokerProvider } from "../src/distributed-key-broker.js";
import { AgentShieldEngine } from "../src/engine.js";
import { AgentStdioInterceptor, createRedactingStream } from "../src/interceptor.js";
import { TamperEvidentLedger, resolveDefaultLedgerPath } from "../src/ledger.js";
import { createAgentShieldMcpServer } from "../src/mcp-server.js";
import { InstitutionalSiemStreamer } from "../src/siem-streamer.js";
import { VaultInjector } from "../src/vault.js";

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("Phase 4: Observability, SIEM Streaming, KMS Envelope & OS Sandbox Dispatch", () => {
  it("streams OTLP/S3-WORM/Syslog events over HTTP/TCP and spills to WAL with retry recovery", async () => {
    const requests: Array<{ headers: http.IncomingHttpHeaders; body: string; method?: string }> =
      [];
    let failCount = 1;
    const server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk;
      });
      req.on("end", () => {
        if (failCount > 0) {
          failCount--;
          res.writeHead(503).end("unavailable");
          return;
        }
        requests.push({ headers: req.headers, body, method: req.method });
        res.writeHead(200).end("ok");
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as net.AddressInfo;

    const dir = makeTempDir("agentshield-wal-");
    const walPath = join(dir, "siem.wal");

    const streamer = new InstitutionalSiemStreamer({
      destination: "s3_worm",
      endpointUrl: `http://127.0.0.1:${addr.port}/audit/event.json`,
      authToken: "worm-token",
      walPath,
      maxRetries: 2,
      retryDelayMs: 5,
      wormRetentionDays: 30,
      flushIntervalMs: 0,
    });
    streamer.enqueueEvent({
      timestamp: new Date().toISOString(),
      source: "AgentShield",
      version: "0.2.2",
      severity: "high",
      category: "CREDENTIAL_LEAK",
      actor: "agent-1",
      action: "REDACTED",
      targetCommand: "env",
      details: "Redacted token",
    });

    const report = await streamer.flush();
    assert.strictEqual(report.status, "connected");
    assert.strictEqual(report.eventsSent, 1);
    assert.strictEqual(report.retries, 1);
    assert.strictEqual(requests.length, 1);
    assert.strictEqual(requests[0].method, "PUT");
    assert.strictEqual(requests[0].headers["x-amz-object-lock-mode"], "COMPLIANCE");
    assert.ok(requests[0].headers["x-amz-object-lock-retain-until-date"]);

    // Now simulate total failure -> WAL spillover -> recovery
    server.close();
    const downPort = addr.port;
    const spillStreamer = new InstitutionalSiemStreamer({
      destination: "otlp",
      endpointUrl: `http://127.0.0.1:${downPort}/v1/logs`,
      walPath,
      maxRetries: 1,
      retryDelayMs: 1,
      flushIntervalMs: 0,
    });
    spillStreamer.enqueueEvent({
      timestamp: new Date().toISOString(),
      source: "AgentShield",
      version: "0.2.2",
      severity: "critical",
      category: "RCE_BLOCK",
      actor: "agent-2",
      action: "BLOCKED",
      targetCommand: "rm -rf /",
      details: "Blocked",
    });
    const offline = await spillStreamer.flush();
    assert.strictEqual(offline.status, "buffered_offline");
    assert.strictEqual(offline.walSpillCount, 1);

    // Test RFC 5424 TCP syslog dispatch
    const syslogLines: string[] = [];
    const tcpServer = net.createServer((socket) => {
      socket.on("data", (d) => syslogLines.push(d.toString("utf8")));
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, "127.0.0.1", resolve));
    const tcpAddr = tcpServer.address() as net.AddressInfo;

    const syslogStreamer = new InstitutionalSiemStreamer({
      destination: "syslog_mtls",
      syslogHost: "127.0.0.1",
      syslogPort: tcpAddr.port,
      syslogTls: false,
      walPath,
      flushIntervalMs: 0,
    });
    const recovered = await syslogStreamer.flush();
    assert.strictEqual(recovered.status, "connected");
    assert.strictEqual(recovered.eventsSent, 1);
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(syslogLines.join("").includes("AgentShield"));
    tcpServer.close();
  });

  it("unifies default ledger path resolution and verifies Vault/AWS/GCP KMS envelope encryption", async () => {
    const dir = makeTempDir("agentshield-ledger-");
    const customLedger = join(dir, "audit.ledger");
    process.env.AGENTSHIELD_LEDGER_PATH = customLedger;
    try {
      assert.strictEqual(resolveDefaultLedgerPath(dir), customLedger);
      const ledger = new TamperEvidentLedger(customLedger, "test-hmac-secret-32chars-minimum!", {
        legacyHmacOnly: true,
        keystore: { preferredBackend: "memory" },
      });
      ledger.record("echo hi", "ALLOWED", "safe", "tester");
      const verify = ledger.verifyChain();
      assert.strictEqual(verify.isValid, true);
      assert.strictEqual(verify.totalEntries, 1);
    } finally {
      process.env.AGENTSHIELD_LEDGER_PATH = undefined;
    }

    // Mock HTTP KMS + Vault Transit endpoint
    const server = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => {
        raw += c;
      });
      req.on("end", () => {
        const body = raw ? (JSON.parse(raw) as Record<string, string>) : {};
        if (req.url?.includes("/v1/transit/encrypt/")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: { ciphertext: `vault:v1:${body.plaintext}` } }));
          return;
        }
        if (req.url?.includes("/v1/transit/decrypt/")) {
          const plaintext = String(body.ciphertext || "").replace(/^vault:v1:/, "");
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: { plaintext } }));
          return;
        }
        if (req.headers["x-amz-target"] === "TrentService.Encrypt") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ CiphertextBlob: `kms:${body.Plaintext}` }));
          return;
        }
        if (req.headers["x-amz-target"] === "TrentService.Decrypt") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({ Plaintext: String(body.CiphertextBlob || "").replace(/^kms:/, "") }),
          );
          return;
        }
        if (req.url?.includes("/v1/secret/data/agentshield/surrogates/")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ data: { data: body.data } }));
          return;
        }
        res.writeHead(404).end();
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as net.AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const env = await VaultInjector.encryptWithKmsEnvelope(
        "super-secret-api-key",
        { provider: "vault", endpoint: baseUrl, keyId: "agentshield", authToken: "root" },
        "tenant-1",
      );
      const plain = await VaultInjector.decryptWithKmsEnvelope(env, {
        provider: "vault",
        endpoint: baseUrl,
        keyId: "agentshield",
        authToken: "root",
      });
      assert.strictEqual(plain.toString("utf8"), "super-secret-api-key");

      const rotated = await VaultInjector.rotateKmsEnvelope(
        env,
        { provider: "vault", endpoint: baseUrl, keyId: "agentshield", authToken: "root" },
        "v2",
      );
      assert.strictEqual(rotated.keyVersion, "v2");

      const kmsBroker = new KmsKeyBrokerProvider(
        "arn:aws:kms:local:key/1",
        undefined,
        baseUrl,
        "tok",
      );
      await kmsBroker.setSurrogate({
        originalKeyId: "OPENAI_API_KEY",
        surrogateToken: "sur_123",
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
      });
      const got = await kmsBroker.getSurrogate("OPENAI_API_KEY");
      assert.strictEqual(got?.surrogateToken, "sur_123");

      const vaultBroker = new VaultKeyBrokerProvider(baseUrl, "root");
      await vaultBroker.setSurrogate({
        originalKeyId: "GH_TOKEN",
        surrogateToken: "sur_gh",
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
      });
      assert.strictEqual((await vaultBroker.getSurrogate("GH_TOKEN"))?.surrogateToken, "sur_gh");
    } finally {
      server.close();
    }
  });

  it("exposes ControlPlaneServer /metrics, /healthz, dependency-aware /readyz, and OTLP traces", async () => {
    let healthy = true;
    const traces: unknown[] = [];
    const otlpSink = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        traces.push(JSON.parse(body));
        res.writeHead(200).end("ok");
      });
    });
    await new Promise<void>((resolve) => otlpSink.listen(0, "127.0.0.1", resolve));
    const otlpPort = (otlpSink.address() as net.AddressInfo).port;

    const cp = new ControlPlaneServer({
      port: 0,
      apiKey: "cp-test-key",
      otelTracesEndpoint: `http://127.0.0.1:${otlpPort}/v1/traces`,
      dependencyChecks: [{ name: "ledger-store", check: async () => healthy }],
    });
    const port = await cp.start();

    try {
      const hRes = await fetch(`http://127.0.0.1:${port}/healthz`, {
        headers: { "X-Request-Id": "req-custom-42" },
      });
      assert.strictEqual(hRes.status, 200);
      assert.strictEqual(hRes.headers.get("x-request-id"), "req-custom-42");
      assert.ok(hRes.headers.get("traceparent")?.startsWith("00-"));

      const rOk = await fetch(`http://127.0.0.1:${port}/readyz`);
      assert.strictEqual(rOk.status, 200);

      healthy = false;
      const rFail = await fetch(`http://127.0.0.1:${port}/readyz`);
      assert.strictEqual(rFail.status, 503);

      const mRes = await fetch(`http://127.0.0.1:${port}/metrics`);
      assert.strictEqual(mRes.status, 200);
      const prom = await mRes.text();
      assert.ok(prom.includes("agentshield_http_requests_total"));
      await new Promise((r) => setTimeout(r, 40));
      assert.ok(traces.length >= 1);
    } finally {
      await cp.stop();
      otlpSink.close();
    }
  });

  it("handles multiple secrets across RedactingStream chunks, sandbox backend dispatch, and live MCP ledger/doctor tools", async () => {
    const engine = new AgentShieldEngine();
    const stream = createRedactingStream(engine, "sec");
    const secretA = `${["sk", "live"].join("_")}_AlphaSecret123456789012345678`;
    const secretB = `${["ghp"].join("")}_BetaGitHubToken1234567890123456789012`;
    const source = Readable.from([`first=${secretA} `, `second=${secretB}\n`]);
    let output = "";
    await new Promise<void>((resolve, reject) => {
      source
        .pipe(stream)
        .on("data", (chunk: Buffer) => {
          output += chunk.toString("utf8");
        })
        .on("end", resolve)
        .on("error", reject);
    });
    assert.strictEqual(output.includes(secretA), false);
    assert.strictEqual(output.includes(secretB), false);

    const interceptor = new AgentStdioInterceptor(engine);
    const bwrapDry = await interceptor.execute("echo hello", {
      enableKernelSandbox: true,
      sandboxBackend: "bwrap",
      targetPlatform: "linux",
      dryRunCommand: true,
    });
    assert.strictEqual(bwrapDry.isBlocked, false);
    assert.strictEqual(bwrapDry.isolationMechanism, "linux_bubblewrap");
    assert.ok(bwrapDry.isolationNotice.includes("bwrap"));

    const appContainerDry = await interceptor.execute("echo hello", {
      enableKernelSandbox: true,
      sandboxBackend: "appcontainer",
      targetPlatform: "win32",
      appContainerSid: "S-1-15-2-999",
      dryRunCommand: true,
    });
    assert.strictEqual(appContainerDry.isBlocked, false);
    assert.strictEqual(appContainerDry.isolationMechanism, "windows_appcontainer");

    // Verify live MCP server registration and tool callbacks
    const mcpServer = createAgentShieldMcpServer() as unknown as {
      _registeredTools: Record<
        string,
        {
          handler: (args: Record<string, unknown>) => Promise<{ content: Array<{ text: string }> }>;
        }
      >;
    };
    const verifyRes = await mcpServer._registeredTools.agentshield_verify_ledger.handler({
      ledgerPath: join(makeTempDir("mcp-missing-"), "none.ledger"),
    });
    assert.strictEqual(JSON.parse(verifyRes.content[0].text).status, "EMPTY");

    const doctorRes = await mcpServer._registeredTools.agentshield_doctor.handler({
      dryRun: true,
    });
    const doctorJson = JSON.parse(doctorRes.content[0].text);
    assert.ok(doctorJson.platform);
    assert.ok(doctorJson.engineVersion);
  });
});
