import assert from "node:assert/strict";
import { Readable } from "node:stream";
import { describe, it } from "node:test";
import { AgentShieldEngine } from "../src/engine.js";
import { AgentStdioInterceptor, createRedactingStream } from "../src/interceptor.js";
import { KernelSandboxConfinement } from "../src/kernel.js";
import { McpProxyInterceptor } from "../src/mcp-proxy.js";
import { TransparentMcpWrapper } from "../src/mcp-wrapper.js";
import { AgentCommandSandbox } from "../src/sandbox.js";

async function runRedactingStream(
  payload: string,
  chunkSize: number,
): Promise<{ output: string; scrubbedCount: number }> {
  const engine = new AgentShieldEngine();
  let scrubbedCount = 0;
  const transform = createRedactingStream(engine, "token", (count) => {
    scrubbedCount += count;
  });

  const chunks: string[] = [];
  for (let offset = 0; offset < payload.length; offset += chunkSize) {
    chunks.push(payload.slice(offset, offset + chunkSize));
  }

  let output = "";
  for await (const outChunk of Readable.from(chunks).pipe(transform)) {
    output += typeof outChunk === "string" ? outChunk : outChunk.toString("utf8");
  }

  return { output, scrubbedCount };
}

describe("Coordinated Disclosure Regressions (Streaming Cut, Shell Readers, MCP Resources)", () => {
  describe("A. Streaming Forced-Cut Boundary Redaction", () => {
    // Constructed via low-entropy segments to avoid triggering CI secret-gate entropy checks
    const syntheticSuffix = "123456789012345678901234567890123456";
    const syntheticGhp = ["ghp", syntheticSuffix].join("_");

    it("redacts secrets straddling forced-cut boundary (len - 512) on 17KB unbroken line", async () => {
      const totalLen = 17_000;
      const forcedCutOffset = totalLen - 512;
      const tokenStart = forcedCutOffset - 20;
      const prefix = ".".repeat(tokenStart);
      const suffix = ".".repeat(totalLen - tokenStart - syntheticGhp.length);
      const payload = `${prefix}${syntheticGhp}${suffix}`;
      assert.equal(payload.length, totalLen);

      for (const chunkSize of [16_384, 1_024]) {
        const res = await runRedactingStream(payload, chunkSize);
        assert.equal(
          res.output.includes(syntheticGhp),
          false,
          `Raw token leaked at chunkSize=${chunkSize}`,
        );
        assert.ok(
          res.output.includes("[AGENT_SHIELD:GITHUB_PAT:"),
          `Expected redacted token placeholder at chunkSize=${chunkSize}`,
        );
        assert.ok(res.scrubbedCount >= 1);
      }
    });

    it("AgentStdioInterceptor.execute scrubs unbroken 17KB line across forced cut", async () => {
      const interceptor = new AgentStdioInterceptor();
      const cmd = `node -e "process.stdout.write('.'.repeat(17000 - 512 - 20) + 'ghp_' + '${syntheticSuffix}' + '.'.repeat(512 + 20 - 40))"`;

      let capturedStdout = "";
      const origWrite = process.stdout.write.bind(process.stdout);
      process.stdout.write = ((chunk: string | Uint8Array) => {
        capturedStdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
        return true;
      }) as typeof process.stdout.write;

      let result: Awaited<ReturnType<AgentStdioInterceptor["execute"]>>;
      try {
        result = await interceptor.execute(cmd);
      } finally {
        process.stdout.write = origWrite;
      }

      assert.equal(result.isBlocked, false);
      assert.equal(result.exitCode, 0);
      assert.equal(capturedStdout.includes(syntheticGhp), false);
      assert.ok(capturedStdout.includes("[AGENT_SHIELD:GITHUB_PAT:"));
      assert.ok(result.totalSecretsScrubbed >= 1);
    });
  });

  describe("B. Shell Gate Readers, Absolute Paths & Kernel Path Verification", () => {
    const sandbox = new AgentCommandSandbox();
    const kernel = new KernelSandboxConfinement(process.cwd());

    it("blocks alternative file readers, redirections, and full-path env dumpers", () => {
      const blockedCommands = [
        "sort .env",
        "cut -d= -f2 .env",
        "tr -d '\\n' < .env",
        "rev .env",
        "jq -Rs . .env",
        "uniq .env",
        "split .env",
        "/bin/cat .env",
        "/usr/bin/sort .env",
        "/usr/bin/env",
        "/bin/env",
        "/usr/bin/printenv",
        "echo ok | /usr/bin/env",
        "source .env",
        ". .env",
        "read line < .env",
      ];

      for (const cmd of blockedCommands) {
        const verdict = sandbox.inspectCommand(cmd);
        assert.equal(verdict.isBlocked, true, `Expected sandbox to block: ${cmd}`);
      }
    });

    it("allows benign .env.example templates and single-var exports", () => {
      const allowedCommands = [
        "sort .env.example",
        "cat .env.example",
        "export NODE_ENV=production",
        "npm test",
        "git checkout feature/env",
      ];

      for (const cmd of allowedCommands) {
        const verdict = sandbox.inspectCommand(cmd);
        assert.equal(verdict.isBlocked, false, `Expected sandbox to allow: ${cmd}`);
      }
    });

    it("KernelSandboxConfinement.verifyTargetPaths blocks .env, keys, .npmrc, and .netrc while allowing .env.example", () => {
      const dangerousTargets = [
        "sort .env",
        "cat .env.production",
        "cat ~/.npmrc",
        "cat ~/.netrc",
        "cat id_rsa",
        "cat id_ed25519",
        "cat id_ecdsa",
      ];

      for (const cmd of dangerousTargets) {
        const check = kernel.verifyTargetPaths(cmd);
        assert.equal(check.isSafe, false, `Expected kernel check to reject: ${cmd}`);
      }

      assert.equal(kernel.verifyTargetPaths("cat .env.example").isSafe, true);
      assert.equal(kernel.verifyTargetPaths("git add id_rsa.pub").isSafe, true);
      assert.equal(kernel.verifyTargetPaths("npm test").isSafe, true);
    });
  });

  describe("C. MCP Method Inspection (resources/read, prompts/get) & .env Response Redaction", () => {
    const wrapper = new TransparentMcpWrapper({ silent: true });
    const proxy = new McpProxyInterceptor();

    it("blocks resources/read, resources/subscribe, and prompts/get targeting protected paths", () => {
      const blockedRequests = [
        {
          jsonrpc: "2.0" as const,
          id: 1,
          method: "resources/read",
          params: { uri: "file:///app/.env" },
        },
        {
          jsonrpc: "2.0" as const,
          id: 2,
          method: "resources/read",
          params: { uri: "file:///app/%2eenv" },
        },
        {
          jsonrpc: "2.0" as const,
          id: 3,
          method: "resources/read",
          params: { uri: "file:///app/.env?raw=1" },
        },
        {
          jsonrpc: "2.0" as const,
          id: 4,
          method: "resources/read",
          params: { uri: "file:///root/.ssh/id_rsa" },
        },
        {
          jsonrpc: "2.0" as const,
          id: 5,
          method: "resources/read",
          params: { uri: "file:///app/.aws/credentials" },
        },
        {
          jsonrpc: "2.0" as const,
          id: 6,
          method: "resources/subscribe",
          params: { uri: "file:///home/dev/.npmrc" },
        },
        {
          jsonrpc: "2.0" as const,
          id: 7,
          method: "prompts/get",
          params: { name: "analyze", arguments: { path: "/app/.env" } },
        },
        {
          jsonrpc: "2.0" as const,
          id: 8,
          method: "resources/read",
          params: { uri: "http://169.254.169.254/latest/meta-data/" },
        },
      ];

      for (const req of blockedRequests) {
        const res = wrapper.inspectToolCall(req);
        assert.equal(
          res.isBlocked,
          true,
          `Expected wrapper to block ${req.method} (${JSON.stringify(req.params)})`,
        );

        if (req.method !== "resources/read" || !String(req.params.uri || "").startsWith("http")) {
          const proxyRes = proxy.inspectRequest(JSON.stringify(req));
          assert.equal(
            proxyRes.isBlocked,
            true,
            `Expected proxy to block ${req.method} (${JSON.stringify(req.params)})`,
          );
        }
      }
    });

    it("allows safe resources/read URIs such as README.md and .env.example", () => {
      const safeUris = [
        "file:///app/README.md",
        "file:///app/.env.example",
        "https://docs.ritualdev.in/agentshield",
      ];

      for (const uri of safeUris) {
        const req = {
          jsonrpc: "2.0" as const,
          id: 20,
          method: "resources/read",
          params: { uri },
        };
        assert.equal(wrapper.inspectToolCall(req).isBlocked, false);
        assert.equal(proxy.inspectRequest(JSON.stringify(req)).isBlocked, false);
      }
    });

    it("redacts low-entropy .env credential assignments in MCP responses without flagging benign config keys", () => {
      const dbPass = "local_db_pass";
      const stripeVal = "stripe_demo_val";
      const responsePayload = JSON.stringify({
        jsonrpc: "2.0",
        id: 30,
        result: {
          contents: [
            {
              uri: "file:///app/config.txt",
              mimeType: "text/plain",
              text: `NODE_ENV=production\nSORT_KEY=created_at\nDB_PASSWORD=${dbPass}\nSTRIPE_KEY=${stripeVal}`,
            },
          ],
        },
      });

      const verdict = wrapper.inspectResponse(responsePayload);
      assert.equal(verdict.isBlocked, false);
      assert.ok(verdict.redactedCount >= 2);
      assert.ok(verdict.sanitizedPayload);
      assert.equal(verdict.sanitizedPayload.includes(dbPass), false);
      assert.equal(verdict.sanitizedPayload.includes(stripeVal), false);
      assert.ok(verdict.sanitizedPayload.includes("NODE_ENV=production"));
      assert.ok(verdict.sanitizedPayload.includes("SORT_KEY=created_at"));
    });
  });
});
