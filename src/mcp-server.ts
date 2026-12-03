import { existsSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { runSandboxDoctor } from "./doctor.js";
import { AgentShieldEngine } from "./engine.js";
import { TamperEvidentLedger, resolveDefaultLedgerPath } from "./ledger.js";
import { AGENTSHIELD_VERSION } from "./version.js";

/**
 * AgentShield Official Model Context Protocol (MCP) Server
 * Exposes AI Agent security tools: secret scanning, cryptographic ledger verification,
 * and host OS kernel sandboxing diagnostics.
 */
export function createAgentShieldMcpServer(): McpServer {
  const engine = new AgentShieldEngine();

  const server = new McpServer({
    name: "io.github.ritualdev-lab/agentshield",
    version: AGENTSHIELD_VERSION || "0.2.2",
  });

  // Tool 1: agentshield_scan — Scan prompt text, code, or tool outputs for 60+ secret formats
  server.tool(
    "agentshield_scan",
    "Scan prompt text, source code, or tool output for 60+ sensitive credential formats (AWS keys, OpenAI tokens, SSH keys, database URIs) and high-entropy secrets.",
    {
      text: z.string().describe("The text, prompt, or code snippet to scan for sensitive data"),
      redact: z
        .boolean()
        .optional()
        .default(true)
        .describe("Whether to return sanitized text with detected credentials redacted"),
    },
    async ({ text, redact }) => {
      const result = engine.scanAndRedact(text);
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(
              {
                hasSecrets: result.totalFound > 0,
                totalSecretsFound: result.totalFound,
                findings: result.findings.map((f) => ({
                  patternId: f.patternId,
                  severity: f.severity,
                  redactedMatch: f.redacted,
                })),
                sanitizedText: redact ? result.sanitizedText : undefined,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  // Tool 2: agentshield_verify_ledger — Live cryptographic audit ledger verification
  server.tool(
    "agentshield_verify_ledger",
    "Verify the local HMAC-SHA256 and Ed25519 tamper-evident audit ledger for compliance and integrity.",
    {
      ledgerPath: z.string().optional().describe("Optional custom file path to the audit ledger"),
      secretKey: z.string().optional().describe("Optional HMAC verification secret key"),
    },
    async ({ ledgerPath, secretKey }) => {
      const targetPath = ledgerPath || resolveDefaultLedgerPath();
      if (!existsSync(targetPath)) {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify(
                {
                  status: "EMPTY",
                  isValid: true,
                  totalEntries: 0,
                  ledgerPath: targetPath,
                  integrityStatus: "No audit ledger file found at target path yet.",
                },
                null,
                2,
              ),
            },
          ],
        };
      }

      const ledger = new TamperEvidentLedger(targetPath, secretKey, {
        keystore: { preferredBackend: "file-0600" },
      });
      const result = ledger.verifyChain();
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(
              {
                status: result.isValid ? "VERIFIED" : "TAMPER_DETECTED",
                isValid: result.isValid,
                totalEntries: result.totalEntries,
                verifiedAsymmetricEntries: result.verifiedAsymmetricEntries ?? 0,
                publicKeyFingerprint: result.publicKeyFingerprint,
                corruptedSequence: result.corruptedSequence,
                error: result.error,
                ledgerPath: targetPath,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  // Tool 3: agentshield_doctor — Live host OS kernel sandboxing & keystore diagnostics
  server.tool(
    "agentshield_doctor",
    "Inspect host OS kernel sandbox capabilities (Linux Landlock/bwrap, macOS Seatbelt, Windows AppContainer) and security readiness.",
    {
      dryRun: z
        .boolean()
        .optional()
        .describe("Skip external binary probes when running in fast mode"),
    },
    async ({ dryRun }) => {
      const report = runSandboxDoctor({ dryRun: Boolean(dryRun) });
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(
              {
                ...report,
                engineVersion: AGENTSHIELD_VERSION || "0.2.2",
                sandboxReady: report.overallStatus === "READY",
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  return server;
}

/**
 * Runs the AgentShield MCP server over standard input/output (stdio).
 */
export async function runAgentShieldMcpStdio(): Promise<void> {
  const server = createAgentShieldMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error(
    `[AgentShield MCP Server] Active over stdio transport (v${AGENTSHIELD_VERSION || "0.2.2"})`,
  );
}

// Auto-run if executed directly as a script
if (process.argv[1]?.endsWith("mcp-server.js")) {
  runAgentShieldMcpStdio().catch((err) => {
    console.error("[AgentShield MCP] Server failed:", err);
    process.exit(1);
  });
}
