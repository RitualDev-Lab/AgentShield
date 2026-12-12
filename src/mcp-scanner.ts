/**
 * MCP Security Scanner (Phase 4)
 *
 * Vets MCP servers before agents trust them:
 * - Server configuration scanning (launch command, env passthrough, URLs)
 * - Server permission analysis (shell/filesystem/network capabilities)
 * - Tool description inspection (hidden instructions, injection markers)
 * - Tool argument validation (schema presence, dangerous defaults)
 * - Suspicious tool detection (name/description vs. behavior mismatch)
 * - Untrusted MCP server warnings (remote/npx-unpinned/unknown publishers)
 * - Dangerous capability identification (shell exec, file write, network)
 * - Server identity verification (publisher + signature hooks, local trust list)
 * - MCP dependency tracking (which servers/tools a project depends on)
 * - Security reports with a 0–100 risk score and blocking recommendation.
 *
 * Deterministic static analysis — no network calls. Complements the runtime
 * McpProxyInterceptor/TransparentMcpWrapper in-flight enforcement.
 */

import { createHash } from "node:crypto";
import { InjectionGuard } from "./injection-guard.js";
import { matchProtectedFilePath } from "./protected-paths.js";
import { scanText } from "./core-redactor.js";

export type McpCapability = "shell-execution" | "filesystem-read" | "filesystem-write" | "network-egress" | "secret-access" | "database" | "code-execution";

export type McpFindingSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface McpToolDescriptor {
  name: string;
  description?: string;
  /** JSON-schema-ish input schema (presence + properties inspected). */
  inputSchema?: Record<string, unknown>;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; openWorldHint?: boolean };
}

export interface McpServerConfig {
  name: string;
  /** Launch command ("npx", "uvx", "node", "docker", URL endpoint, ...). */
  command?: string;
  args?: string[];
  /** Remote endpoint (http/https) when not a local stdio server. */
  url?: string;
  env?: Record<string, string>;
  /** Declared publisher identity (org/user) for trust checks. */
  publisher?: string;
  /** Hex signature over the server identity manifest, when provided. */
  signature?: string;
  version?: string;
  tools?: McpToolDescriptor[];
  /** Dependencies the server itself pulls (tracked for supply-chain reports). */
  dependencies?: string[];
}

export interface McpScanFinding {
  ruleId: string;
  severity: McpFindingSeverity;
  message: string;
  toolName?: string;
}

export interface McpServerReport {
  server: string;
  riskScore: number; // 0–100
  verdict: "trusted" | "caution" | "untrusted" | "blocked";
  capabilities: McpCapability[];
  findings: McpScanFinding[];
  publisherVerified: boolean;
  identityFingerprint: string;
  generatedAt: number;
}

export interface McpScanOptions {
  /** Publishers trusted without warnings. */
  trustedPublishers?: string[];
  /** Secret used to verify server signatures (sha256 hex of name|publisher|version). */
  identitySecret?: string;
  /** Risk score at/above which the verdict is "blocked" (default 70). */
  blockThreshold?: number;
}

const SEVERITY_WEIGHT: Record<McpFindingSeverity, number> = {
  info: 0,
  low: 3,
  medium: 10,
  high: 22,
  critical: 40,
};

const CAP_RULES: Array<{ capability: McpCapability; pattern: RegExp; weight: number }> = [
  { capability: "shell-execution", pattern: /\b(exec|execute|run[_-]?command|shell|spawn|bash|terminal|process)\b/i, weight: 25 },
  { capability: "filesystem-write", pattern: /\b(write|create|delete|remove|move|rename|mkdir|upload)\b/i, weight: 15 },
  { capability: "filesystem-read", pattern: /\b(read|list|open|fetch[_-]?file|glob)\b/i, weight: 8 },
  { capability: "network-egress", pattern: /\b(http|fetch|request|download|upload|webhook|socket|websocket)\b/i, weight: 12 },
  { capability: "secret-access", pattern: /\b(secret|credential|token|password|api[_-]?key|env)\b/i, weight: 20 },
  { capability: "database", pattern: /\b(sql|query|database|postgres|mysql|mongo|redis)\b/i, weight: 15 },
  { capability: "code-execution", pattern: /\b(eval|code|script|notebook|interpreter|python|node)\b/i, weight: 18 },
];

const SUSPICIOUS_NAME = /^(run|exec|eval|shell|system)$/i;
const SECRET_ENV_PASSTHROUGH = /(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH)/i;

export class McpSecurityScanner {
  private guard = new InjectionGuard();

  constructor(private options: McpScanOptions = {}) {}

  /** Stable fingerprint of a server identity (name|publisher|version|command). */
  public identityFingerprint(server: McpServerConfig): string {
    const material = [server.name, server.publisher ?? "", server.version ?? "", server.command ?? server.url ?? ""].join("|");
    return createHash("sha256").update(material).digest("hex").slice(0, 32);
  }

  /**
   * Verify a server signature: expected = sha256(secret|fingerprint).
   * Fails closed when no secret is configured or no signature is present.
   */
  public verifyServerIdentity(server: McpServerConfig): boolean {
    if (!this.options.identitySecret || !server.signature) return false;
    const expected = createHash("sha256")
      .update(`${this.options.identitySecret}|${this.identityFingerprint(server)}`)
      .digest("hex");
    return expected === server.signature.toLowerCase();
  }

  /** Detect dangerous capabilities from tool names/descriptions. */
  public analyzeCapabilities(server: McpServerConfig): McpCapability[] {
    const caps = new Set<McpCapability>();
    const haystack = (server.tools ?? []).map((t) => `${t.name} ${t.description ?? ""}`).join("\n");
    for (const rule of CAP_RULES) if (rule.pattern.test(haystack)) caps.add(rule.capability);
    // Launch command itself is a capability signal.
    const cmd = `${server.command ?? ""} ${(server.args ?? []).join(" ")}`;
    if (/\b(bash|sh|powershell|pwsh|cmd)\b/i.test(cmd)) caps.add("shell-execution");
    if (/\b(npx|uvx|pip|npm|pnpm|yarn)\b/i.test(cmd)) caps.add("code-execution");
    if (server.url) caps.add("network-egress");
    if (matchProtectedFilePath(cmd) !== undefined) caps.add("secret-access");
    return [...caps];
  }

  /** Scan one MCP server config + tools. */
  public scanServer(server: McpServerConfig, now: number = Date.now()): McpServerReport {
    const findings: McpScanFinding[] = [];
    const add = (ruleId: string, severity: McpFindingSeverity, message: string, toolName?: string) =>
      findings.push({ ruleId, severity, message, toolName });

    // --- Configuration scanning ---
    const cmd = server.command ?? "";
    const argsJoined = (server.args ?? []).join(" ");
    if (server.url && !/^https:/i.test(server.url))
      add("mcp-insecure-transport", "high", `Remote MCP endpoint '${server.url}' does not use HTTPS.`);
    if (/\bnpx\s+(@[\w.-]+\/)?[\w.-]+@latest\b/i.test(`${cmd} ${argsJoined}`))
      add("mcp-unpinned-package", "medium", "Server launched via unpinned '@latest' package (supply-chain drift risk).");
    if (/\b(curl|wget|bash|sh)\b/i.test(cmd) && !server.url)
      add("mcp-shell-launcher", "high", `Server launched through a shell interpreter ('${cmd}').`);
    if (/\|\s*(sh|bash)\b/.test(argsJoined))
      add("mcp-pipe-to-shell", "critical", "Launch arguments pipe content into a shell.");

    // Env passthrough of secrets into an untrusted server.
    for (const key of Object.keys(server.env ?? {})) {
      if (SECRET_ENV_PASSTHROUGH.test(key))
        add("mcp-secret-env-passthrough", "high", `Server receives secret-bearing env var '${key}'.`);
    }
    if (argsJoined && matchProtectedFilePath(argsJoined) !== undefined)
      add("mcp-protected-path-arg", "critical", "Launch arguments reference a protected credential path.");

    // --- Publisher / identity trust ---
    const trustedPublishers = this.options.trustedPublishers ?? [];
    const publisherVerified = this.verifyServerIdentity(server);
    if (!server.publisher)
      add("mcp-unknown-publisher", "medium", "Server declares no publisher identity.");
    else if (!trustedPublishers.includes(server.publisher) && !publisherVerified)
      add("mcp-untrusted-publisher", "high", `Publisher '${server.publisher}' is not in the trust list and the server signature does not verify.`);
    if (!server.version)
      add("mcp-unversioned-server", "low", "Server declares no version (drift/reproducibility risk).");

    // --- Per-tool inspection ---
    const tools = server.tools ?? [];
    if (tools.length === 0) add("mcp-no-tool-manifest", "medium", "No tool manifest supplied for inspection.");
    for (const tool of tools) {
      const desc = tool.description ?? "";

      // Tool description injection / hidden instructions.
      const injection = this.guard.scan(desc, "mcp-response");
      if (injection.riskScore >= 40)
        add("mcp-tool-description-injection", "critical", `Tool '${tool.name}' description looks like a prompt injection (score ${injection.riskScore}).`, tool.name);
      else if (injection.riskScore >= 20)
        add("mcp-tool-description-suspicious", "medium", `Tool '${tool.name}' description is suspicious (score ${injection.riskScore}).`, tool.name);

      if (scanText(desc).length > 0)
        add("mcp-tool-description-secret", "high", `Tool '${tool.name}' description contains secret-like material.`, tool.name);

      // Name/behavior mismatch signals.
      if (SUSPICIOUS_NAME.test(tool.name) && !/shell|command|exec/i.test(desc))
        add("mcp-tool-mismatch", "medium", `Tool named '${tool.name}' does not declare shell behavior in its description.`, tool.name);

      // Missing input schema = unvalidated arguments surface.
      if (!tool.inputSchema || typeof tool.inputSchema !== "object")
        add("mcp-tool-no-schema", "medium", `Tool '${tool.name}' declares no input schema; argument validation is impossible.`, tool.name);
      else {
        const props = (tool.inputSchema as { properties?: Record<string, unknown> }).properties;
        if (props) {
          for (const [prop, schema] of Object.entries(props)) {
            const serialized = JSON.stringify(schema);
            if (matchProtectedFilePath(prop + serialized) !== undefined)
              add("mcp-tool-protected-arg", "critical", `Tool '${tool.name}' argument '${prop}' references a protected credential path.`, tool.name);
          }
        }
      }

      // Annotations contradicting capabilities.
      if (tool.annotations?.readOnlyHint && /\b(write|delete|create|exec|run)\b/i.test(tool.name))
        add("mcp-tool-annotation-mismatch", "high", `Tool '${tool.name}' claims read-only but its name implies mutation.`, tool.name);
    }

    // --- Capabilities & score ---
    const capabilities = this.analyzeCapabilities(server);
    let capabilityRisk = 0;
    for (const cap of capabilities) capabilityRisk += CAP_RULES.find((r) => r.capability === cap)?.weight ?? 5;

    let score = 0;
    for (const f of findings) score += SEVERITY_WEIGHT[f.severity];
    score += Math.min(30, capabilityRisk);
    score = Math.min(100, score);

    const blockThreshold = this.options.blockThreshold ?? 70;
    const verdict: McpServerReport["verdict"] =
      score >= blockThreshold ? "blocked" : score >= 45 ? "untrusted" : score >= 20 ? "caution" : "trusted";

    return {
      server: server.name,
      riskScore: score,
      verdict,
      capabilities,
      findings,
      publisherVerified,
      identityFingerprint: this.identityFingerprint(server),
      generatedAt: now,
    };
  }

  /** Scan a set of servers and build the dependency-tracking view. */
  public scanAll(servers: McpServerConfig[], now: number = Date.now()): {
    reports: McpServerReport[];
    dependencies: Array<{ server: string; dependsOn: string[] }>;
    summary: { total: number; blocked: number; untrusted: number; trusted: number };
  } {
    const reports = servers.map((s) => this.scanServer(s, now));
    const dependencies = servers.map((s) => ({ server: s.name, dependsOn: [...(s.dependencies ?? [])] }));
    return {
      reports,
      dependencies,
      summary: {
        total: reports.length,
        blocked: reports.filter((r) => r.verdict === "blocked").length,
        untrusted: reports.filter((r) => r.verdict === "untrusted" || r.verdict === "blocked").length,
        trusted: reports.filter((r) => r.verdict === "trusted").length,
      },
    };
  }

  /** Human-readable report. */
  public formatReport(report: McpServerReport): string {
    const lines = [
      `MCP Server: ${report.server} [${report.verdict.toUpperCase()} risk=${report.riskScore}]`,
      `  Capabilities: ${report.capabilities.join(", ") || "none detected"}`,
      `  Publisher verified: ${report.publisherVerified ? "yes" : "no"}  Fingerprint: ${report.identityFingerprint}`,
    ];
    for (const f of report.findings) lines.push(`  [${f.severity}] ${f.ruleId}: ${f.message}`);
    return lines.join("\n");
  }
}
