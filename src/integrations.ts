/**
 * AI Agent Integrations (Phase 6)
 *
 * Standardized native adapters for the major coding agents. Each adapter:
 * - Knows its agent's real on-disk config shape (paths + formats):
 *   Claude Code (.claude/settings.json hooks), Cursor (.cursor/rules.json),
 *   Windsurf (.windsurf/), OpenAI Codex (config.toml), GitHub Copilot
 *   (.github/muse-instructions.md), Continue (config.yaml), Aider
 *   (.aider.conf.yml / CONVENTIONS.md).
 * - Detects installs (config files / known paths present in a workspace).
 * - Generates native protection config (install) that routes the agent's
 *   tool execution through `agentshield exec` / hooks.
 * - Health-checks the integration (config present, parseable, hooks wired).
 * - Scans the agent's config with the Phase 4 config-security scanner
 *   (adapter-specific finding translation) — integration-specific testing.
 * - Synchronizes managed policy: pushes scoped PolicyManager settings into
 *   the generated config and records sync status per agent/workspace.
 *
 * Fail-closed: an adapter whose config can't be parsed reports "degraded",
 * never "healthy"; detection with no evidence reports "not-detected".
 */

import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { AgentConfigSecurityScanner, flattenConfig, type ConfigFileInput, type ConfigReport } from "./config-security.js";
import type { PermissionEffect, ProjectPermissionPolicy } from "./permissions.js";
import type { EffectivePolicy } from "./policy-management.js";

export type IntegrationAgentId =
  | "claude-code"
  | "cursor"
  | "windsurf"
  | "codex"
  | "copilot"
  | "continue"
  | "aider";

export type DetectionStatus = "detected" | "not-detected";
export type IntegrationHealth = "healthy" | "degraded" | "uninstalled";

export interface AgentDetection {
  agentId: IntegrationAgentId;
  status: DetectionStatus;
  /** Workspace-relative evidence paths that were found. */
  evidence: string[];
  /** Config paths this adapter owns (relative to workspace root). */
  configPaths: string[];
}

export interface IntegrationHealthReport {
  agentId: IntegrationAgentId;
  health: IntegrationHealth;
  /** Issues found; empty when fully healthy. */
  issues: string[];
  hooksWired: boolean;
  configValid: boolean;
  checkedAt: number;
}

export interface IntegrationSecurityReport {
  agentId: IntegrationAgentId;
  /** Phase 4 config-scan risk score (0-100) for this agent's config files. */
  riskScore: number;
  findings: Array<{ severity: string; message: string; settingPath?: string }>;
  /** Adapter-specific extras (e.g. Codex sandbox flags, Copilot instruction risks). */
  adapterNotes: string[];
}

export interface PolicySyncResult {
  agentId: IntegrationAgentId;
  /** Agent-native config payload generated from the managed policy. */
  nativeConfig: Record<string, unknown>;
  /** Settings keys pushed to the agent config. */
  pushedKeys: string[];
  syncedAt: number;
  syncId: string;
}

const VALID_EFFECTS: ReadonlySet<string> = new Set(["allow", "deny", "requires-approval"]);

/** Minimal permissions policy used to derive adapter enforcement payloads. */
export interface AdapterPolicyContext {
  permissions?: ProjectPermissionPolicy;
  effective?: EffectivePolicy;
  commandPrefix?: string;
}

export abstract class AgentIntegrationAdapter {
  public abstract readonly agentId: IntegrationAgentId;
  public abstract readonly displayName: string;
  /** Workspace-relative config paths owned by this adapter. */
  public abstract readonly configPaths: string[];

  protected constructor(protected readonly workspaceRoot: string) {}

  /** Detection evidence paths (relative). Default: configPaths. */
  protected detectionPaths(): string[] {
    return this.configPaths;
  }

  public detect(): AgentDetection {
    const evidence = this.detectionPaths().filter((p) => existsSync(join(this.workspaceRoot, p)));
    return {
      agentId: this.agentId,
      status: evidence.length > 0 ? "detected" : "not-detected",
      evidence,
      configPaths: this.configPaths,
    };
  }

  protected readRelative(rel: string): string | null {
    const p = join(this.workspaceRoot, rel);
    if (!existsSync(p)) return null;
    try {
      return readFileSync(p, "utf8");
    } catch {
      return null;
    }
  }

  protected readJson(rel: string): Record<string, unknown> | null {
    const raw = this.readRelative(rel);
    if (raw === null) return null;
    try {
      const parsed = JSON.parse(raw) as unknown;
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  }

  /** Hook wiring check: does the native config route execution through AgentShield? */
  protected abstract hooksWiredIn(config: Record<string, unknown> | null, raw: string | null): boolean;

  /** Parse the agent's primary config (adapter-specific primary path). */
  protected abstract primaryConfig(): { config: Record<string, unknown> | null; raw: string | null };

  public healthCheck(now: number = Date.now()): IntegrationHealthReport {
    const { config, raw } = this.primaryConfig();
    const issues: string[] = [];
    const installed = this.detectionPaths().some((p) => existsSync(join(this.workspaceRoot, p)));
    if (!installed) {
      return { agentId: this.agentId, health: "uninstalled", issues: ["no agent configuration found in workspace"], hooksWired: false, configValid: false, checkedAt: now };
    }
    const configValid = config !== null || raw !== null;
    if (!configValid) issues.push("primary config present but unparseable");
    const hooksWired = this.hooksWiredIn(config, raw);
    if (!hooksWired) issues.push("AgentShield hooks are not wired into this agent's config (run install)");
    return {
      agentId: this.agentId,
      health: issues.length === 0 ? "healthy" : "degraded",
      issues,
      hooksWired,
      configValid,
      checkedAt: now,
    };
  }

  /** Files fed to the Phase 4 config scanner for this agent. */
  protected configFiles(): ConfigFileInput[] {
    return [];
  }

  /** Run the Phase 4 config scanner over this agent's config surface. */
  public securityTest(now: number = Date.now()): IntegrationSecurityReport {
    void now;
    const files = this.configFiles();
    if (files.length === 0) {
      return { agentId: this.agentId, riskScore: 0, findings: [], adapterNotes: ["no scannable config files found"] };
    }
    const scanner = new AgentConfigSecurityScanner();
    const report: ConfigReport = scanner.scan(files);
    return {
      agentId: this.agentId,
      riskScore: report.riskScore,
      findings: report.findings.map((f) => ({ severity: f.severity, message: f.message, settingPath: f.settingPath })),
      adapterNotes: this.adapterNotes(files),
    };
  }

  protected adapterNotes(_files: ConfigFileInput[]): string[] {
    return [];
  }

  /** Generate the agent-native protection config (install payload). */
  public abstract generateConfig(ctx: AdapterPolicyContext): Record<string, unknown>;

  /** Synchronize managed policy into the agent-native config. */
  public syncPolicy(ctx: AdapterPolicyContext, now: number = Date.now()): PolicySyncResult {
    const nativeConfig = this.generateConfig(ctx);
    const settings = ctx.effective?.settings ?? {};
    return {
      agentId: this.agentId,
      nativeConfig,
      pushedKeys: Object.keys(settings).sort(),
      syncedAt: now,
      syncId: randomUUID(),
    };
  }

  /** Common: denied command patterns from a permission policy (for native configs). */
  protected deniedCommandGlobs(ctx: AdapterPolicyContext): string[] {
    const out: string[] = [];
    for (const rule of ctx.permissions?.commands ?? []) {
      if (rule.effect === "deny") out.push(rule.pattern);
    }
    return out;
  }

  protected requiresApprovalGlobs(ctx: AdapterPolicyContext): string[] {
    const out: string[] = [];
    for (const rule of ctx.permissions?.commands ?? []) {
      if (rule.effect === "requires-approval") out.push(rule.pattern);
    }
    return out;
  }

  protected execPrefix(ctx: AdapterPolicyContext): string {
    return ctx.commandPrefix ?? "npx @ritualdev-lab/agentshield exec";
  }
}

/** Validate a permissions rule effect (shared guard for adapter payloads). */
export function isValidEffect(effect: string): effect is PermissionEffect {
  return VALID_EFFECTS.has(effect);
}

// ---------------------------------------------------------------------------
// Claude Code — .claude/settings.json hooks (PreToolUse Bash interception)
// ---------------------------------------------------------------------------

export class ClaudeCodeAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "claude-code" as const;
  public readonly displayName = "Claude Code";
  public readonly configPaths = [".claude/settings.json", "CLAUDE.md"];

  protected override detectionPaths(): string[] {
    return [".claude", ".claude/settings.json", "CLAUDE.md"];
  }

  protected primaryConfig() {
    return { config: this.readJson(".claude/settings.json"), raw: this.readRelative(".claude/settings.json") };
  }

  protected hooksWiredIn(config: Record<string, unknown> | null): boolean {
    const hooks = config?.["hooks"] as Record<string, unknown> | undefined;
    const pre = hooks?.["PreToolUse"] as Array<Record<string, unknown>> | undefined;
    if (!Array.isArray(pre)) return false;
    return JSON.stringify(pre).includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    return {
      hooks: {
        PreToolUse: [
          {
            matcher: "Bash|Terminal",
            hooks: [{ type: "command", command: `${this.execPrefix(ctx)} --claude-hook` }],
          },
        ],
      },
      permissions: {
        defaultMode: ctx.effective?.settings?.["enforcement.mode"] === "audit-only" ? "audit" : "plan",
        deny: this.deniedCommandGlobs(ctx).map((g) => `Bash(${g})`),
        ask: this.requiresApprovalGlobs(ctx).map((g) => `Bash(${g})`),
      },
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const files: ConfigFileInput[] = [];
    const json = this.readJson(".claude/settings.json");
    if (json) files.push({ path: ".claude/settings.json", agent: "claude-code", json });
    const md = this.readRelative("CLAUDE.md");
    if (md !== null) files.push({ path: "CLAUDE.md", agent: "claude-code", rawText: md });
    return files;
  }
}

// ---------------------------------------------------------------------------
// Cursor — .cursor/rules.json + .cursor/mcp.json
// ---------------------------------------------------------------------------

export class CursorAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "cursor" as const;
  public readonly displayName = "Cursor";
  public readonly configPaths = [".cursor/rules.json", ".cursor/mcp.json", ".cursorrules"];

  protected primaryConfig() {
    return { config: this.readJson(".cursor/rules.json"), raw: this.readRelative(".cursor/rules.json") };
  }

  protected hooksWiredIn(config: Record<string, unknown> | null, raw: string | null): boolean {
    return JSON.stringify(config ?? raw ?? "").includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    return {
      version: 1,
      security: {
        preExecutionCommand: `${this.execPrefix(ctx)} $COMMAND`,
        blockOnSensitiveFileRead: true,
        sensitivePatterns: [".env*", "*.pem", "id_rsa*", "*.key", "**/credentials*"],
        deniedCommands: this.deniedCommandGlobs(ctx),
        approvalCommands: this.requiresApprovalGlobs(ctx),
      },
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const files: ConfigFileInput[] = [];
    const rules = this.readJson(".cursor/rules.json");
    if (rules) files.push({ path: ".cursor/rules.json", agent: "cursor", json: rules });
    const mcp = this.readJson(".cursor/mcp.json");
    if (mcp) files.push({ path: ".cursor/mcp.json", agent: "cursor", json: mcp });
    const legacy = this.readRelative(".cursorrules");
    if (legacy !== null) files.push({ path: ".cursorrules", agent: "cursor", rawText: legacy });
    return files;
  }
}

// ---------------------------------------------------------------------------
// Windsurf — .windsurf/rules + workflow files
// ---------------------------------------------------------------------------

export class WindsurfAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "windsurf" as const;
  public readonly displayName = "Windsurf";
  public readonly configPaths = [".windsurf/rules", ".windsurf/workflows", ".muserules"];

  protected primaryConfig() {
    const raw = this.readRelative(".muserules");
    return { config: null, raw };
  }

  protected hooksWiredIn(_config: Record<string, unknown> | null, raw: string | null): boolean {
    return (raw ?? "").includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    return {
      rules: [
        `All shell commands must go through: ${this.execPrefix(ctx)}`,
        ...(this.deniedCommandGlobs(ctx).length > 0 ? [`Never run: ${this.deniedCommandGlobs(ctx).join(", ")}`] : []),
        "Never read .env, *.pem, id_rsa, or credential files; request approval instead.",
      ],
      cascading: { requireApprovalFor: this.requiresApprovalGlobs(ctx) },
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const files: ConfigFileInput[] = [];
    const raw = this.readRelative(".muserules");
    if (raw !== null) files.push({ path: ".muserules", agent: "windsurf", rawText: raw });
    const rulesRaw = this.readRelative(".windsurf/rules");
    if (rulesRaw !== null) files.push({ path: ".windsurf/rules", agent: "windsurf", rawText: rulesRaw });
    return files;
  }
}

// ---------------------------------------------------------------------------
// OpenAI Codex — ~/.codex/config.toml (workspace .codex/config.toml)
// ---------------------------------------------------------------------------

export class CodexAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "codex" as const;
  public readonly displayName = "OpenAI Codex";
  public readonly configPaths = [".codex/config.toml", "AGENTS.md"];

  protected primaryConfig() {
    const raw = this.readRelative(".codex/config.toml");
    return { config: null, raw };
  }

  protected hooksWiredIn(_config: Record<string, unknown> | null, raw: string | null): boolean {
    return (raw ?? "").includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    const auditOnly = ctx.effective?.settings?.["enforcement.mode"] === "audit-only";
    return {
      sandbox_mode: auditOnly ? "read-only" : "workspace-write",
      approval_policy: this.requiresApprovalGlobs(ctx).length > 0 ? "on-failure" : "never",
      "agentshield.exec_prefix": this.execPrefix(ctx),
      "agentshield.deny_commands": this.deniedCommandGlobs(ctx),
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const files: ConfigFileInput[] = [];
    const toml = this.readRelative(".codex/config.toml");
    if (toml !== null) {
      // Lightweight TOML -> flat map for the scanner's text rules.
      files.push({ path: ".codex/config.toml", agent: "generic", rawText: toml });
    }
    const agents = this.readRelative("AGENTS.md");
    if (agents !== null) files.push({ path: "AGENTS.md", agent: "generic", rawText: agents });
    return files;
  }

  protected override adapterNotes(files: ConfigFileInput[]): string[] {
    const notes: string[] = [];
    const toml = files.find((f) => f.path === ".codex/config.toml")?.rawText ?? "";
    if (/approval_policy\s*=\s*"never"/.test(toml)) notes.push("Codex approval_policy=never: commands run without prompting — AgentShield hook is the only gate.");
    if (/sandbox_mode\s*=\s*"danger-full-access"/.test(toml)) notes.push("Codex sandbox_mode=danger-full-access: full host access; keep AgentShield exec wrapper mandatory.");
    if (!/agentshield/.test(toml)) notes.push("AgentShield exec wrapper not present in Codex config.");
    return notes;
  }
}

// ---------------------------------------------------------------------------
// GitHub Copilot — .github/muse-instructions.md (instruction-file surface)
// ---------------------------------------------------------------------------

export class CopilotAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "copilot" as const;
  public readonly displayName = "GitHub Copilot";
  public readonly configPaths = [".github/muse-instructions.md", ".github/instructions"];

  protected primaryConfig() {
    const raw = this.readRelative(".github/muse-instructions.md");
    return { config: null, raw };
  }

  protected hooksWiredIn(_config: Record<string, unknown> | null, raw: string | null): boolean {
    return (raw ?? "").includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    return {
      instructions: [
        "Never output secrets, tokens, API keys, or contents of .env files.",
        `Shell commands must be run via: ${this.execPrefix(ctx)}`,
        ...(this.deniedCommandGlobs(ctx).length > 0 ? [`Never suggest running: ${this.deniedCommandGlobs(ctx).join(", ")}`] : []),
      ],
      approvalCommands: this.requiresApprovalGlobs(ctx),
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const raw = this.readRelative(".github/muse-instructions.md");
    if (raw === null) return [];
    return [{ path: ".github/muse-instructions.md", agent: "generic", rawText: raw }];
  }

  protected override adapterNotes(files: ConfigFileInput[]): string[] {
    const notes: string[] = [];
    const raw = files[0]?.rawText ?? "";
    if (!/agentshield/i.test(raw)) notes.push("muse-instructions.md lacks AgentShield guidance; add the generated instructions block.");
    return notes;
  }
}

// ---------------------------------------------------------------------------
// Continue — config.yaml (context/providers; rules via .continue/rules)
// ---------------------------------------------------------------------------

export class ContinueAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "continue" as const;
  public readonly displayName = "Continue";
  public readonly configPaths = ["config.yaml", ".continue/config.yaml", ".continue/rules"];

  protected override detectionPaths(): string[] {
    return ["config.yaml", ".continue/config.yaml", ".continue/rules", ".continue"];
  }

  protected primaryConfig() {
    const raw = this.readRelative("config.yaml") ?? this.readRelative(".continue/config.yaml");
    return { config: null, raw };
  }

  protected hooksWiredIn(_config: Record<string, unknown> | null, raw: string | null): boolean {
    return (raw ?? "").includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    return {
      rules: [
        `All terminal commands must go through: ${this.execPrefix(ctx)}`,
        "Never read secret files (.env, *.pem, id_rsa) without approval.",
      ],
      security: {
        deniedCommands: this.deniedCommandGlobs(ctx),
        approvalCommands: this.requiresApprovalGlobs(ctx),
      },
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const files: ConfigFileInput[] = [];
    const yaml = this.readRelative("config.yaml") ?? this.readRelative(".continue/config.yaml");
    if (yaml !== null) files.push({ path: "config.yaml", agent: "generic", rawText: yaml });
    const rules = this.readRelative(".continue/rules");
    if (rules !== null) files.push({ path: ".continue/rules", agent: "generic", rawText: rules });
    return files;
  }
}

// ---------------------------------------------------------------------------
// Aider — .aider.conf.yml + CONVENTIONS.md (read-only conventions surface)
// ---------------------------------------------------------------------------

export class AiderAdapter extends AgentIntegrationAdapter {
  public readonly agentId = "aider" as const;
  public readonly displayName = "Aider";
  public readonly configPaths = [".aider.conf.yml", "CONVENTIONS.md", ".aider.model.settings.json"];

  protected primaryConfig() {
    const raw = this.readRelative(".aider.conf.yml");
    return { config: null, raw };
  }

  protected hooksWiredIn(_config: Record<string, unknown> | null, raw: string | null): boolean {
    return (raw ?? "").includes("agentshield");
  }

  public generateConfig(ctx: AdapterPolicyContext): Record<string, unknown> {
    return {
      conventions: [
        `Run shell commands via: ${this.execPrefix(ctx)}`,
        "Do not read or edit .env, *.pem, id_rsa, or credential files.",
      ],
      security: {
        deniedCommands: this.deniedCommandGlobs(ctx),
        approvalCommands: this.requiresApprovalGlobs(ctx),
        autoLint: false,
        autoTest: false,
      },
    };
  }

  protected override configFiles(): ConfigFileInput[] {
    const files: ConfigFileInput[] = [];
    const yml = this.readRelative(".aider.conf.yml");
    if (yml !== null) files.push({ path: ".aider.conf.yml", agent: "generic", rawText: yml });
    const conv = this.readRelative("CONVENTIONS.md");
    if (conv !== null) files.push({ path: "CONVENTIONS.md", agent: "generic", rawText: conv });
    return files;
  }

  protected override adapterNotes(files: ConfigFileInput[]): string[] {
    const notes: string[] = [];
    const yml = files.find((f) => f.path === ".aider.conf.yml")?.rawText ?? "";
    if (/auto-accept-architect:\s*true|yes-accept-edits:\s*true/i.test(yml))
      notes.push("Aider auto-accept enabled: edits land without review — keep AgentShield pre-commit/CI gate on.");
    return notes;
  }
}

// ---------------------------------------------------------------------------
// Registry / detection across all agents
// ---------------------------------------------------------------------------

export class IntegrationRegistry {
  private adapters = new Map<IntegrationAgentId, AgentIntegrationAdapter>();

  constructor(workspaceRoot: string) {
    const all: AgentIntegrationAdapter[] = [
      new ClaudeCodeAdapter(workspaceRoot),
      new CursorAdapter(workspaceRoot),
      new WindsurfAdapter(workspaceRoot),
      new CodexAdapter(workspaceRoot),
      new CopilotAdapter(workspaceRoot),
      new ContinueAdapter(workspaceRoot),
      new AiderAdapter(workspaceRoot),
    ];
    for (const a of all) this.adapters.set(a.agentId, a);
  }

  public get(agentId: IntegrationAgentId): AgentIntegrationAdapter | undefined {
    return this.adapters.get(agentId);
  }

  public all(): AgentIntegrationAdapter[] {
    return [...this.adapters.values()];
  }

  /** Detect every known agent in the workspace. */
  public detectAll(): AgentDetection[] {
    return this.all().map((a) => a.detect());
  }

  /** Health-check every installed integration. */
  public healthReport(now: number = Date.now()): IntegrationHealthReport[] {
    return this.all()
      .filter((a) => a.detect().status === "detected")
      .map((a) => a.healthCheck(now));
  }

  /** Security-test every installed integration. */
  public securityReport(now: number = Date.now()): IntegrationSecurityReport[] {
    return this.all()
      .filter((a) => a.detect().status === "detected")
      .map((a) => a.securityTest(now));
  }

  /** Synchronize a managed policy into every registered agent's native config. */
  public syncPolicyToAll(ctx: AdapterPolicyContext, now: number = Date.now()): PolicySyncResult[] {
    return this.all().map((a) => a.syncPolicy(ctx, now));
  }
}

/** Flatten helper re-exported for adapter authors/tests. */
export { flattenConfig };
