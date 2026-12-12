/**
 * Developer Experience Toolkit (Phase 6)
 *
 * - Interactive onboarding wizard (`runOnboarding`): detect -> recommend ->
 *   generate config, with every step's action listed (no hidden writes).
 * - Automatic project detection (`detectProject`): stack hints from files
 *   (package.json, pyproject.toml, go.mod, Cargo.toml, .git, CI configs).
 * - Configuration templates (`CONFIG_TEMPLATES`): strict / balanced / ci /
 *   audit-only starting points for .agentshield.json.
 * - Human-readable security reports (`formatHumanReport`).
 * - Actionable error messages (`ActionableError`): every error carries a
 *   cause and a concrete next step.
 * - Dry-run & debug modes (`RunMode`): dry-run never writes; debug adds
 *   step tracing to wizard/diagnostics output.
 * - Integration diagnostics (`runDiagnostics`): adapters + SDK + API checks
 *   in one report.
 * - Migration utilities (`migrateConfig`): v1 -> v2 config shape upgrade,
 *   idempotent and loss-reporting.
 */

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { IntegrationRegistry, type IntegrationAgentId } from "./integrations.js";
import { SDK_COMPATIBILITY, API_VERSION } from "./public-api.js";

export type RunMode = "normal" | "dry-run" | "debug";

export class ActionableError extends Error {
  public constructor(
    message: string,
    public readonly cause: string,
    public readonly nextStep: string,
  ) {
    super(message);
    this.name = "ActionableError";
  }

  public toString(): string {
    return `${this.message}\n  Cause: ${this.cause}\n  Next step: ${this.nextStep}`;
  }
}

// ---------------------------------------------------------------------------
// Project detection
// ---------------------------------------------------------------------------

export interface DetectedProject {
  root: string;
  isGitRepo: boolean;
  hasCi: boolean;
  stacks: string[];
  /** Presence flags for well-known markers. */
  markers: Record<string, boolean>;
  detectedAt: number;
}

const STACK_MARKERS: Array<{ stack: string; files: string[] }> = [
  { stack: "node-typescript", files: ["package.json", "tsconfig.json"] },
  { stack: "python", files: ["pyproject.toml", "requirements.txt", "setup.py"] },
  { stack: "go", files: ["go.mod"] },
  { stack: "rust", files: ["Cargo.toml"] },
  { stack: "docker", files: ["Dockerfile", "docker-compose.yml", "docker-compose.yaml"] },
];

export function detectProject(root: string, now: number = Date.now()): DetectedProject {
  const has = (rel: string) => existsSync(join(root, rel));
  const markers: Record<string, boolean> = {
    git: has(".git"),
    githubActions: has(".github/workflows"),
    gitlabCi: has(".gitlab-ci.yml"),
    preCommit: has(".pre-commit-config.yaml"),
    agentshieldConfig: has(".agentshield.json"),
    claude: has(".claude"),
    cursor: has(".cursor"),
    envFile: has(".env"),
  };
  const stacks: string[] = [];
  for (const { stack, files } of STACK_MARKERS) {
    if (files.some(has)) stacks.push(stack);
  }
  return {
    root,
    isGitRepo: markers.git === true,
    hasCi: markers.githubActions === true || markers.gitlabCi === true,
    stacks,
    markers,
    detectedAt: now,
  };
}

// ---------------------------------------------------------------------------
// Config templates
// ---------------------------------------------------------------------------

export interface ConfigTemplate {
  id: string;
  description: string;
  /** .agentshield.json-shaped payload. */
  config: Record<string, unknown>;
}

export const CONFIG_TEMPLATES: Record<string, ConfigTemplate> = {
  strict: {
    id: "strict",
    description: "Deny-by-default egress, kernel sandbox, quarantine on canary trip.",
    config: {
      version: 2,
      enforcement: { mode: "strict", blockUnauthenticatedEgress: true, enforceKernelSandbox: true, quarantineOnCanaryTrip: true },
      audit: { redact: true, retentionDays: 90 },
    },
  },
  balanced: {
    id: "balanced",
    description: "Sandbox on, egress allowlist, approvals for destructive actions.",
    config: {
      version: 2,
      enforcement: { mode: "balanced", blockUnauthenticatedEgress: false, enforceKernelSandbox: true, quarantineOnCanaryTrip: false },
      audit: { redact: true, retentionDays: 30 },
    },
  },
  ci: {
    id: "ci",
    description: "CI gate profile: fail on critical/high findings, emit SARIF.",
    config: {
      version: 2,
      enforcement: { mode: "ci", failOnSeverity: "high" },
      ci: { sarif: true, annotatePr: true, postPrComment: true },
      audit: { redact: true, retentionDays: 14 },
    },
  },
  "audit-only": {
    id: "audit-only",
    description: "Observe everything, block nothing â€” safe rollout starting point.",
    config: {
      version: 2,
      enforcement: { mode: "audit-only" },
      audit: { redact: true, retentionDays: 30 },
    },
  },
};

// ---------------------------------------------------------------------------
// Onboarding wizard
// ---------------------------------------------------------------------------

export interface OnboardingStep {
  name: string;
  detail: string;
  /** Files the step would write in normal mode (empty in dry-run). */
  writes: string[];
}

export interface OnboardingPlan {
  project: DetectedProject;
  detectedAgents: IntegrationAgentId[];
  recommendedTemplate: string;
  steps: OnboardingStep[];
  mode: RunMode;
  /** In dry-run this is the would-be config; in normal mode also the config. */
  generatedConfig: Record<string, unknown>;
}

export function recommendTemplate(project: DetectedProject): string {
  if (project.hasCi) return "ci";
  if (project.stacks.length >= 2) return "balanced";
  return "audit-only";
}

/**
 * Plan (and in normal/debug mode, describe the writes of) onboarding.
 * Pure planning: no files are written by this function in any mode â€”
 * callers apply `generatedConfig` / adapter configs themselves, which
 * keeps dry-run honest and normal mode explicit.
 */
export function planOnboarding(
  root: string,
  opts: { mode?: RunMode; templateId?: string; now?: number } = {},
): OnboardingPlan {
  const mode = opts.mode ?? "normal";
  const project = detectProject(root, opts.now);
  const registry = new IntegrationRegistry(root);
  const detectedAgents = registry.detectAll().filter((d) => d.status === "detected").map((d) => d.agentId);
  const templateId = opts.templateId ?? recommendTemplate(project);
  const template =
    CONFIG_TEMPLATES[templateId] ??
    CONFIG_TEMPLATES["audit-only"] ??
    ({ id: "audit-only", name: "Audit only", description: "rules engine scanning", artifacts: [] } as (typeof CONFIG_TEMPLATES)[string]);

  const steps: OnboardingStep[] = [
    {
      name: "detect-project",
      detail: `stacks=[${project.stacks.join(", ") || "none"}], git=${project.isGitRepo}, ci=${project.hasCi}`,
      writes: [],
    },
    {
      name: "detect-agents",
      detail: detectedAgents.length > 0 ? `found: ${detectedAgents.join(", ")}` : "no supported agents detected yet",
      writes: [],
    },
    {
      name: "generate-config",
      detail: `template '${template.id}': ${template.description}`,
      writes: mode === "dry-run" ? [] : [".agentshield.json"],
    },
  ];
  for (const agentId of detectedAgents) {
    steps.push({
      name: `install-${agentId}`,
      detail: `write native AgentShield config for ${agentId}`,
      writes: mode === "dry-run" ? [] : [`<adapter:${agentId}>`],
    });
  }
  if (mode === "debug") {
    steps.push({ name: "debug-trace", detail: `mode=debug api=${API_VERSION} sdks=${Object.keys(SDK_COMPATIBILITY).join(",")}`, writes: [] });
  }

  return {
    project,
    detectedAgents,
    recommendedTemplate: template.id,
    steps,
    mode,
    generatedConfig: structuredClone(template.config),
  };
}

// ---------------------------------------------------------------------------
// Human-readable reports
// ---------------------------------------------------------------------------

export interface HumanFinding {
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  detail: string;
  remedy?: string;
}

export function formatHumanReport(title: string, findings: HumanFinding[], generatedAt: number = Date.now()): string {
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  const lines: string[] = [
    `# ${title}`,
    `Generated: ${new Date(generatedAt).toISOString()}`,
    `Findings: ${findings.length} (critical ${counts.critical}, high ${counts.high}, medium ${counts.medium}, low ${counts.low}, info ${counts.info})`,
    "",
  ];
  if (findings.length === 0) {
    lines.push("No findings. You're good to ship.");
    return lines.join("\n");
  }
  for (const f of findings) {
    lines.push(`- [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`    ${f.detail}`);
    if (f.remedy) lines.push(`    Fix: ${f.remedy}`);
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

export interface DiagnosticCheck {
  name: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

export interface DiagnosticsReport {
  root: string;
  checks: DiagnosticCheck[];
  overall: "healthy" | "degraded" | "failing";
  generatedAt: number;
}

export function runDiagnostics(root: string, now: number = Date.now()): DiagnosticsReport {
  const checks: DiagnosticCheck[] = [];
  const add = (name: string, status: DiagnosticCheck["status"], detail: string) => checks.push({ name, status, detail });

  const project = detectProject(root, now);
  add("project-detection", "pass", `stacks=[${project.stacks.join(", ") || "none"}] git=${project.isGitRepo}`);

  const registry = new IntegrationRegistry(root);
  const detections = registry.detectAll();
  const detected = detections.filter((d) => d.status === "detected");
  add("agent-detection", detected.length > 0 ? "pass" : "warn", detected.length > 0 ? `detected: ${detected.map((d) => d.agentId).join(", ")}` : "no supported agents detected (run onboarding to install)");

  for (const h of registry.healthReport(now)) {
    add(`integration:${h.agentId}`, h.health === "healthy" ? "pass" : "fail", h.issues.join("; ") || "healthy");
  }

  const configPath = join(root, ".agentshield.json");
  if (existsSync(configPath)) {
    try {
      const parsed = JSON.parse(readFileSync(configPath, "utf8")) as Record<string, unknown>;
      const migrated = migrateConfig(parsed);
      add("agentshield-config", parsed.version === 2 ? "pass" : "warn", parsed.version === 2 ? "v2 config" : `config is v${String(parsed.version ?? "?")} â€” migration available (agentshield migrate)`);
      void migrated;
    } catch {
      add("agentshield-config", "fail", ".agentshield.json is not valid JSON â€” restore from backup or regenerate (agentshield init)");
    }
  } else {
    add("agentshield-config", "warn", "no .agentshield.json â€” run `agentshield init` or the onboarding wizard");
  }

  add("sdk-compatibility", "pass", `api ${API_VERSION}; sdks: ${Object.entries(SDK_COMPATIBILITY).map(([k, v]) => `${k}>=${v.minServerVersion}`).join(", ")}`);

  const overall: DiagnosticsReport["overall"] = checks.some((c) => c.status === "fail") ? "failing" : checks.some((c) => c.status === "warn") ? "degraded" : "healthy";
  return { root, checks, overall, generatedAt: now };
}

// ---------------------------------------------------------------------------
// Migration utilities (v1 -> v2 config)
// ---------------------------------------------------------------------------

export interface MigrationResult {
  migrated: Record<string, unknown>;
  fromVersion: number;
  toVersion: number;
  /** Human-readable notes about what changed (loss-reporting). */
  notes: string[];
  /** Keys that could not be carried over (reported, never silently dropped without a note). */
  droppedKeys: string[];
}

/**
 * Upgrade a v1-shaped config to v2. Idempotent: a v2 config returns
 * unchanged with no notes. Unknown top-level keys are dropped but always
 * reported in `droppedKeys`.
 */
export function migrateConfig(config: Record<string, unknown>): MigrationResult {
  const fromVersion = typeof config.version === "number" ? (config.version as number) : 1;
  if (fromVersion >= 2) {
    return { migrated: { ...config }, fromVersion, toVersion: fromVersion, notes: [], droppedKeys: [] };
  }
  const notes: string[] = [];
  const droppedKeys: string[] = [];
  const migrated: Record<string, unknown> = { version: 2 };
  const known = new Set(["version", "mode", "redact", "retentionDays", "strict", "allowlist"]);

  // v1 flat keys -> v2 nested enforcement/audit.
  const enforcement: Record<string, unknown> = {};
  const audit: Record<string, unknown> = {};
  if (typeof config.mode === "string") {
    enforcement.mode = config.mode;
    notes.push(`mode: '${String(config.mode)}' -> enforcement.mode`);
  }
  if (config.strict === true) {
    enforcement.blockUnauthenticatedEgress = true;
    notes.push("strict: true -> enforcement.blockUnauthenticatedEgress");
  }
  if (typeof config.redact === "boolean") {
    audit.redact = config.redact;
    notes.push("redact -> audit.redact");
  }
  if (typeof config.retentionDays === "number") {
    audit.retentionDays = config.retentionDays;
    notes.push("retentionDays -> audit.retentionDays");
  }
  if (Array.isArray(config.allowlist)) {
    enforcement.allowedEgressDomains = config.allowlist;
    notes.push("allowlist -> enforcement.allowedEgressDomains");
  }
  for (const key of Object.keys(config)) {
    if (!known.has(key)) droppedKeys.push(key);
  }
  if (droppedKeys.length > 0) notes.push(`dropped unknown keys (review before applying): ${droppedKeys.join(", ")}`);
  if (Object.keys(enforcement).length > 0) migrated.enforcement = enforcement;
  if (Object.keys(audit).length > 0) migrated.audit = audit;
  notes.push("config version 1 -> 2");
  return { migrated, fromVersion, toVersion: 2, notes, droppedKeys };
}
