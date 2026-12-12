/**
 * GitHub & CI/CD Security Pipelines (Phase 6 — Feature 27)
 *
 * One pipeline engine, two CI dialects:
 * - `runPipeline` executes the security gates in order and produces a
 *   deterministic pass/fail + audit report:
 *   1. policy validation (scoped policies: conflicts + enforcement)
 *   2. dependency security (Phase 4 scanner over an injected manifest)
 *   3. agent configuration checks (all detected integrations)
 *   4. secret scan of the diff (existing CiGateRunner seam)
 *   5. security regression gate (Phase 1 scenario suite)
 * - GitHub Actions + GitLab CI YAML generators emit ready-to-commit
 *   workflows that call the same CLI commands (`agentshield ci run ...`),
 *   so local and CI behavior cannot drift.
 * - `buildAuditReport` renders the CI audit report (Markdown + JSON).
 *
 * Engine-level (transport-independent): secret-diff scanning is injected
 * as a function so tests stay hermetic; the CLI wires the real git diff.
 */

import { AgentConfigSecurityScanner, type ConfigFileInput } from "./config-security.js";
import { DependencySecurityScanner, type PackageDependency } from "./dependency-security.js";
import { IntegrationRegistry } from "./integrations.js";
import type { PolicyManager } from "./policy-management.js";
import { runSecurityRegressionSuite } from "./security-regression.js";

export type PipelineStageId = "policy-validation" | "dependency-security" | "agent-configuration" | "secret-scan" | "regression-gate";
export type StageStatus = "pass" | "fail" | "skipped";

export interface PipelineStageResult {
  stage: PipelineStageId;
  status: StageStatus;
  /** Findings summary lines (empty on clean pass). */
  findings: string[];
  durationMs: number;
}

export interface PipelineConfig {
  orgId?: string;
  /** Fail the pipeline when a stage reports findings at/above this severity. */
  failOnSeverity?: "critical" | "high" | "medium";
  /** Skip the (slower) regression gate — explicit opt-out, reported as skipped. */
  skipRegressionGate?: boolean;
  /** Injected secret-diff scan (CLI wires git diff; absent = skipped). */
  secretScan?: () => { passed: boolean; findings: string[]; filesScanned: number };
}

export interface PipelineResult {
  passed: boolean;
  stages: PipelineStageResult[];
  generatedAt: number;
  mode: "github-actions" | "gitlab-ci" | "local";
}

export interface PipelineDeps {
  workspaceRoot: string;
  policies?: PolicyManager;
  /** Phase 4 dependency set (PackageDependency[]). */
  dependencyManifest?: PackageDependency[];
  configFiles?: ConfigFileInput[];
}

const SEVERITY_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function meetsThreshold(severity: string, threshold: string): boolean {
  return (SEVERITY_RANK[severity] ?? 0) >= (SEVERITY_RANK[threshold] ?? 3);
}

export class CicdPipeline {
  constructor(private deps: PipelineDeps) {}

  private stagePolicyValidation(cfg: PipelineConfig): PipelineStageResult {
    const started = Date.now();
    if (!this.deps.policies || !cfg.orgId) {
      return { stage: "policy-validation", status: "skipped", findings: ["no PolicyManager/org configured"], durationMs: 0 };
    }
    const findings = this.deps.policies.detectConflicts(cfg.orgId).map((c) => `${c.scopeOverlap}: ${c.message}`);
    // Enforcement: any policy with a never-deployed target is a warning-level note, not a failure.
    return {
      stage: "policy-validation",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
      durationMs: Date.now() - started,
    };
  }

  private stageDependencySecurity(cfg: PipelineConfig): PipelineStageResult {
    const started = Date.now();
    if (!this.deps.dependencyManifest) {
      return { stage: "dependency-security", status: "skipped", findings: ["no dependency manifest provided"], durationMs: 0 };
    }
    const threshold = cfg.failOnSeverity ?? "high";
    const scanner = new DependencySecurityScanner();
    const report = scanner.scan(this.deps.dependencyManifest);
    const findings = report.findings
      .filter((f) => meetsThreshold(f.severity, threshold))
      .map((f) => `[${f.severity}] ${f.packageName}: ${f.message}`);
    return {
      stage: "dependency-security",
      status: findings.length > 0 ? "fail" : "pass",
      findings,
      durationMs: Date.now() - started,
    };
  }

  private stageAgentConfiguration(cfg: PipelineConfig): PipelineStageResult {
    const started = Date.now();
    const threshold = cfg.failOnSeverity ?? "high";
    const findings: string[] = [];
    // Explicit config files, if provided.
    if (this.deps.configFiles && this.deps.configFiles.length > 0) {
      const scanner = new AgentConfigSecurityScanner();
      const report = scanner.scan(this.deps.configFiles);
      for (const f of report.findings) {
        if (meetsThreshold(f.severity, threshold)) findings.push(`[${f.severity}] ${f.file}: ${f.message}`);
      }
    }
    // Detected integrations in the workspace.
    const registry = new IntegrationRegistry(this.deps.workspaceRoot);
    for (const report of registry.securityReport()) {
      for (const f of report.findings) {
        if (meetsThreshold(f.severity, threshold)) findings.push(`[${f.severity}] ${report.agentId}: ${f.message}`);
      }
      for (const note of report.adapterNotes) {
        if (!note.includes("not present") && !note.includes("lacks")) findings.push(`[info] ${report.agentId}: ${note}`);
      }
    }
    return {
      stage: "agent-configuration",
      status: findings.some((f) => !f.startsWith("[info]")) ? "fail" : "pass",
      findings,
      durationMs: Date.now() - started,
    };
  }

  private stageSecretScan(cfg: PipelineConfig): PipelineStageResult {
    const started = Date.now();
    if (!cfg.secretScan) {
      return { stage: "secret-scan", status: "skipped", findings: ["no secret-scan function injected (CLI wires git diff)"], durationMs: 0 };
    }
    const scan = cfg.secretScan();
    return {
      stage: "secret-scan",
      status: scan.passed ? "pass" : "fail",
      findings: scan.findings,
      durationMs: Date.now() - started,
    };
  }

  private stageRegressionGate(cfg: PipelineConfig): PipelineStageResult {
    const started = Date.now();
    if (cfg.skipRegressionGate) {
      return { stage: "regression-gate", status: "skipped", findings: ["skipped by config (skipRegressionGate)"], durationMs: 0 };
    }
    const report = runSecurityRegressionSuite();
    const failed = report.results.filter((r) => !r.passed);
    return {
      stage: "regression-gate",
      status: failed.length === 0 ? "pass" : "fail",
      findings: failed.map((r) => `scenario '${r.id}' failed: ${r.detail}`),
      durationMs: Date.now() - started,
    };
  }

  /** Run the full pipeline. `passed` is true iff no stage failed. */
  public run(cfg: PipelineConfig = {}, mode: PipelineResult["mode"] = "local", now: number = Date.now()): PipelineResult {
    const stages = [
      this.stagePolicyValidation(cfg),
      this.stageDependencySecurity(cfg),
      this.stageAgentConfiguration(cfg),
      this.stageSecretScan(cfg),
      this.stageRegressionGate(cfg),
    ];
    return {
      passed: stages.every((s) => s.status !== "fail"),
      stages,
      generatedAt: now,
      mode,
    };
  }
}

/** Render the CI audit report (Markdown section + machine JSON). */
export function buildAuditReport(result: PipelineResult): { markdown: string; json: PipelineResult } {
  const lines: string[] = [
    `# AgentShield CI Security Audit (${result.mode})`,
    `Generated: ${new Date(result.generatedAt).toISOString()}`,
    `Result: ${result.passed ? "PASS" : "FAIL"}`,
    "",
  ];
  for (const s of result.stages) {
    lines.push(`## ${s.stage} — ${s.status} (${s.durationMs}ms)`);
    if (s.findings.length === 0) lines.push("- clean");
    else for (const f of s.findings) lines.push(`- ${f}`);
    lines.push("");
  }
  return { markdown: lines.join("\n"), json: result };
}

// ---------------------------------------------------------------------------
// Workflow generators (GitHub Actions + GitLab CI)
// ---------------------------------------------------------------------------

export interface WorkflowOptions {
  /** CLI ref to install in CI (default: latest published package). */
  packageRef?: string;
  failOnSeverity?: "critical" | "high" | "medium";
  orgId?: string;
}

export function generateGitHubActionsWorkflow(opts: WorkflowOptions = {}): string {
  const pkg = opts.packageRef ?? "@ritualdev-lab/agentshield@latest";
  const sev = opts.failOnSeverity ?? "high";
  return [
    "name: AgentShield Security",
    "on:",
    "  pull_request:",
    "    branches: [main]",
    "  push:",
    "    branches: [main]",
    "permissions:",
    "  contents: read",
    "  pull-requests: write",
    "jobs:",
    "  agentshield:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "        with:",
    "          fetch-depth: 0",
    "      - uses: actions/setup-node@v4",
    "        with:",
    "          node-version: '22'",
    `      - run: npm install -g ${pkg}`,
    "      - name: Policy, dependency & agent-config checks",
    `        run: agentshield ci run --fail-on ${sev}${opts.orgId ? ` --org ${opts.orgId}` : ""}`,
    "      - name: Secret diff gate (SARIF)",
    "        run: agentshield ci --sarif .agentshield.sarif",
    "      - uses: github/codeql-action/upload-sarif@v3",
    "        if: always()",
    "        continue-on-error: true",
    "        with:",
    "          sarif_file: .agentshield.sarif",
    "",
  ].join("\n");
}

export function generateGitLabCiWorkflow(opts: WorkflowOptions = {}): string {
  const pkg = opts.packageRef ?? "@ritualdev-lab/agentshield@latest";
  const sev = opts.failOnSeverity ?? "high";
  return [
    "# AgentShield GitLab CI security pipeline",
    "stages:",
    "  - security",
    "",
    "agentshield:",
    "  stage: security",
    "  image: node:22",
    "  rules:",
    "    - if: $CI_PIPELINE_SOURCE == 'merge_request_event'",
    "    - if: $CI_COMMIT_BRANCH == 'main'",
    "  before_script:",
    `    - npm install -g ${pkg}`,
    "  script:",
    `    - agentshield ci run --fail-on ${sev}${opts.orgId ? ` --org ${opts.orgId}` : ""}`,
    "    - agentshield ci --sarif gl-Agentshield.sarif",
    "  artifacts:",
    "    when: always",
    "    paths:",
    "      - gl-Agentshield.sarif",
    "    reports:",
    "      sast: gl-Agentshield.sarif",
    "",
  ].join("\n");
}
