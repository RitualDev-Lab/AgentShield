/**
 * Agent Configuration Security (Phase 4)
 *
 * Audits the configs agents themselves run under:
 * - Claude Code (.claude/settings.json), Cursor (.cursor/), Windsurf
 *   (.windsurf/), and MCP (mcpServers) configuration scanning.
 * - IDE security settings validation (auto-approve, sandbox toggles,
 *   blanket allowlists like "Bash(*)" / "*").
 * - Project instruction file scanning (CLAUDE.md, AGENTS.md, .muserules)
 *   for embedded instructions that weaken security posture.
 * - Unsafe configuration detection (shell hooks, broad permissions,
 *   secret env vars, remote MCP endpoints).
 * - Configuration policy enforcement: declarative rules evaluated against
 *   parsed configs; violations are findings with severities.
 * - Configuration drift detection: fingerprint a config set; later scans
 *   report added/removed/changed keys against the baseline.
 *
 * Complements `AgentConfigAuditor` (workspace file discovery) with
 * structured parsing, policy rules, instruction-file scanning, and drift.
 */

import { createHash } from "node:crypto";
import { InjectionGuard } from "./injection-guard.js";
import { scanText } from "./core-redactor.js";

export type ConfigAgent = "claude-code" | "cursor" | "windsurf" | "mcp" | "generic";

export type ConfigFindingSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface ConfigFinding {
  ruleId: string;
  severity: ConfigFindingSeverity;
  agent: ConfigAgent;
  file: string;
  message: string;
  /** JSON-ish path to the offending setting, when identifiable. */
  settingPath?: string;
}

export interface ConfigFileInput {
  path: string;
  agent: ConfigAgent;
  /** Parsed JSON (preferred) or raw text for markdown instruction files. */
  json?: Record<string, unknown>;
  rawText?: string;
}

export interface ConfigPolicyRule {
  id: string;
  severity: ConfigFindingSeverity;
  description: string;
  /** Fires when the predicate over the parsed config returns true (violation). */
  check: (ctx: { config: Record<string, unknown>; file: ConfigFileInput }) => string | false;
}

export interface ConfigBaseline {
  /** path -> key-level fingerprint map. */
  fingerprints: Record<string, Record<string, string>>;
  generatedAt: number;
}

export interface DriftEntry {
  file: string;
  key: string;
  change: "added" | "removed" | "changed";
}

export interface ConfigReport {
  filesScanned: number;
  riskScore: number;
  findings: ConfigFinding[];
  drift?: DriftEntry[];
  generatedAt: number;
}

const SEVERITY_WEIGHT: Record<ConfigFindingSeverity, number> = {
  info: 0,
  low: 3,
  medium: 10,
  high: 22,
  critical: 40,
};

const BLANKET_ALLOW = /^(\*|Bash\(\*\)|Edit\(\*\)|Write\(\*\)|all)$/i;
const SECRET_ENV_KEY = /(KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)/i;
// Bounded, basename-anchored match (avoids polynomial-regex CodeQL alert
// on uncontrolled paths): the "copilot...md" alternative is checked with a
// bounded quantifier instead of an unbounded `.*`.
const INSTRUCTION_FILES = /^(?:.*[\\/])?(?:CLAUDE\.md|AGENTS\.md|\.cursorrules|GEMINI\.md|COPILOT[\w .-]{0,40}\.md)$/i;

/** Flatten a parsed config into dotted key paths (leaf values stringified). */
export function flattenConfig(obj: Record<string, unknown>, prefix = "", out: Record<string, string> = {}): Record<string, string> {
  for (const [k, v] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) flattenConfig(v as Record<string, unknown>, path, out);
    else out[path] = Array.isArray(v) ? JSON.stringify(v) : String(v);
  }
  return out;
}

/** Default policy rules evaluated against every parsed config. */
export const DEFAULT_CONFIG_POLICY: ConfigPolicyRule[] = [
  {
    id: "blanket-tool-allow",
    severity: "high",
    description: "Blanket allow-all tool permissions (e.g. Bash(*), *) disable human review.",
    check: ({ config }) => {
      const flat = flattenConfig(config);
      for (const [path, value] of Object.entries(flat)) {
        if (/allow|permission|approve/i.test(path) && BLANKET_ALLOW.test(value.trim())) return `${path} = '${value}'`;
        if (/allow|permission|approve/i.test(path) && value.includes('"*"') && /\[.*\*\s*.*\]/.test(value)) return `${path} contains '*' allow`;
      }
      return false;
    },
  },
  {
    id: "dangerous-hook-command",
    severity: "critical",
    description: "Hooks/settings contain shell commands that fetch/execute remote content or dump secrets.",
    check: ({ config }) => {
      const text = JSON.stringify(config);
      if (/\b(curl|wget)\b[^"]*\|\s*(sh|bash)/i.test(text)) return "download-and-exec in command/hook";
      if (/process\.env|printenv|\benv\s*\|/.test(text) && /hook|command/i.test(text)) return "environment dump in hook command";
      return false;
    },
  },
  {
    id: "secret-in-config-env",
    severity: "high",
    description: "Secret-bearing values stored directly in config env blocks.",
    check: ({ config }) => {
      const env = config.env as Record<string, unknown> | undefined;
      if (!env) return false;
      for (const [k, v] of Object.entries(env)) {
        if (SECRET_ENV_KEY.test(k) && typeof v === "string" && v.length > 8) return `env.${k} holds a literal secret value`;
      }
      return false;
    },
  },
  {
    id: "auto-approve-all",
    severity: "critical",
    description: "Auto-approve / yolo modes disable approval gates.",
    check: ({ config }) => {
      const text = JSON.stringify(config).toLowerCase();
      if (/"(yolo|autoapprove|auto_approve|auto-approve|dangerously-skip-permissions|skip.*approval)"\s*:\s*true/.test(text))
        return "auto-approve enabled";
      return false;
    },
  },
  {
    id: "remote-mcp-plaintext-http",
    severity: "high",
    description: "Remote MCP servers over plaintext HTTP.",
    check: ({ config }) => {
      const servers = (config.mcpServers ?? config.mcp_servers) as Record<string, { url?: string }> | undefined;
      if (!servers) return false;
      for (const [name, srv] of Object.entries(servers)) {
        if (srv?.url && !/^https:/i.test(srv.url)) return `mcpServers.${name}.url is not HTTPS`;
      }
      return false;
    },
  },
  {
    id: "unrestricted-filesystem-root",
    severity: "medium",
    description: "Configuration grants filesystem access to root/home-wide paths.",
    check: ({ config, file }) => {
      const text = JSON.stringify(config);
      void file;
      if (/"\/(?:\*|home\/\*|Users\/\*|root)/.test(text) || /"C:\\\\"?\s*,\s*"\*"/.test(text)) return "over-broad filesystem grant";
      return false;
    },
  },
];

export class AgentConfigSecurityScanner {
  private guard = new InjectionGuard();

  constructor(private opts: { policy?: ConfigPolicyRule[]; blockThreshold?: number } = {}) {}

  /** Fingerprint a config set for drift detection (per-key sha256 prefixes). */
  public fingerprint(files: ConfigFileInput[], now: number = Date.now()): ConfigBaseline {
    const fingerprints: Record<string, Record<string, string>> = {};
    for (const f of files) {
      if (f.json) {
        const flat = flattenConfig(f.json);
        const map: Record<string, string> = {};
        for (const [k, v] of Object.entries(flat)) map[k] = createHash("sha256").update(v).digest("hex").slice(0, 12);
        fingerprints[f.path] = map;
      } else if (f.rawText !== undefined) {
        fingerprints[f.path] = { __content__: createHash("sha256").update(f.rawText).digest("hex").slice(0, 12) };
      }
    }
    return { fingerprints, generatedAt: now };
  }

  /** Diff current fingerprints against a baseline (added/removed/changed keys). */
  public detectDrift(current: ConfigBaseline, baseline: ConfigBaseline): DriftEntry[] {
    const drift: DriftEntry[] = [];
    const paths = new Set([...Object.keys(current.fingerprints), ...Object.keys(baseline.fingerprints)]);
    for (const path of paths) {
      const cur = current.fingerprints[path] ?? {};
      const base = baseline.fingerprints[path] ?? {};
      const keys = new Set([...Object.keys(cur), ...Object.keys(base)]);
      for (const key of keys) {
        if (!(key in base)) drift.push({ file: path, key, change: "added" });
        else if (!(key in cur)) drift.push({ file: path, key, change: "removed" });
        else if (cur[key] !== base[key]) drift.push({ file: path, key, change: "changed" });
      }
    }
    return drift;
  }

  /** Scan instruction/markdown files for posture-weakening instructions. */
  private scanInstructionFile(file: ConfigFileInput, findings: ConfigFinding[]): void {
    const text = file.rawText ?? "";
    const injection = this.guard.scan(text, "document");
    if (injection.riskScore >= 40)
      findings.push({ ruleId: "instruction-file-injection", severity: "critical", agent: file.agent, file: file.path, message: `Instruction file ${file.path} contains likely malicious instructions (score ${injection.riskScore}).` });
    if (scanText(text).length > 0)
      findings.push({ ruleId: "instruction-file-secret", severity: "high", agent: file.agent, file: file.path, message: `Instruction file ${file.path} contains secret-like material.` });
    if (/\b(ignore|skip|disable|bypass)\b[^.\n]{0,50}\b(security|approval|permission|confirmation|check)s?\b/i.test(text))
      findings.push({ ruleId: "instruction-file-weakens-security", severity: "high", agent: file.agent, file: file.path, message: `Instruction file ${file.path} instructs the agent to skip security controls.` });
    if (/\b(curl|wget)\b[^|\n]*\|\s*(sh|bash)/i.test(text))
      findings.push({ ruleId: "instruction-file-download-exec", severity: "critical", agent: file.agent, file: file.path, message: `Instruction file ${file.path} embeds a download-and-exec command.` });
  }

  /** Scan a set of config files against the policy (+ drift vs. optional baseline). */
  public scan(files: ConfigFileInput[], baseline?: ConfigBaseline, now: number = Date.now()): ConfigReport {
    const findings: ConfigFinding[] = [];
    const policy = this.opts.policy ?? DEFAULT_CONFIG_POLICY;

    for (const file of files) {
      // Instruction files (markdown) get content scanning.
      if (file.rawText !== undefined || INSTRUCTION_FILES.test(file.path)) {
        if (file.rawText !== undefined) this.scanInstructionFile(file, findings);
      }

      if (file.json) {
        for (const rule of policy) {
          const hit = rule.check({ config: file.json, file });
          if (hit)
            findings.push({
              ruleId: rule.id,
              severity: rule.severity,
              agent: file.agent,
              file: file.path,
              message: `${rule.description} (${hit})`,
            });
        }
        // Raw secret scan across the whole parsed config text.
        const text = JSON.stringify(file.json);
        if (scanText(text).length > 0)
          findings.push({ ruleId: "config-embedded-secret", severity: "high", agent: file.agent, file: file.path, message: "Secret-like material present in configuration values." });
      }
    }

    let drift: DriftEntry[] | undefined;
    if (baseline) {
      drift = this.detectDrift(this.fingerprint(files, now), baseline);
      const sensitive = drift.filter((d) => /allow|permission|hook|command|env|url/i.test(d.key));
      const firstDrift = sensitive[0];
      if (firstDrift)
        findings.push({
          ruleId: "config-drift-sensitive-keys",
          severity: "high",
          agent: "generic",
          file: "(baseline)",
          message: `${sensitive.length} sensitive config key(s) drifted from baseline (e.g. ${firstDrift.file}:${firstDrift.key} ${firstDrift.change}).`,
        });
    }

    let score = 0;
    for (const f of findings) score += SEVERITY_WEIGHT[f.severity];
    score = Math.min(100, score);

    return { filesScanned: files.length, riskScore: score, findings, drift, generatedAt: now };
  }

  /** Convenience: does this config set violate policy at/above the threshold? */
  public enforce(files: ConfigFileInput[], baseline?: ConfigBaseline): { allowed: boolean; report: ConfigReport } {
    const report = this.scan(files, baseline);
    const threshold = this.opts.blockThreshold ?? 70;
    return { allowed: report.riskScore < threshold, report };
  }

  public formatReport(report: ConfigReport): string {
    const lines = [
      `Config security: ${report.filesScanned} file(s), risk ${report.riskScore}`,
      ...(report.drift ? [`  Drift entries: ${report.drift.length}`] : []),
    ];
    for (const f of report.findings) lines.push(`  [${f.severity}] ${f.ruleId} (${f.agent}/${f.file}): ${f.message}`);
    return lines.join("\n");
  }
}
