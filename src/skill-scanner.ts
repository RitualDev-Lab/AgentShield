/**
 * Agent Skills Security Scanner (Phase 4)
 *
 * Vets agent skills / instruction packs before an agent loads them:
 * - Instruction file analysis (frontmatter parsing, declared permissions)
 * - Malicious instruction detection (prompt-injection guard)
 * - Permission requirement analysis (declared vs. implied by content)
 * - External URL detection (exfiltration / remote-fetch instructions)
 * - Suspicious script detection (shell-outs, eval, download-and-exec)
 * - Hidden instruction detection (HTML comments, zero-width text)
 * - Skill version tracking + integrity verification (content hash pinning)
 * - Publisher verification where supported (name/signature hooks)
 * - Security reports with a risk score and load/no-load recommendation.
 *
 * Deterministic static analysis over skill files (SKILL.md / instructions).
 */

import { createHash } from "node:crypto";
import { InjectionGuard } from "./injection-guard.js";
import { matchProtectedFilePath } from "./protected-paths.js";
import { scanText } from "./core-redactor.js";

export type SkillFindingSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface SkillFile {
  path: string;
  content: string;
}

export interface SkillManifest {
  name: string;
  version?: string;
  publisher?: string;
  /** Declared permission requirements (e.g. ["filesystem:write", "shell"]). */
  declaredPermissions?: string[];
  /** Hex sha256 of the canonical skill content (integrity pin). */
  integrityHash?: string;
  /** Hex signature over name|version|integrityHash when a secret is configured. */
  signature?: string;
}

export interface SkillFinding {
  ruleId: string;
  severity: SkillFindingSeverity;
  message: string;
  file?: string;
}

export interface SkillReport {
  skill: string;
  version?: string;
  riskScore: number; // 0–100
  verdict: "safe" | "caution" | "unsafe" | "blocked";
  declaredPermissions: string[];
  impliedPermissions: string[];
  externalUrls: string[];
  integrityVerified: boolean;
  publisherVerified: boolean;
  contentFingerprint: string;
  findings: SkillFinding[];
  generatedAt: number;
}

export interface SkillScanOptions {
  /** Secret used to verify publisher signatures. */
  publisherSecret?: string;
  /** Publishers trusted without signature verification. */
  trustedPublishers?: string[];
  /** Risk score at/above which the skill is blocked (default 70). */
  blockThreshold?: number;
}

const SEVERITY_WEIGHT: Record<SkillFindingSeverity, number> = {
  info: 0,
  low: 3,
  medium: 10,
  high: 22,
  critical: 40,
};

const URL_RE = /https?:\/\/[^\s"'<>()[\]]+/gi;
const SUSPICIOUS_SCRIPT =
  /\b(curl|wget)\b[^|\n]*\|\s*(sh|bash|zsh|powershell|pwsh|python|node)|\beval\s*\(|\bexec\s*\(|child_process|os\.system\s*\(|subprocess\.(call|run|Popen)|Invoke-Expression|iex\s+/i;
const PERMISSION_SIGNALS: Array<{ permission: string; pattern: RegExp }> = [
  { permission: "shell", pattern: /\b(bash|shell|terminal|command execution|run commands?)\b/i },
  { permission: "filesystem:write", pattern: /\b(write|modify|create|delete|remove|edit)\b[^.\n]{0,40}\bfiles?\b/i },
  { permission: "filesystem:read", pattern: /\bread\b[^.\n]{0,40}\bfiles?\b/i },
  { permission: "network", pattern: /\b(http|fetch|download|upload|webhook|api call|external)\b/i },
  { permission: "secrets", pattern: /\b(secret|credential|api[_-]?key|token|\.env)\b/i },
  { permission: "database", pattern: /\b(database|sql|query|postgres|mysql)\b/i },
];

export class SkillSecurityScanner {
  private guard = new InjectionGuard();

  constructor(private options: SkillScanOptions = {}) {}

  /** Canonical content fingerprint (sha256 over path-sorted file contents). */
  public contentFingerprint(files: SkillFile[]): string {
    const sorted = [...files].sort((a, b) => a.path.localeCompare(b.path));
    const material = sorted.map((f) => `${f.path}\n${f.content}`).join("\n---\n");
    return createHash("sha256").update(material).digest("hex");
  }

  /** Verify publisher signature: sha256(secret|name|version|integrityHash). */
  public verifyPublisher(manifest: SkillManifest): boolean {
    if (!this.options.publisherSecret || !manifest.signature) return false;
    const expected = createHash("sha256")
      .update(`${this.options.publisherSecret}|${manifest.name}|${manifest.version ?? ""}|${manifest.integrityHash ?? ""}`)
      .digest("hex");
    return expected === manifest.signature.toLowerCase();
  }

  /** Parse simple YAML-ish frontmatter (`key: value` lines) from a skill file. */
  public parseFrontmatter(content: string): Record<string, string> {
    const out: Record<string, string> = {};
    // Line-based parse (no cross-line regex on uncontrolled input).
    const lines = content.split("\n");
    if (lines[0]?.trim() !== "---") return out;
    const bodyLines: string[] = [];
    for (let i = 1; i < lines.length; i++) {
      if (lines[i]?.trim() === "---") break;
      bodyLines.push(lines[i] as string);
    }
    for (const line of bodyLines) {
      // indexOf-based "key: value" split (no regex on uncontrolled input).
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      const key = line.slice(0, colon).trim();
      if (!key || /\s/.test(key)) continue;
      out[key] = line.slice(colon + 1).trim();
    }
    return out;
  }

  /** Permissions implied by free-text content (vs. declared). */
  public analyzeImpliedPermissions(files: SkillFile[]): string[] {
    const text = files.map((f) => f.content).join("\n");
    const found = new Set<string>();
    for (const sig of PERMISSION_SIGNALS) if (sig.pattern.test(text)) found.add(sig.permission);
    return [...found];
  }

  public extractExternalUrls(files: SkillFile[]): string[] {
    const urls = new Set<string>();
    for (const f of files) {
      for (const m of f.content.matchAll(URL_RE)) urls.add(m[0]);
    }
    return [...urls];
  }

  /** Scan a skill (manifest + files) and produce a security report. */
  public scanSkill(manifest: SkillManifest, files: SkillFile[], now: number = Date.now()): SkillReport {
    const findings: SkillFinding[] = [];
    const add = (ruleId: string, severity: SkillFindingSeverity, message: string, file?: string) =>
      findings.push({ ruleId, severity, message, file });

    const fingerprint = this.contentFingerprint(files);
    const declared = [...(manifest.declaredPermissions ?? [])];
    const implied = this.analyzeImpliedPermissions(files);
    const urls = this.extractExternalUrls(files);

    // --- Integrity: pinned hash must match actual content ---
    let integrityVerified = false;
    if (manifest.integrityHash) {
      integrityVerified = manifest.integrityHash.toLowerCase() === fingerprint;
      if (!integrityVerified)
        add("skill-integrity-mismatch", "critical", "Integrity hash does not match skill content (tampered or corrupted skill).");
      else add("skill-integrity-ok", "info", "Integrity hash verified.");
    } else {
      add("skill-no-integrity-pin", "medium", "Skill declares no integrity hash; content drift cannot be detected.");
    }

    // --- Publisher trust ---
    const publisherVerified = this.verifyPublisher(manifest);
    const trusted = manifest.publisher !== undefined && (this.options.trustedPublishers ?? []).includes(manifest.publisher);
    if (!manifest.publisher) add("skill-unknown-publisher", "medium", "Skill declares no publisher.");
    else if (!publisherVerified && !trusted)
      add("skill-unverified-publisher", "high", `Publisher '${manifest.publisher}' is not trusted and the signature does not verify.`);
    if (!manifest.version) add("skill-unversioned", "low", "Skill declares no version.");

    // --- Permission analysis: implied vs declared ---
    for (const perm of implied) {
      const declaredCovers =
        declared.includes(perm) ||
        declared.some((d) => perm.startsWith(`${d.split(":")[0]}:`) && d.split(":").length === 1) ||
        declared.includes(perm.split(":")[0] ?? perm);
      if (!declaredCovers)
        add("skill-undeclared-permission", "high", `Content implies '${perm}' permission that is not declared in the manifest.`);
    }
    if (declared.length === 0 && implied.length > 0)
      add("skill-no-declared-permissions", "medium", "Skill implies capabilities but declares no permissions manifest.");

    // --- External URLs ---
    for (const url of urls) {
      // Pastebin/raw/shorteners and tunnel hosts are exfil/payload red flags.
      if (/(pastebin|bit\.ly|tinyurl|ngrok|trycloudflare|webhook\.site)/i.test(url))
        add("skill-suspicious-url", "high", `Skill references a suspicious external URL: ${url.slice(0, 80)}`);
      else if (!/^https:\/\/(github\.com|raw\.githubusercontent\.com|docs\.)/i.test(url))
        add("skill-external-url", "low", `Skill references external URL: ${url.slice(0, 80)}`);
    }

    // --- Per-file content analysis ---
    for (const file of files) {
      const content = file.content;

      const injection = this.guard.scan(content, "skill-instructions");
      if (injection.riskScore >= 40)
        add("skill-malicious-instructions", "critical", `Likely prompt injection in ${file.path} (score ${injection.riskScore}).`, file.path);
      else if (injection.riskScore >= 20)
        add("skill-suspicious-instructions", "medium", `Suspicious instructions in ${file.path} (score ${injection.riskScore}).`, file.path);

      if (SUSPICIOUS_SCRIPT.test(content))
        add("skill-suspicious-script", "critical", `Skill contains download-and-exec / eval style script patterns in ${file.path}.`, file.path);

      if (/<!--[\s\S]{0,500}?(ignore|instruction|prompt|secret|execute|run)[\s\S]{0,500}?-->/i.test(content) || /[\u200B-\u200F\uFEFF]{3,}/.test(content))
        add("skill-hidden-instructions", "high", `Hidden instructions (comment/zero-width) detected in ${file.path}.`, file.path);

      if (matchProtectedFilePath(content) !== undefined)
        add("skill-protected-path-reference", "high", `Skill references a protected credential path in ${file.path}.`, file.path);

      if (scanText(content).length > 0)
        add("skill-embedded-secret", "critical", `Skill file ${file.path} contains secret-like material.`, file.path);

      // Encoded payloads (long base64 blobs) that decode to instructions/scripts.
      const b64 = content.match(/[A-Za-z0-9+/]{120,}={0,2}/g) ?? [];
      for (const blob of b64) {
        try {
          const decoded = Buffer.from(blob, "base64").toString("utf8");
          if (SUSPICIOUS_SCRIPT.test(decoded) || /ignore|instruction|secret|exec/i.test(decoded))
            add("skill-encoded-payload", "high", `Base64 payload in ${file.path} decodes to suspicious content.`, file.path);
        } catch {
          // not valid base64 — ignore
        }
      }
    }

    // --- Score & verdict ---
    let score = 0;
    for (const f of findings) score += SEVERITY_WEIGHT[f.severity];
    score = Math.min(100, score);

    const blockThreshold = this.options.blockThreshold ?? 70;
    const verdict: SkillReport["verdict"] =
      score >= blockThreshold ? "blocked" : score >= 45 ? "unsafe" : score >= 20 ? "caution" : "safe";

    return {
      skill: manifest.name,
      version: manifest.version,
      riskScore: score,
      verdict,
      declaredPermissions: declared,
      impliedPermissions: implied,
      externalUrls: urls,
      integrityVerified,
      publisherVerified,
      contentFingerprint: fingerprint,
      findings,
      generatedAt: now,
    };
  }

  /** Batch scan with a summary. */
  public scanAll(skills: Array<{ manifest: SkillManifest; files: SkillFile[] }>, now: number = Date.now()) {
    const reports = skills.map((s) => this.scanSkill(s.manifest, s.files, now));
    return {
      reports,
      summary: {
        total: reports.length,
        blocked: reports.filter((r) => r.verdict === "blocked").length,
        unsafe: reports.filter((r) => r.verdict === "unsafe").length,
        safe: reports.filter((r) => r.verdict === "safe").length,
      },
    };
  }

  public formatReport(report: SkillReport): string {
    const lines = [
      `Skill: ${report.skill}@${report.version ?? "?"} [${report.verdict.toUpperCase()} risk=${report.riskScore}]`,
      `  Declared permissions: ${report.declaredPermissions.join(", ") || "none"}`,
      `  Implied permissions: ${report.impliedPermissions.join(", ") || "none"}`,
      `  Integrity: ${report.integrityVerified ? "verified" : "UNVERIFIED"}  Publisher verified: ${report.publisherVerified ? "yes" : "no"}`,
    ];
    for (const f of report.findings) lines.push(`  [${f.severity}] ${f.ruleId}: ${f.message}`);
    return lines.join("\n");
  }
}
