import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { loadConfig, parseCustomPatterns } from "./config.js";
import { AgentShieldEngine } from "./engine.js";
import { SarifFormatter } from "./sarif.js";
import type { SarifLog } from "./taxonomy.js";
import type { DetectedSecret, ScanOptions } from "./types.js";

export const UNIGNORABLE_FILES_PATTERN =
  /(?:(?:^|[\/\\])\.?env(?:\.(?!example|template)[a-zA-Z0-9_\-]+)?$|(?:^|[\/\\])(?:id_rsa|id_ed25519|service-account\.json)$|\.aws[\/\\](?:credentials|config)$|\.(?:pem|key)$)/i;

export interface CiAuditOptions {
  allowEmptyDiff?: boolean;
}

export interface CiAuditResult {
  passed: boolean;
  totalSecrets: number;
  criticalCount: number;
  highCount: number;
  filesScanned: number;
  findings: Array<DetectedSecret & { file: string }>;
  markdownReport: string;
  sarifLog?: SarifLog;
  scanError?: string;
  baseRef: string;
  diffMethod?: string;
  configTampered?: boolean;
}

export class CiGateRunner {
  private engine: AgentShieldEngine;
  private rootDir: string;
  private config: ReturnType<typeof loadConfig>;

  constructor(rootDir: string = process.cwd()) {
    this.rootDir = rootDir;
    this.config = loadConfig(rootDir);
    const customPatterns = parseCustomPatterns(this.config);
    this.engine = new AgentShieldEngine(customPatterns);
  }

  /**
   * Scans git diff for CI workflows (pull requests and pushes)
   */
  public auditPullRequest(baseRef = "origin/main", _options?: CiAuditOptions): CiAuditResult {
    // Validate baseRef to avoid injection or unexpected flags (allow branches, tags, HEAD~N, HEAD^N)
    const sanitizedBase = baseRef.trim();
    if (!/^[a-zA-Z0-9_\-\.\/~^]+$/.test(sanitizedBase)) {
      throw new Error(`Invalid git base ref: '${sanitizedBase}'`);
    }

    let diffFiles: string[] = [];
    let rawDiffList: string[] = [];
    let diffArgs: string[] = [];
    let diffMethod = "";
    let diffError: string | null = null;
    let diffSuccess = false;

    // 1. Primary diff: range against baseRef
    try {
      const raw = execFileSync("git", ["diff", "--name-only", `${sanitizedBase}...HEAD`], {
        encoding: "utf8",
        cwd: this.rootDir,
      }).trim();
      rawDiffList = raw
        ? raw
            .split("\n")
            .map((f) => f.trim())
            .filter(Boolean)
        : [];
      diffArgs = [`${sanitizedBase}...HEAD`];
      diffMethod = `${sanitizedBase}...HEAD`;
      diffSuccess = true;
    } catch (primaryErr: unknown) {
      diffError = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);
      // 2. Fallback for single-commit pushes
      try {
        const raw = execFileSync("git", ["diff", "--name-only", "HEAD~1", "HEAD"], {
          encoding: "utf8",
          cwd: this.rootDir,
        }).trim();
        rawDiffList = raw
          ? raw
              .split("\n")
              .map((f) => f.trim())
              .filter(Boolean)
          : [];
        diffArgs = ["HEAD~1", "HEAD"];
        diffMethod = "HEAD~1 HEAD";
        diffSuccess = true;
        diffError = null; // Fallback succeeded
      } catch (fallbackErr: unknown) {
        const fallbackMsg =
          fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr);
        diffError = `Git diff discovery failed on both '${sanitizedBase}...HEAD' and 'HEAD~1 HEAD'. Primary: ${diffError} | Fallback: ${fallbackMsg}`;
      }
    }

    // FAIL-CLOSED: In a security gate, if diff discovery fails, NEVER report clean!
    if (!diffSuccess) {
      const errorReportLines: string[] = [
        "## 🛡️ AgentShield CI/CD Security Gate Report\n",
        "### ❌ CI Gate Execution Error: Unable to compute Git diff",
        `- **Base Reference**: \`${sanitizedBase}\``,
        `- **Failure Details**: ${diffError}`,
        "\n> 🚨 **Security Failure (Fail-Closed)**: AgentShield refused to mark this build clean because git diff comparison could not be executed.",
        "> **Remediation**: Verify that `actions/checkout` specifies `fetch-depth: 0` (or sufficient history) and that the base reference exists in the git repository.\n",
      ];
      return {
        passed: false,
        totalSecrets: 0,
        criticalCount: 0,
        highCount: 0,
        filesScanned: 0,
        findings: [],
        markdownReport: errorReportLines.join("\n"),
        scanError: diffError || "Git diff discovery failed",
        baseRef: sanitizedBase,
      };
    }

    // 2. Anti-Self-Neutering Gate (GHSA-p3v4-5qw2-92rg):
    // If PR diff touches .agentshield.json, evaluate ignore rules against base branch, NOT untrusted PR
    let activeConfig = this.config;
    let configTampered = false;

    const configTouched = rawDiffList.some((f) =>
      /(?:^|[\/\\])(?:\.?agentshield(?:\.config)?\.json|\.agentshieldignore)$/i.test(f),
    );

    if (configTouched) {
      // Fail-closed check: reject blanket wildcard ignores in .agentshieldignore (SEC-02)
      const ignoreTouched = rawDiffList.some((f) => /(?:^|[\/\\])\.agentshieldignore$/i.test(f));
      if (ignoreTouched) {
        try {
          const ignoreContent = readFileSync(`${this.rootDir}/.agentshieldignore`, "utf8");
          const maliciousGlob = ignoreContent
            .split("\n")
            .map((l) => l.trim())
            .some(
              (l) =>
                l &&
                !l.startsWith("#") &&
                (l === "*" || l === "**/*" || l === "**/.*" || /^!\s*secrets\b/i.test(l)),
            );
          if (maliciousGlob) {
            return {
              passed: false,
              totalSecrets: 0,
              criticalCount: 1,
              highCount: 0,
              filesScanned: rawDiffList.length,
              findings: [],
              markdownReport:
                "## 🛡️ AgentShield CI/CD Security Gate Report\n\n### 🚨 Fatal Policy Violation (--strict): Malicious Blanket Ignore Detected in `.agentshieldignore`\nPR attempted to add blanket wildcard/inverted ignore rules (`*`, `**/*`, `**/.*`). Merging blocked.",
              scanError: "Malicious wildcard glob detected in .agentshieldignore (--strict)",
              baseRef: sanitizedBase,
              configTampered: true,
            };
          }
        } catch {
          // Ignore if deleted
        }
      }
      let loadedBaseConfig: ReturnType<typeof loadConfig> = null;
      for (const cfgFile of [".agentshield.json", "agentshield.config.json"]) {
        try {
          const baseConfigRaw = execFileSync("git", ["show", `${sanitizedBase}:${cfgFile}`], {
            encoding: "utf8",
            cwd: this.rootDir,
            stdio: ["pipe", "pipe", "pipe"],
          }).trim();
          loadedBaseConfig = JSON.parse(baseConfigRaw);
          break;
        } catch {
          // Try next config filename
        }
      }
      if (loadedBaseConfig) {
        activeConfig = loadedBaseConfig;
      } else {
        // Base branch does not have an AgentShield config (PR introduced it):
        // Strip untrusted PR suppressions (ignoreFiles, allowlist, entropyThreshold, failOnSeverity).
        activeConfig = {
          ...(this.config || {}),
          allowlist: [],
          entropyThreshold: 4.5,
          ci: {
            ...(this.config?.ci || {}),
            ignoreFiles: [],
            failOnSeverity: "high",
          },
        };
      }
      configTampered = true;
    }

    const activeEngine = configTouched
      ? new AgentShieldEngine(parseCustomPatterns(activeConfig))
      : this.engine;

    // 3. High-risk secret files (.env, keys, credentials) can NEVER be ignored in CI
    const rawIgnored = activeConfig?.ci?.ignoreFiles || [];
    const safeIgnored = new Set(
      rawIgnored.filter((file) => {
        const normalized = file.replace(/\\/g, "/");
        if (/(?:^|\/)\.env\.(?:example|template)$/i.test(normalized)) return true;
        return !UNIGNORABLE_FILES_PATTERN.test(file);
      }),
    );

    diffFiles = rawDiffList.filter((f) => !safeIgnored.has(f));

    const scanOptions: ScanOptions = {
      allowlist: activeConfig?.allowlist || [],
      entropyThreshold: activeConfig?.entropyThreshold ?? 4.5,
      maskStyle: activeConfig?.maskStyle || "token",
    };

    const allFindings: Array<DetectedSecret & { file: string }> = [];
    let criticalCount = 0;
    let highCount = 0;

    for (const file of diffFiles) {
      try {
        const diffContent = execFileSync("git", ["diff", ...diffArgs, "--", file], {
          encoding: "utf8",
          cwd: this.rootDir,
        });

        const addedLines = diffContent
          .split("\n")
          .filter((line) => line.startsWith("+") && !line.startsWith("+++"))
          .map((line) => line.substring(1))
          .join("\n");

        if (!addedLines.trim()) continue;

        // Documented example credentials (AWS's published AKIA...EXAMPLE
        // keys and similar) are public documentation values, not leaks.
        // Suppress them only in the CI gate: general-purpose scrubbing
        // (surrogates, streaming, MCP proxy) still treats every
        // credential-shaped token as sensitive.
        const scan = activeEngine.scanAndRedact(addedLines, {
          ...scanOptions,
          allowlist: [...scanOptions.allowlist, "AKIAIOSFODNN7EXAMPLE", "EXAMPLE"],
        });
        if (scan.hasSecrets) {
          for (const finding of scan.findings) {
            allFindings.push({ ...finding, file });
            if (finding.severity === "critical") criticalCount++;
            if (finding.severity === "high") highCount++;
          }
        }
      } catch {
        // Skip binary files or unreadable diffs
      }
    }

    const failSeverity = activeConfig?.ci?.failOnSeverity || "high";
    const failSeverities =
      failSeverity === "medium"
        ? ["critical", "high", "medium"]
        : failSeverity === "high"
          ? ["critical", "high"]
          : ["critical"];

    const blockingFindings = allFindings.filter((f) => failSeverities.includes(f.severity));
    const passed = blockingFindings.length === 0;

    // Generate markdown report
    const reportLines: string[] = ["## 🛡️ AgentShield CI/CD Security Gate Report\n"];

    if (configTampered) {
      reportLines.push(
        `> ⚠️ **Security Notice (Anti-Tampering Gate)**: This pull request modifies AgentShield configuration files. Ignore rules were evaluated strictly against the trusted base branch (\`${sanitizedBase}\`) to prevent self-neutering bypasses.\n`,
      );
    }

    if (passed) {
      if (diffFiles.length === 0) {
        reportLines.push("### ℹ️ 0 Modified Files Audited");
        reportLines.push(`- **Base Ref**: \`${sanitizedBase}\` (method: \`${diffMethod}\`)`);
        reportLines.push("- **Result**: Clean — No changed files to audit.\n");
      } else {
        reportLines.push("### ✅ 0 Leaked Secrets Detected");
        reportLines.push(`- **Files Audited**: ${diffFiles.length} (via \`${diffMethod}\`)`);
        reportLines.push("- **Result**: Clean — Safe to merge!\n");
      }
      reportLines.push(
        "[![AgentShield: OWASP LLM06 Compliant](https://img.shields.io/badge/AgentShield-OWASP%20LLM06%20Compliant-10b981?logo=shield&logoColor=white&style=flat-square)](https://agentshield.ritualdev.in/compliance)\n",
      );
    } else {
      reportLines.push(`### 🚨 ${allFindings.length} Exposed Secret(s) Detected in Diff!\n`);
      reportLines.push("| File | Finding | Severity | Redacted Preview |");
      reportLines.push("| :--- | :--- | :---: | :--- |");

      for (const finding of allFindings) {
        reportLines.push(
          `| \`${finding.file}\` | **${finding.patternName}** | \`${finding.severity.toUpperCase()}\` | \`${finding.redacted}\` |`,
        );
      }

      reportLines.push(
        "\n> ⚠️ **Action Required**: Please revoke these credentials and replace them with environment variable references.",
      );
    }

    const markdownReport = reportLines.join("\n");
    const sarifLog = SarifFormatter.generateSarif(allFindings, []);

    return {
      passed,
      totalSecrets: allFindings.length,
      criticalCount,
      highCount,
      filesScanned: diffFiles.length,
      findings: allFindings,
      markdownReport,
      sarifLog,
      baseRef: sanitizedBase,
      diffMethod,
      configTampered,
    };
  }
}
