/**
 * Dependency and Package Security (Phase 4)
 *
 * Secures what agents install and load:
 * - Package vulnerability scanning (against a bundled advisory feed seam;
 *   bring your own feed via `advisoryFeed` — no network calls here)
 * - Dependency version verification (exact-pin / range hygiene)
 * - Package integrity checks (sha512/sha1 hashes when present)
 * - Lockfile verification (lockfile present? versions consistent?)
 * - Suspicious installation script detection (pre/postinstall abuse)
 * - Typosquatting detection (edit-distance vs. popular package names)
 * - Dependency risk analysis (install scripts, deep trees, unpinned)
 * - Package publisher information (maintainer/trust signals)
 * - SBOM generation (CycloneDX-shaped JSON)
 * - Vulnerability reporting with severity + fix guidance.
 *
 * Deterministic and offline: advisory matching is injected, so CI results
 * are reproducible without network access.
 */

export type DependencyEcosystem = "npm" | "pypi" | "generic";

export type PackageFindingSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface PackageDependency {
  name: string;
  version: string;
  /** Declared range from the manifest ("^1.2.3", "*", "latest", null = workspace). */
  range?: string;
  ecosystem: DependencyEcosystem;
  /** Integrity hash from the lockfile (e.g. "sha512-..."). */
  integrity?: string;
  /** Install scripts declared by the package (preinstall/install/postinstall). */
  installScripts?: string[];
  /** Publisher/maintainer identity when known. */
  publisher?: string;
  /** Direct dependency of the project (vs. transitive). */
  direct?: boolean;
  /** Depth in the dependency tree (0 = direct root dep). */
  depth?: number;
}

export interface Advisory {
  id: string;
  packageName: string;
  ecosystem: DependencyEcosystem;
  /** Semver-ish range affected, e.g. "<1.2.3" or ">=2.0.0 <2.0.5". Simple comparators only. */
  vulnerableRange: string;
  severity: PackageFindingSeverity;
  title: string;
  fixedIn?: string;
}

export interface PackageFinding {
  ruleId: string;
  severity: PackageFindingSeverity;
  packageName: string;
  message: string;
}

export interface DependencyReport {
  totalPackages: number;
  riskScore: number; // 0–100 aggregate
  findings: PackageFinding[];
  vulnerabilities: Array<{ advisory: Advisory; packageName: string; installedVersion: string }>;
  /** Per-package risk index for prioritization. */
  packageRisk: Array<{ name: string; ecosystem: DependencyEcosystem; risk: number }>;
  generatedAt: number;
}

export interface DependencyScanOptions {
  /** Advisory feed (injected; empty = vuln scan reports "no feed" instead of silently passing). */
  advisories?: Advisory[];
  /** Popular package names for typosquat detection (per ecosystem merged). */
  popularPackages?: string[];
  /** Lockfile was present and parsed for this scan. */
  lockfilePresent?: boolean;
  /** Lockfile versions matched manifest ranges. */
  lockfileConsistent?: boolean;
  blockThreshold?: number;
}

const SEVERITY_WEIGHT: Record<PackageFindingSeverity, number> = {
  info: 0,
  low: 3,
  medium: 10,
  high: 22,
  critical: 40,
};

const DEFAULT_POPULAR = [
  "lodash", "express", "react", "react-dom", "typescript", "eslint", "prettier",
  "axios", "chalk", "debug", "ms", "uuid", "semver", "glob", "minimist",
  "request", "moment", "underscore", "async", "commander", "dotenv",
  "requests", "numpy", "pandas", "flask", "django", "pytest", "boto3",
];

/** Levenshtein edit distance (bounded early-exit not needed at this scale). */
export function editDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i <= m; i++) {
    const row = dp[i];
    const prevRow = dp[i - 1];
    if (!row || !prevRow) continue;
    for (let j = 1; j <= n; j++) {
      row[j] = Math.min(
        (prevRow[j] ?? 0) + 1,
        (row[j - 1] ?? 0) + 1,
        (prevRow[j - 1] ?? 0) + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
  }
  return dp[m]?.[n] ?? 0;
}

/** Parse "1.2.3" into [1,2,3]; non-numeric segments become 0 (best-effort). */
export function parseVersion(v: string): [number, number, number] {
  const clean = v.replace(/^v/, "").split(/[-+]/)[0] ?? "0.0.0";
  const parts = clean.split(".").map((p) => Number.parseInt(p, 10) || 0);
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

function cmpVersion(a: [number, number, number], b: [number, number, number]): number {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return (a[i] ?? 0) < (b[i] ?? 0) ? -1 : 1;
  }
  return 0;
}

/** Match a version against simple advisory ranges ("<x", ">=x", ">=x <y", "x"). */
export function versionInRange(version: string, range: string): boolean {
  const v = parseVersion(version);
  const clauses = range.trim().split(/\s+/).filter(Boolean);
  for (const clause of clauses) {
    const m = clause.match(/^(<=|>=|<|>|=)?(.+)$/);
    if (!m) return false;
    const target = parseVersion(m[2] as string);
    const cmp = cmpVersion(v, target);
    switch (m[1] ?? "=") {
      case "<": if (!(cmp < 0)) return false; break;
      case "<=": if (!(cmp <= 0)) return false; break;
      case ">": if (!(cmp > 0)) return false; break;
      case ">=": if (!(cmp >= 0)) return false; break;
      default: if (cmp !== 0) return false;
    }
  }
  return true;
}

const SUSPICIOUS_INSTALL_SCRIPT =
  /\b(curl|wget|fetch|http)\b|\|\s*(sh|bash)|\beval\b|\bexec\b|child_process|base64\s+-d|powershell|Invoke-Expression|\/dev\/tcp|reverse|\bnc\s/i;

const PINNED_RE = /^\d+\.\d+\.\d+$/;

export class DependencySecurityScanner {
  constructor(private options: DependencyScanOptions = {}) {}

  /** Typosquat check: edit distance 1–2 from a popular name (but not equal). */
  public isTyposquat(name: string): string | undefined {
    const popular = this.options.popularPackages ?? DEFAULT_POPULAR;
    const normalized = name.toLowerCase().split("/").pop() ?? name.toLowerCase();
    for (const candidate of popular) {
      if (candidate === normalized) return undefined;
      const d = editDistance(normalized, candidate);
      const threshold = candidate.length <= 5 ? 1 : 2;
      if (d >= 1 && d <= threshold) return candidate;
    }
    return undefined;
  }

  /** Per-package risk (0–100) for prioritization. */
  public packageRiskScore(pkg: PackageDependency): number {
    let score = 10;
    if (!pkg.range || pkg.range === "*" || pkg.range === "latest" || pkg.range === "") score += 25;
    else if (!PINNED_RE.test(pkg.range.replace(/^[\^~>=<\s]+/, ""))) score += 10;
    if ((pkg.installScripts ?? []).length > 0) score += 30;
    for (const s of pkg.installScripts ?? []) if (SUSPICIOUS_INSTALL_SCRIPT.test(s)) score += 30;
    if (!pkg.integrity) score += 10;
    if (pkg.integrity && /^sha1-/i.test(pkg.integrity)) score += 10; // weak hash
    if (this.isTyposquat(pkg.name)) score += 40;
    if ((pkg.depth ?? 0) >= 3) score += 5;
    return Math.min(100, score);
  }

  /** Scan a dependency set. */
  public scan(deps: PackageDependency[], now: number = Date.now()): DependencyReport {
    const findings: PackageFinding[] = [];
    const add = (ruleId: string, severity: PackageFindingSeverity, packageName: string, message: string) =>
      findings.push({ ruleId, severity, packageName, message });

    if (this.options.lockfilePresent === false)
      add("lockfile-missing", "high", "(lockfile)", "No lockfile present — installs are not reproducible or integrity-verifiable.");
    if (this.options.lockfilePresent && this.options.lockfileConsistent === false)
      add("lockfile-inconsistent", "critical", "(lockfile)", "Lockfile versions diverge from manifest ranges (possible tampering or drift).");

    const advisories = this.options.advisories ?? [];
    if (advisories.length === 0)
      add("advisory-feed-absent", "info", "(feed)", "No advisory feed configured; vulnerability matching was skipped (results are incomplete).");

    const vulnerabilities: DependencyReport["vulnerabilities"] = [];
    const packageRisk: DependencyReport["packageRisk"] = [];

    for (const pkg of deps) {
      packageRisk.push({ name: pkg.name, ecosystem: pkg.ecosystem, risk: this.packageRiskScore(pkg) });

      // Vulnerabilities
      for (const adv of advisories) {
        if (adv.packageName !== pkg.name || adv.ecosystem !== pkg.ecosystem) continue;
        if (versionInRange(pkg.version, adv.vulnerableRange)) {
          vulnerabilities.push({ advisory: adv, packageName: pkg.name, installedVersion: pkg.version });
          add(
            "known-vulnerability",
            adv.severity,
            pkg.name,
            `${adv.id}: ${adv.title} (installed ${pkg.version}, vulnerable ${adv.vulnerableRange}${adv.fixedIn ? `, fixed in ${adv.fixedIn}` : ""}).`,
          );
        }
      }

      // Version hygiene
      const range = pkg.range ?? "";
      if (!range || range === "*" || range === "latest")
        add("unpinned-version", "medium", pkg.name, `Dependency '${pkg.name}' uses an unpinned range ('${range || "implicit latest"}').`);
      if (range && PINNED_RE.test(range.replace(/^[\^~]/, "")) && !pkg.integrity)
        add("missing-integrity", "low", pkg.name, `Pinned package '${pkg.name}' has no lockfile integrity hash.`);
      if (pkg.integrity && /^md5-/i.test(pkg.integrity))
        add("weak-integrity-hash", "high", pkg.name, `Package '${pkg.name}' uses a weak md5 integrity hash.`);

      // Install scripts
      for (const script of pkg.installScripts ?? []) {
        if (SUSPICIOUS_INSTALL_SCRIPT.test(script))
          add("suspicious-install-script", "critical", pkg.name, `Suspicious install script in '${pkg.name}': ${script.slice(0, 100)}`);
        else
          add("install-script-present", "medium", pkg.name, `Package '${pkg.name}' runs an install script: ${script.slice(0, 100)}`);
      }

      // Typosquatting
      const squatTarget = this.isTyposquat(pkg.name);
      if (squatTarget)
        add("typosquat-suspect", "high", pkg.name, `'${pkg.name}' is within edit distance of popular package '${squatTarget}'.`);

      // Publisher signals
      if (!pkg.publisher && pkg.direct)
        add("unknown-publisher", "low", pkg.name, `Direct dependency '${pkg.name}' has no known publisher/maintainer.`);
    }

    let score = 0;
    for (const f of findings) score += SEVERITY_WEIGHT[f.severity];
    // Aggregate risk also reflects worst single package.
    const worst = packageRisk.reduce((m, p) => Math.max(m, p.risk), 0);
    score = Math.min(100, Math.round(score * 0.6 + worst * 0.4));

    packageRisk.sort((a, b) => b.risk - a.risk);
    return { totalPackages: deps.length, riskScore: score, findings, vulnerabilities, packageRisk, generatedAt: now };
  }

  /** Generate a CycloneDX-shaped SBOM (JSON-serializable). */
  public generateSbom(deps: PackageDependency[], metadata: { name: string; version?: string } = { name: "project" }): Record<string, unknown> {
    return {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      metadata: {
        component: { type: "application", name: metadata.name, version: metadata.version ?? "unknown" },
        timestamp: new Date().toISOString(),
        tools: [{ vendor: "RitualDev-Lab", name: "AgentShield Dependency Scanner", version: "phase4" }],
      },
      components: deps.map((pkg) => ({
        type: "library",
        name: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        purl: pkg.ecosystem === "npm" ? `pkg:npm/${pkg.name}@${pkg.version}` : pkg.ecosystem === "pypi" ? `pkg:pypi/${pkg.name.toLowerCase()}@${pkg.version}` : `pkg:generic/${pkg.name}@${pkg.version}`,
        hashes: pkg.integrity
          ? [{ alg: /^sha512-/i.test(pkg.integrity) ? "SHA-512" : /^sha1-/i.test(pkg.integrity) ? "SHA-1" : "MD5", content: pkg.integrity.replace(/^sha\d+-/i, "") }]
          : [],
        publisher: pkg.publisher ?? "unknown",
        scope: pkg.direct ? "required" : "optional",
      })),
    };
  }

  public formatReport(report: DependencyReport): string {
    const lines = [
      `Dependency scan: ${report.totalPackages} package(s), aggregate risk ${report.riskScore}`,
      `  Vulnerabilities: ${report.vulnerabilities.length}`,
    ];
    for (const v of report.vulnerabilities) lines.push(`  [${v.advisory.severity}] ${v.packageName}@${v.installedVersion} — ${v.advisory.id} ${v.advisory.title}`);
    for (const f of report.findings) {
      if (f.ruleId === "known-vulnerability") continue;
      lines.push(`  [${f.severity}] ${f.ruleId} (${f.packageName}): ${f.message}`);
    }
    const top = report.packageRisk.slice(0, 3);
    if (top.length) lines.push(`  Riskiest: ${top.map((p) => `${p.name} (${p.risk})`).join(", ")}`);
    return lines.join("\n");
  }
}
