import { type Dirent, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, join, relative, resolve, sep } from "node:path";
import type { AgentShieldEngine } from "./engine.js";
import type { DetectedSecret, ScanOptions } from "./types.js";

export const DEFAULT_SKIPPED_DIRS = new Set([".git", "node_modules", "dist"]);

export const DEFAULT_SKIPPED_LOCKFILES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "Cargo.lock",
  "bun.lock",
  "bun.lockb",
  "poetry.lock",
  "Pipfile.lock",
  "composer.lock",
  "Gemfile.lock",
]);

const MAX_SCAN_FILE_BYTES = 5 * 1024 * 1024;
const PREVIEW_MAX_CHARS = 140;

export interface WorkspaceScanOptions extends ScanOptions {
  /** Include package manager lockfiles during directory scans (default: false). */
  includeLockfiles?: boolean;
  /** Base working directory used to compute relative display paths. */
  cwd?: string;
}

export interface WorkspaceScanResult {
  hasSecrets: boolean;
  totalFound: number;
  filesScanned: number;
  filesWithFindings: number;
  skippedLockfiles: string[];
  findings: DetectedSecret[];
  sanitizedText: string;
}

function normalizeDisplayPath(filePath: string): string {
  return filePath.split(sep).join("/");
}

function toDisplayPath(fullPath: string, targetRoot: string, cwd: string, isDir: boolean): string {
  if (!isDir) {
    const rel = relative(cwd, fullPath);
    if (rel && !rel.startsWith("..")) {
      return normalizeDisplayPath(rel);
    }
    return normalizeDisplayPath(targetRoot);
  }
  const relCwd = relative(cwd, fullPath);
  if (relCwd && !relCwd.startsWith("..")) {
    return normalizeDisplayPath(relCwd);
  }
  const relTarget = relative(targetRoot, fullPath);
  return normalizeDisplayPath(relTarget || basename(fullPath));
}

function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 1024);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Extracts a safe single-line redacted preview from already-sanitized file text.
 */
export function extractRedactedPreview(
  sanitizedText: string,
  lineNumber: number,
  redactedToken: string,
): string {
  const lines = sanitizedText.split(/\r?\n/);
  const rawLine = lines[Math.max(0, lineNumber - 1)] ?? "";
  const trimmed = rawLine.trim();
  if (!trimmed) return redactedToken;
  if (trimmed.length <= PREVIEW_MAX_CHARS) return trimmed;

  const markerIdx = trimmed.indexOf(redactedToken);
  if (markerIdx === -1) {
    return `${trimmed.slice(0, PREVIEW_MAX_CHARS - 3)}...`;
  }
  const padding = Math.max(20, Math.floor((PREVIEW_MAX_CHARS - redactedToken.length) / 2));
  const start = Math.max(0, markerIdx - padding);
  const end = Math.min(trimmed.length, start + PREVIEW_MAX_CHARS);
  const prefix = start > 0 ? "..." : "";
  const suffix = end < trimmed.length ? "..." : "";
  return `${prefix}${trimmed.slice(start, end)}${suffix}`;
}

/**
 * Scans a single file or walks a directory file-by-file so every finding reports an accurate
 * relative path, real per-file line/column numbers, and a safe redacted line preview.
 */
export function scanWorkspaceTarget(
  engine: AgentShieldEngine,
  targetPath: string,
  options: WorkspaceScanOptions = {},
): WorkspaceScanResult {
  const cwd = options.cwd ?? process.cwd();
  const includeLockfiles = options.includeLockfiles ?? false;
  const resolvedTarget = resolve(cwd, targetPath);
  const stat = statSync(resolvedTarget);

  if (!stat.isDirectory()) {
    const content = readFileSync(resolvedTarget, "utf8");
    const res = engine.scanAndRedact(content, options);
    const displayFile = toDisplayPath(resolvedTarget, targetPath, cwd, false);
    const findings: DetectedSecret[] = res.findings.map((f) => ({
      ...f,
      file: displayFile,
      preview: extractRedactedPreview(res.sanitizedText, f.line, f.redacted),
    }));
    return {
      hasSecrets: findings.length > 0,
      totalFound: findings.length,
      filesScanned: 1,
      filesWithFindings: findings.length > 0 ? 1 : 0,
      skippedLockfiles: [],
      findings,
      sanitizedText: res.sanitizedText,
    };
  }

  const skippedLockfiles: string[] = [];
  const filePaths: string[] = [];

  const walk = (dir: string) => {
    let entries: Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (DEFAULT_SKIPPED_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name));
        continue;
      }
      if (!entry.isFile()) continue;
      const full = join(dir, entry.name);
      if (!includeLockfiles && DEFAULT_SKIPPED_LOCKFILES.has(entry.name)) {
        skippedLockfiles.push(toDisplayPath(full, resolvedTarget, cwd, true));
        continue;
      }
      filePaths.push(full);
    }
  };

  walk(resolvedTarget);

  const findings: DetectedSecret[] = [];
  const sanitizedChunks: string[] = [];
  let filesScanned = 0;
  let filesWithFindings = 0;

  for (const full of filePaths) {
    let buf: Buffer;
    try {
      const fileStat = statSync(full);
      if (fileStat.size > MAX_SCAN_FILE_BYTES) continue;
      buf = readFileSync(full);
    } catch {
      continue;
    }
    if (isBinaryBuffer(buf)) continue;

    filesScanned++;
    const content = buf.toString("utf8");
    const displayFile = toDisplayPath(full, resolvedTarget, cwd, true);
    const res = engine.scanAndRedact(content, options);
    sanitizedChunks.push(`// FILE: ${displayFile}\n${res.sanitizedText}`);

    if (res.findings.length > 0) {
      filesWithFindings++;
      for (const f of res.findings) {
        findings.push({
          ...f,
          file: displayFile,
          preview: extractRedactedPreview(res.sanitizedText, f.line, f.redacted),
        });
      }
    }
  }

  return {
    hasSecrets: findings.length > 0,
    totalFound: findings.length,
    filesScanned,
    filesWithFindings,
    skippedLockfiles,
    findings,
    sanitizedText: sanitizedChunks.join("\n\n"),
  };
}

function isEnvLikeFile(filePath: string): boolean {
  const name = basename(filePath).toLowerCase();
  return name === ".env" || name.startsWith(".env.") || name.endsWith(".env");
}

/**
 * Generates concrete, non-generic remediation steps tailored to the exposed secret patterns and files.
 */
export function buildRemediationAdvice(findings: DetectedSecret[]): string[] {
  const steps: string[] = [];
  const patternIds = new Set(findings.map((f) => f.patternId));
  const envFiles = Array.from(
    new Set(findings.map((f) => f.file).filter((f): f is string => Boolean(f) && isEnvLikeFile(f))),
  );
  const affectedFiles = Array.from(
    new Set(findings.map((f) => f.file).filter((f): f is string => Boolean(f))),
  );

  // 1. Key rotation tailored to detected providers
  const rotations: string[] = [];
  if (patternIds.has("stripe-secret-key")) {
    rotations.push("Rotate the exposed Stripe key in Stripe Dashboard -> Developers -> API keys.");
  }
  if (
    patternIds.has("openai-api-key") ||
    patternIds.has("anthropic-api-key") ||
    patternIds.has("google-gemini-key") ||
    patternIds.has("huggingface-token")
  ) {
    rotations.push("Revoke and regenerate the exposed AI provider API key(s) immediately.");
  }
  if (patternIds.has("aws-access-key-id") || patternIds.has("aws-secret-access-key")) {
    rotations.push("Deactivate and rotate the exposed AWS IAM access key in the AWS Console.");
  }
  if (patternIds.has("github-pat")) {
    rotations.push("Revoke the exposed GitHub token at https://github.com/settings/tokens.");
  }
  if (
    patternIds.has("cloudflare-api-token") ||
    patternIds.has("vercel-api-token") ||
    patternIds.has("supabase-personal-access-token") ||
    patternIds.has("supabase-secret-key")
  ) {
    rotations.push("Revoke and rotate the exposed cloud/SaaS API token(s).");
  }
  if (patternIds.has("private-key-block")) {
    rotations.push("Revoke the exposed private cryptographic key and generate a replacement keypair.");
  }
  if (rotations.length === 0) {
    rotations.push("Rotate or revoke the exposed credential(s) if they are active secrets.");
  }
  steps.push(...rotations);

  // 2. Gitignore + commit guard for .env files
  if (envFiles.length > 0) {
    const sample = envFiles.slice(0, 3).join(", ");
    steps.push(
      `Keep ${sample} out of git by adding '*.env' and '.env*' to .gitignore, and remove from git history if already committed.`,
    );
  }

  // 3. Agent & pre-commit protection
  steps.push(
    "Block AI coding agents from reading secrets & stop accidental commits:\n" +
      "      npx @ritualdev-lab/agentshield init-claude   # or init-cursor / init\n" +
      "      npx @ritualdev-lab/agentshield hook install",
  );

  // 4. Safe redaction command for the concrete file
  if (affectedFiles.length > 0) {
    steps.push(
      `Produce a safe redacted copy before sharing logs or files:\n      npx @ritualdev-lab/agentshield redact ${affectedFiles[0]}`,
    );
  }

  return steps;
}
