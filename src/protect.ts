import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { type LoopSpendCircuitBreaker, recordAgentShieldSaving } from "./circuit-breaker.js";
import {
  DEFAULT_OUTBOUND_ALLOWLIST,
  type NetworkEgressPolicy,
  evaluateNetworkEgress,
} from "./egress-filter.js";
import { AgentShieldEngine } from "./engine.js";
import { GitPreCommitGate } from "./gate.js";
import { AgentCommandSandbox, normalizeShellCommand, tokenizeCommand } from "./sandbox.js";

export const DENY_POLICY_REL_PATH = ".agentshield/deny.json";

export const DEFAULT_DENY_GLOBS = [
  ".env",
  ".env.*",
  "*.env",
  "**/.env*",
  "*.pem",
  "*.key",
  "*.p12",
  "*.pfx",
  "~/.ssh",
  "~/.ssh/**",
  "~/.aws",
  "~/.aws/**",
  "~/.npmrc",
  "~/.netrc",
  "**/.npmrc",
  "**/.netrc",
  "**/id_rsa",
  "**/id_ed25519",
  "**/id_ecdsa",
  "**/*.tfstate*",
];

export const DEFAULT_ALLOW_GLOBS = [
  ".env.example",
  ".env.sample",
  ".env.template",
  "**/.env.example",
  "**/.env.sample",
  "**/.env.template",
];

export const DEFAULT_DENY_PATTERNS = [
  "STRIPE_SECRET_KEY",
  "AWS_SECRET_ACCESS_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
];

const IGNORE_BLOCK_START = "# >>> AgentShield Protect (managed by `agentshield protect`) >>>";
const IGNORE_BLOCK_END = "# <<< AgentShield Protect <<<";
const HOOK_COMMAND = "npx -y @ritualdev-lab/agentshield hook pre-tool";

export interface DenyPolicy {
  version: number;
  updatedAt: string;
  deny: string[];
  allow: string[];
  denyPatterns: string[];
  allowedDomains?: string[];
  blockedDomains?: string[];
  strictOutbound?: boolean;
}

export interface ProtectOptions {
  cwd?: string;
  dryRun?: boolean;
  skipGitHook?: boolean;
}

export interface ProtectFileOutcome {
  target: string;
  status: "updated" | "unchanged" | "skipped" | "would-update";
  detail: string;
}

export interface ProtectResult {
  denyPolicyPath: string;
  outcomes: ProtectFileOutcome[];
  policy: DenyPolicy;
}

export interface PreToolUsePayload {
  tool_name?: string;
  toolName?: string;
  hook_event_name?: string;
  agent_action_name?: string;
  tool_input?: Record<string, unknown>;
  tool_info?: Record<string, unknown>;
  file_path?: string;
  path?: string;
  command?: string;
  pattern?: string;
  glob?: string;
}

export interface PreToolEvaluationResult {
  blocked: boolean;
  toolName: string;
  target?: string;
  matchedRule?: string;
  reason?: string;
}

function trimTrailingSlashes(p: string): string {
  let end = p.length;
  while (end > 0 && p.charCodeAt(end - 1) === 47) end--;
  return p.slice(0, end);
}

function toPosix(p: string): string {
  return p.replace(/\\/g, "/");
}

function stripLeadingDotSlash(p: string): string {
  return p.startsWith("./") ? p.slice(2) : p;
}

function expandHomePrefix(p: string, homeDir: string): string {
  const posix = toPosix(p);
  if (posix === "~") return toPosix(homeDir);
  if (posix.startsWith("~/")) {
    return `${trimTrailingSlashes(toPosix(homeDir))}/${posix.slice(2)}`;
  }
  return posix;
}

function toCandidatePaths(rawTarget: string, cwd: string, homeDir: string): string[] {
  const candidates = new Set<string>();
  const trimmed = rawTarget.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return [];

  const posixRaw = stripLeadingDotSlash(toPosix(trimmed));
  candidates.add(posixRaw);

  const expanded = expandHomePrefix(trimmed, homeDir);
  candidates.add(stripLeadingDotSlash(expanded));

  const homePosix = trimTrailingSlashes(toPosix(homeDir));
  if (expanded.toLowerCase().startsWith(`${homePosix.toLowerCase()}/`)) {
    candidates.add(`~/${expanded.slice(homePosix.length + 1)}`);
  } else if (expanded.toLowerCase() === homePosix.toLowerCase()) {
    candidates.add("~");
  }

  const absTarget = isAbsolute(expanded) ? expanded : resolve(cwd, expanded);
  const absPosix = toPosix(absTarget);
  candidates.add(absPosix);

  if (absPosix.toLowerCase().startsWith(`${homePosix.toLowerCase()}/`)) {
    candidates.add(`~/${absPosix.slice(homePosix.length + 1)}`);
  }

  const relCwd = toPosix(relative(cwd, absTarget));
  if (relCwd && !relCwd.startsWith("..") && !isAbsolute(relCwd)) {
    candidates.add(stripLeadingDotSlash(relCwd));
  }

  const base = basename(absPosix);
  if (base) candidates.add(base);

  return Array.from(candidates).filter(Boolean);
}

function matchSingleSegmentGlob(text: string, pattern: string): boolean {
  let ti = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const t = text.toLowerCase();
  const p = pattern.toLowerCase();

  while (ti < t.length) {
    if (pi < p.length && (p[pi] === "?" || p[pi] === t[ti])) {
      ti++;
      pi++;
    } else if (pi < p.length && p[pi] === "*") {
      starIdx = pi;
      matchIdx = ti;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === "*") pi++;
  return pi === p.length;
}

function matchGlobPath(candidate: string, globPattern: string): boolean {
  const cleanPattern = trimTrailingSlashes(stripLeadingDotSlash(toPosix(globPattern.trim())));
  const cleanText = trimTrailingSlashes(stripLeadingDotSlash(toPosix(candidate)));
  if (!cleanPattern) return false;

  const pSegs = cleanPattern.split("/");
  const tSegs = cleanText.split("/");
  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let matchTi = 0;

  while (ti < tSegs.length) {
    if (pi < pSegs.length && pSegs[pi] === "**") {
      starPi = pi;
      matchTi = ti;
      pi++;
    } else if (pi < pSegs.length && matchSingleSegmentGlob(tSegs[ti], pSegs[pi])) {
      pi++;
      ti++;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      matchTi++;
      ti = matchTi;
    } else {
      return false;
    }
  }
  while (pi < pSegs.length && pSegs[pi] === "**") pi++;
  return pi === pSegs.length;
}

function matchSingleGlob(candidate: string, glob: string, cwd: string, homeDir: string): boolean {
  const cleanGlob = trimTrailingSlashes(stripLeadingDotSlash(toPosix(glob.trim())));
  if (!cleanGlob) return false;

  const hasSlash = cleanGlob.includes("/");
  const expandedGlob = trimTrailingSlashes(
    stripLeadingDotSlash(expandHomePrefix(cleanGlob, homeDir)),
  );
  const cleanCandidate = trimTrailingSlashes(stripLeadingDotSlash(toPosix(candidate)));
  const base = basename(cleanCandidate);

  if (matchGlobPath(cleanCandidate, cleanGlob) || matchGlobPath(cleanCandidate, expandedGlob)) {
    return true;
  }

  // Exact directory containment (e.g. ~/.ssh blocks ~/.ssh/id_rsa)
  if (
    cleanCandidate.toLowerCase().startsWith(`${cleanGlob.toLowerCase()}/`) ||
    cleanCandidate.toLowerCase().startsWith(`${expandedGlob.toLowerCase()}/`)
  ) {
    return true;
  }

  // Filename-only globs (e.g. *.env, .env.*, *.pem) also apply inside subdirectories
  if (!hasSlash && (matchGlobPath(base, cleanGlob) || matchGlobPath(base, expandedGlob))) {
    return true;
  }

  // Handle glob written as relative to workspace matching resolved candidate
  if (!cleanGlob.startsWith("~") && !isAbsolute(cleanGlob)) {
    const absGlob = trimTrailingSlashes(toPosix(resolve(cwd, cleanGlob)));
    if (
      cleanCandidate.toLowerCase() === absGlob.toLowerCase() ||
      cleanCandidate.toLowerCase().startsWith(`${absGlob.toLowerCase()}/`)
    ) {
      return true;
    }
  }

  return false;
}

export function findMatchingRule(
  target: string,
  rules: string[],
  cwd: string = process.cwd(),
  homeDir: string = homedir(),
): string | null {
  const candidates = toCandidatePaths(target, cwd, homeDir);
  if (candidates.length === 0) return null;

  for (const rule of rules) {
    for (const candidate of candidates) {
      if (matchSingleGlob(candidate, rule, cwd, homeDir)) {
        return rule;
      }
    }
  }
  return null;
}

export function defaultDenyPolicy(): DenyPolicy {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    deny: [...DEFAULT_DENY_GLOBS],
    allow: [...DEFAULT_ALLOW_GLOBS],
    denyPatterns: [...DEFAULT_DENY_PATTERNS],
    allowedDomains: [...DEFAULT_OUTBOUND_ALLOWLIST],
    blockedDomains: [],
    strictOutbound: true,
  };
}

export function loadDenyPolicy(cwd: string = process.cwd()): DenyPolicy {
  const policyPath = join(cwd, DENY_POLICY_REL_PATH);
  const fallback = defaultDenyPolicy();
  if (!existsSync(policyPath)) {
    return fallback;
  }
  try {
    const parsed = JSON.parse(readFileSync(policyPath, "utf8")) as Partial<DenyPolicy>;
    return {
      version: typeof parsed.version === "number" ? parsed.version : 1,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : fallback.updatedAt,
      deny: Array.isArray(parsed.deny) ? parsed.deny.map(String) : [...DEFAULT_DENY_GLOBS],
      allow: Array.isArray(parsed.allow) ? parsed.allow.map(String) : [...DEFAULT_ALLOW_GLOBS],
      denyPatterns: Array.isArray(parsed.denyPatterns)
        ? parsed.denyPatterns.map(String)
        : [...DEFAULT_DENY_PATTERNS],
      allowedDomains: Array.isArray(parsed.allowedDomains)
        ? parsed.allowedDomains.map(String)
        : [...DEFAULT_OUTBOUND_ALLOWLIST],
      blockedDomains: Array.isArray(parsed.blockedDomains) ? parsed.blockedDomains.map(String) : [],
      strictOutbound: typeof parsed.strictOutbound === "boolean" ? parsed.strictOutbound : true,
    };
  } catch {
    return fallback;
  }
}

export function buildEgressPolicyFromDeny(policy: DenyPolicy): NetworkEgressPolicy {
  return {
    denyMetadata: true,
    denyLoopback: true,
    allowedDomains:
      policy.strictOutbound !== false
        ? policy.allowedDomains && policy.allowedDomains.length > 0
          ? policy.allowedDomains
          : [...DEFAULT_OUTBOUND_ALLOWLIST]
        : policy.allowedDomains,
    blockedDomains: policy.blockedDomains,
  };
}

export function modifyOutboundDomainPolicy(
  mode: "allow-domain" | "deny-domain",
  domains: string[],
  options: { cwd?: string; dryRun?: boolean } = {},
): ProtectResult {
  const cwd = options.cwd ?? process.cwd();
  const dryRun = Boolean(options.dryRun);
  const policy = loadDenyPolicy(cwd);
  const allowed = new Set(policy.allowedDomains ?? DEFAULT_OUTBOUND_ALLOWLIST);
  const blocked = new Set(policy.blockedDomains ?? []);

  for (const raw of domains) {
    const clean = raw.trim().toLowerCase();
    if (!clean) continue;
    if (mode === "allow-domain") {
      blocked.delete(clean);
      allowed.add(clean);
    } else {
      allowed.delete(clean);
      blocked.add(clean);
    }
  }

  policy.allowedDomains = Array.from(allowed);
  policy.blockedDomains = Array.from(blocked);
  policy.strictOutbound = true;

  const outcomes: ProtectFileOutcome[] = [];
  if (!dryRun) {
    saveDenyPolicy(policy, cwd);
    outcomes.push({
      target: DENY_POLICY_REL_PATH,
      status: "updated",
      detail: `Updated ${DENY_POLICY_REL_PATH} (${mode}: ${domains.join(", ")})`,
    });
  } else {
    outcomes.push({
      target: DENY_POLICY_REL_PATH,
      status: "would-update",
      detail: `Would update ${DENY_POLICY_REL_PATH} (${mode}: ${domains.join(", ")})`,
    });
  }

  return {
    denyPolicyPath: join(cwd, DENY_POLICY_REL_PATH),
    outcomes,
    policy,
  };
}

export function saveDenyPolicy(policy: DenyPolicy, cwd: string = process.cwd()): string {
  const policyPath = join(cwd, DENY_POLICY_REL_PATH);
  const dir = dirname(policyPath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  const updated: DenyPolicy = {
    ...policy,
    updatedAt: new Date().toISOString(),
  };
  writeFileSync(policyPath, `${JSON.stringify(updated, null, 2)}\n`, "utf8");
  return policyPath;
}

function isWorkspaceIgnoreGlob(entry: string): boolean {
  const trimmed = entry.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith("~/") || trimmed === "~") return false;
  if (/^[A-Z0-9_]{4,}$/.test(trimmed)) return false; // Identifier pattern, not a file glob
  return true;
}

function buildIgnoreEntries(policy: DenyPolicy, includeAllowNegations: boolean): string[] {
  const entries = new Set<string>();
  for (const rule of policy.deny) {
    if (isWorkspaceIgnoreGlob(rule)) {
      entries.add(rule);
    }
  }
  if (includeAllowNegations) {
    for (const allowed of policy.allow) {
      if (isWorkspaceIgnoreGlob(allowed) && !allowed.startsWith("!")) {
        entries.add(`!${allowed}`);
      }
    }
  }
  return Array.from(entries);
}

function upsertManagedIgnoreFile(
  filePath: string,
  entries: string[],
  dryRun: boolean,
): ProtectFileOutcome {
  const fileName = basename(filePath);
  const existing = existsSync(filePath) ? readFileSync(filePath, "utf8") : "";
  const blockRegex = new RegExp(
    `\\r?\\n?${escapeRegExp(IGNORE_BLOCK_START)}[\\s\\S]*?${escapeRegExp(IGNORE_BLOCK_END)}\\r?\\n?`,
    "g",
  );
  const baseContent = existing.replace(blockRegex, "").trimEnd();
  const baseLines = new Set(
    baseContent
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#")),
  );
  const needed = entries.filter((entry) => !baseLines.has(entry));
  const managedBlock =
    needed.length > 0 ? `${IGNORE_BLOCK_START}\n${needed.join("\n")}\n${IGNORE_BLOCK_END}` : "";

  const nextContent = `${[baseContent, managedBlock].filter(Boolean).join("\n\n").trimEnd()}\n`;

  if (existing === nextContent) {
    return { target: fileName, status: "unchanged", detail: `${fileName} already up to date` };
  }
  if (dryRun) {
    return {
      target: fileName,
      status: "would-update",
      detail: `Would update ${fileName} with ${needed.length} deny pattern(s)`,
    };
  }
  writeFileSync(filePath, nextContent, "utf8");
  return {
    target: fileName,
    status: "updated",
    detail: `Updated ${fileName} with ${needed.length} protected pattern(s)`,
  };
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function readJsonRecord(filePath: string): Record<string, unknown> {
  if (!existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function upsertJsonFile(
  filePath: string,
  displayTarget: string,
  mutate: (current: Record<string, unknown>) => Record<string, unknown>,
  dryRun: boolean,
  detailWhenUpdated: string,
): ProtectFileOutcome {
  const current = readJsonRecord(filePath);
  const next = mutate({ ...current });
  const currentSerialized = existsSync(filePath) ? readFileSync(filePath, "utf8").trim() : "";
  const nextSerialized = JSON.stringify(next, null, 2);

  if (currentSerialized === nextSerialized) {
    return {
      target: displayTarget,
      status: "unchanged",
      detail: `${displayTarget} already configured`,
    };
  }
  if (dryRun) {
    return {
      target: displayTarget,
      status: "would-update",
      detail: `Would write ${displayTarget}`,
    };
  }
  const dir = dirname(filePath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(filePath, `${nextSerialized}\n`, "utf8");
  return { target: displayTarget, status: "updated", detail: detailWhenUpdated };
}

function wireClaudePreToolHook(cwd: string, dryRun: boolean): ProtectFileOutcome {
  const settingsPath = join(cwd, ".claude", "settings.json");
  return upsertJsonFile(
    settingsPath,
    ".claude/settings.json",
    (existing) => {
      const hooks =
        existing.hooks && typeof existing.hooks === "object" && !Array.isArray(existing.hooks)
          ? { ...(existing.hooks as Record<string, unknown>) }
          : {};
      const existingPre = Array.isArray(hooks.PreToolUse) ? [...hooks.PreToolUse] : [];
      const filteredPre = existingPre.filter(
        (entry) => !JSON.stringify(entry).includes("agentshield"),
      );
      filteredPre.push({
        matcher: "Read|Grep|Glob|Bash|Terminal",
        hooks: [{ type: "command", command: HOOK_COMMAND }],
      });
      hooks.PreToolUse = filteredPre;
      return { ...existing, hooks };
    },
    dryRun,
    "Installed Claude Code PreToolUse hard-block hook (.claude/settings.json)",
  );
}

function wireCursorHooks(cwd: string, policy: DenyPolicy, dryRun: boolean): ProtectFileOutcome[] {
  const hooksPath = join(cwd, ".cursor", "hooks.json");
  const rulesPath = join(cwd, ".cursor", "rules.json");

  const hooksOutcome = upsertJsonFile(
    hooksPath,
    ".cursor/hooks.json",
    (existing) => {
      const hooks =
        existing.hooks && typeof existing.hooks === "object" && !Array.isArray(existing.hooks)
          ? { ...(existing.hooks as Record<string, unknown>) }
          : {};

      const upsertEvent = (key: string, entry: Record<string, unknown>) => {
        const list = Array.isArray(hooks[key]) ? [...(hooks[key] as unknown[])] : [];
        const cleaned = list.filter((item) => !JSON.stringify(item).includes("agentshield"));
        cleaned.push(entry);
        hooks[key] = cleaned;
      };

      upsertEvent("preToolUse", {
        matcher: "Read|Grep|Glob|Shell|Bash",
        command: HOOK_COMMAND,
      });
      upsertEvent("beforeReadFile", { command: HOOK_COMMAND });
      upsertEvent("beforeShellExecution", { command: HOOK_COMMAND });

      return { version: 1, ...existing, hooks };
    },
    dryRun,
    "Installed Cursor PreToolUse & file-read hard-block hooks (.cursor/hooks.json)",
  );

  const rulesOutcome = upsertJsonFile(
    rulesPath,
    ".cursor/rules.json",
    (existing) => {
      const existingSecurity =
        existing.security &&
        typeof existing.security === "object" &&
        !Array.isArray(existing.security)
          ? (existing.security as Record<string, unknown>)
          : {};
      return {
        version: 1,
        ...existing,
        security: {
          ...existingSecurity,
          preExecutionCommand: HOOK_COMMAND,
          blockOnSensitiveFileRead: true,
          sensitivePatterns: policy.deny.filter(isWorkspaceIgnoreGlob),
        },
      };
    },
    dryRun,
    "Updated Cursor security rules (.cursor/rules.json)",
  );

  return [hooksOutcome, rulesOutcome];
}

function wireWindsurfHooks(cwd: string, dryRun: boolean): ProtectFileOutcome[] {
  const hooksPath = join(cwd, ".windsurf", "hooks.json");
  const rulePath = join(cwd, ".windsurf", "rules", "agentshield-protect.md");

  const hooksOutcome = upsertJsonFile(
    hooksPath,
    ".windsurf/hooks.json",
    (existing) => {
      const hooks =
        existing.hooks && typeof existing.hooks === "object" && !Array.isArray(existing.hooks)
          ? { ...(existing.hooks as Record<string, unknown>) }
          : {};

      const upsertEvent = (key: string) => {
        const list = Array.isArray(hooks[key]) ? [...(hooks[key] as unknown[])] : [];
        const cleaned = list.filter((item) => !JSON.stringify(item).includes("agentshield"));
        cleaned.push({ command: HOOK_COMMAND, show_output: true });
        hooks[key] = cleaned;
      };

      upsertEvent("pre_read_code");
      upsertEvent("pre_run_command");
      return { ...existing, hooks };
    },
    dryRun,
    "Installed Windsurf pre_read_code & pre_run_command hooks (.windsurf/hooks.json)",
  );

  const ruleContent = [
    "# AgentShield Hard Deny Policy",
    "",
    "Sensitive files and secret patterns listed in `.agentshield/deny.json` are hard-blocked by AgentShield hooks.",
    "Do not read, search, or print `.env`, `*.pem`, `*.key`, `~/.ssh`, or credential files; use `.env.example` instead.",
    "",
  ].join("\n");

  const existingRule = existsSync(rulePath) ? readFileSync(rulePath, "utf8") : "";
  let ruleOutcome: ProtectFileOutcome;
  if (existingRule === ruleContent) {
    ruleOutcome = {
      target: ".windsurf/rules/agentshield-protect.md",
      status: "unchanged",
      detail: ".windsurf/rules/agentshield-protect.md already configured",
    };
  } else if (dryRun) {
    ruleOutcome = {
      target: ".windsurf/rules/agentshield-protect.md",
      status: "would-update",
      detail: "Would write .windsurf/rules/agentshield-protect.md",
    };
  } else {
    const dir = dirname(rulePath);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    writeFileSync(rulePath, ruleContent, "utf8");
    ruleOutcome = {
      target: ".windsurf/rules/agentshield-protect.md",
      status: "updated",
      detail: "Wrote Windsurf protection rule (.windsurf/rules/agentshield-protect.md)",
    };
  }

  return [hooksOutcome, ruleOutcome];
}

function syncIgnoreFiles(cwd: string, policy: DenyPolicy, dryRun: boolean): ProtectFileOutcome[] {
  const gitEntries = buildIgnoreEntries(policy, true);
  const aiIgnoreEntries = buildIgnoreEntries(policy, false);
  return [
    upsertManagedIgnoreFile(join(cwd, ".gitignore"), gitEntries, dryRun),
    upsertManagedIgnoreFile(join(cwd, ".claudeignore"), aiIgnoreEntries, dryRun),
    upsertManagedIgnoreFile(join(cwd, ".cursorignore"), aiIgnoreEntries, dryRun),
  ];
}

export function runProtect(options: ProtectOptions = {}): ProtectResult {
  const cwd = options.cwd ?? process.cwd();
  const dryRun = Boolean(options.dryRun);
  const outcomes: ProtectFileOutcome[] = [];

  const existingPolicyExists = existsSync(join(cwd, DENY_POLICY_REL_PATH));
  const policy = loadDenyPolicy(cwd);

  if (!dryRun) {
    const savedPath = saveDenyPolicy(policy, cwd);
    outcomes.push({
      target: DENY_POLICY_REL_PATH,
      status: existingPolicyExists ? "unchanged" : "updated",
      detail: `${existingPolicyExists ? "Verified" : "Created"} ${DENY_POLICY_REL_PATH} (${policy.deny.length} deny rule(s), ${policy.allow.length} allow rule(s))`,
    });
    void savedPath;
  } else {
    outcomes.push({
      target: DENY_POLICY_REL_PATH,
      status: "would-update",
      detail: `Would write ${DENY_POLICY_REL_PATH} (${policy.deny.length} deny rule(s))`,
    });
  }

  outcomes.push(...syncIgnoreFiles(cwd, policy, dryRun));
  outcomes.push(wireClaudePreToolHook(cwd, dryRun));
  outcomes.push(...wireCursorHooks(cwd, policy, dryRun));
  outcomes.push(...wireWindsurfHooks(cwd, dryRun));

  if (!options.skipGitHook) {
    const gitExists = existsSync(join(cwd, ".git"));
    if (!gitExists) {
      outcomes.push({
        target: ".git/hooks/pre-commit",
        status: "skipped",
        detail: "Skipped git pre-commit hook (no .git repository in current directory)",
      });
    } else if (dryRun) {
      outcomes.push({
        target: ".git/hooks/pre-commit",
        status: "would-update",
        detail: "Would install git pre-commit hook (.git/hooks/pre-commit)",
      });
    } else {
      const gate = new GitPreCommitGate(new AgentShieldEngine());
      const installed = gate.installHook(cwd);
      outcomes.push({
        target: ".git/hooks/pre-commit",
        status: installed ? "updated" : "skipped",
        detail: installed
          ? "Installed git pre-commit leak gate (.git/hooks/pre-commit)"
          : "Skipped git pre-commit hook (.git/hooks directory not found)",
      });
    }
  }

  return {
    denyPolicyPath: join(cwd, DENY_POLICY_REL_PATH),
    outcomes,
    policy,
  };
}

function isPatternIdentifier(value: string): boolean {
  return /^[A-Z][A-Z0-9_]{3,}$/.test(value.trim());
}

export function modifyDenyPolicy(
  mode: "deny" | "allow",
  globs: string[],
  options: { cwd?: string; dryRun?: boolean } = {},
): ProtectResult {
  const cwd = options.cwd ?? process.cwd();
  const dryRun = Boolean(options.dryRun);
  const policy = loadDenyPolicy(cwd);
  const outcomes: ProtectFileOutcome[] = [];

  for (const raw of globs) {
    const item = raw.trim();
    if (!item) continue;

    if (mode === "deny") {
      policy.allow = policy.allow.filter((a) => a !== item && a !== `!${item}`);
      if (isPatternIdentifier(item)) {
        if (!policy.denyPatterns.includes(item)) {
          policy.denyPatterns.push(item);
        }
      } else if (!policy.deny.includes(item)) {
        policy.deny.push(item);
      }
    } else {
      policy.deny = policy.deny.filter((d) => d !== item);
      policy.denyPatterns = policy.denyPatterns.filter((p) => p !== item);
      if (!isPatternIdentifier(item) && !policy.allow.includes(item)) {
        policy.allow.push(item);
      }
    }
  }

  if (!dryRun) {
    saveDenyPolicy(policy, cwd);
    outcomes.push({
      target: DENY_POLICY_REL_PATH,
      status: "updated",
      detail: `Updated ${DENY_POLICY_REL_PATH} (${mode}: ${globs.join(", ")})`,
    });
  } else {
    outcomes.push({
      target: DENY_POLICY_REL_PATH,
      status: "would-update",
      detail: `Would update ${DENY_POLICY_REL_PATH} (${mode}: ${globs.join(", ")})`,
    });
  }

  outcomes.push(...syncIgnoreFiles(cwd, policy, dryRun));
  if (existsSync(join(cwd, ".cursor", "rules.json"))) {
    outcomes.push(
      upsertJsonFile(
        join(cwd, ".cursor", "rules.json"),
        ".cursor/rules.json",
        (existing) => ({
          version: 1,
          ...existing,
          security: {
            ...(typeof existing.security === "object" && existing.security
              ? existing.security
              : {}),
            sensitivePatterns: policy.deny.filter(isWorkspaceIgnoreGlob),
          },
        }),
        dryRun,
        "Synced Cursor sensitivePatterns (.cursor/rules.json)",
      ),
    );
  }

  return {
    denyPolicyPath: join(cwd, DENY_POLICY_REL_PATH),
    outcomes,
    policy,
  };
}

function getStringField(
  obj: Record<string, unknown> | undefined,
  keys: string[],
): string | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      return val.trim();
    }
  }
  return undefined;
}

function displayTargetName(rawTarget: string, cwd: string): string {
  const clean = stripLeadingDotSlash(toPosix(rawTarget.trim()));
  const cwdPosix = trimTrailingSlashes(toPosix(cwd));
  if (clean.toLowerCase().startsWith(`${cwdPosix.toLowerCase()}/`)) {
    return clean.slice(cwdPosix.length + 1);
  }
  return clean;
}

function globMightTouchDeniedRule(
  globArg: string,
  denyRules: string[],
  allowRules: string[],
  cwd: string,
  homeDir: string,
): string | null {
  const clean = stripLeadingDotSlash(toPosix(globArg.trim()));
  if (!clean) return null;
  if (findMatchingRule(clean, allowRules, cwd, homeDir)) return null;

  const direct = findMatchingRule(clean, denyRules, cwd, homeDir);
  if (direct) return direct;

  // Check if a glob pattern such as "**/*.env*" or "*.env" explicitly mentions a denied extension/basename
  const lower = clean.toLowerCase();
  for (const rule of denyRules) {
    const cleanRule = stripLeadingDotSlash(toPosix(rule)).toLowerCase();
    if (
      cleanRule === lower ||
      lower.includes(cleanRule.replace(/^\*\*\/?/, "")) ||
      (lower.includes(".env") && cleanRule.includes(".env"))
    ) {
      return rule;
    }
  }
  return null;
}

function checkSecretPatternInText(
  text: string,
  policy: DenyPolicy,
  engine: AgentShieldEngine,
): string | null {
  for (const pat of policy.denyPatterns) {
    if (!pat) continue;
    if (text.includes(pat)) {
      return pat;
    }
  }
  for (const rule of policy.deny) {
    if (isPatternIdentifier(rule) && text.includes(rule)) {
      return rule;
    }
  }
  const scan = engine.scan(text);
  if (scan.hasSecrets && scan.findings[0]) {
    return scan.findings[0].patternName;
  }
  return null;
}

function evaluateBashCommand(
  rawCommand: string,
  policy: DenyPolicy,
  cwd: string,
  homeDir: string,
  engine: AgentShieldEngine,
  deniedCommands?: string[],
): PreToolEvaluationResult {
  const variants = normalizeShellCommand(rawCommand);
  const sandbox = new AgentCommandSandbox(undefined, deniedCommands);

  // 1. Check explicit command tokens against user/default deny paths (e.g. `cat secrets.txt`, `cat .env`)
  for (const variant of variants) {
    const tokens = tokenizeCommand(variant);
    for (const token of tokens) {
      if (!token || token.startsWith("-")) continue;
      // Handle shell redirection tokens like `<.env` or `VAR=.env`
      const cleanToken = token.replace(/^[<>]+/, "");
      const targetParts = cleanToken.includes("=")
        ? [cleanToken, ...cleanToken.split("=")]
        : [cleanToken];
      for (const part of targetParts) {
        if (!part) continue;
        if (findMatchingRule(part, policy.allow, cwd, homeDir)) {
          continue;
        }
        const matchedRule = findMatchingRule(part, policy.deny, cwd, homeDir);
        if (matchedRule) {
          const disp = displayTargetName(part, cwd);
          return {
            blocked: true,
            toolName: "Bash",
            target: disp,
            matchedRule,
            reason: `Blocked by AgentShield: AI is not allowed to read ${disp}.`,
          };
        }
      }
    }

    // 2. Check denied secret identifier patterns or raw credentials inside command string
    const matchedPattern = checkSecretPatternInText(variant, policy, engine);
    if (matchedPattern) {
      return {
        blocked: true,
        toolName: "Bash",
        target: matchedPattern,
        matchedRule: matchedPattern,
        reason: `Blocked by AgentShield: AI is not allowed to access ${matchedPattern}.`,
      };
    }
  }

  // 3. Fall back to AgentCommandSandbox (catches `env`, `printenv`, curl exfiltration, unapproved egress, subshell `.env` reads, etc.)
  const egressPolicy = buildEgressPolicyFromDeny(policy);
  const inspection = sandbox.inspectCommand(rawCommand, {
    egressPolicy,
    deniedCommands,
  });
  if (inspection.isBlocked) {
    // Only bypass sandbox block when NOT a network exfiltration attempt and every sensitive-looking file token is explicitly allowlisted
    const isNetworkExfil =
      inspection.category === "credential_exfiltration" &&
      /\b(curl|wget|invoke-webrequest|irm|iwr|nc|ncat|netcat|socat|telnet)\b/i.test(rawCommand);
    const tokens = tokenizeCommand(variants[0] ?? rawCommand).filter((t) =>
      /\.(?:env|pem|key|p12|pfx|tfstate)|(?:^|[\/\\])(?:\.npmrc|\.netrc|id_rsa|id_ed25519|id_ecdsa)/i.test(
        t,
      ),
    );
    const allSensitiveTokensExplicitlyAllowed =
      !isNetworkExfil &&
      tokens.length > 0 &&
      tokens.every((t) => Boolean(findMatchingRule(t, policy.allow, cwd, homeDir)));
    if (!allSensitiveTokensExplicitlyAllowed) {
      const mentionsEnv = /\.e(?:nv|\?v|\*v)/i.test(variants.join(" "));
      return {
        blocked: true,
        toolName: "Bash",
        target: isNetworkExfil ? rawCommand : mentionsEnv ? ".env" : rawCommand,
        matchedRule: inspection.category ?? "sandbox",
        reason: isNetworkExfil
          ? `Blocked by AgentShield: ${inspection.reason ?? "Outbound network exfiltration is not allowed."}`
          : mentionsEnv
            ? "Blocked by AgentShield: AI is not allowed to read .env."
            : `Blocked by AgentShield: ${inspection.reason ?? "Command blocked by sandbox policy."}`,
      };
    }
  }

  return { blocked: false, toolName: "Bash" };
}

/**
 * Evaluates a PreToolUse hook payload (Claude Code, Cursor, or Windsurf) against
 * `.agentshield/deny.json` + AgentCommandSandbox + secret patterns.
 */
export function evaluatePreToolUseHook(
  payload: PreToolUsePayload,
  options: {
    cwd?: string;
    homeDir?: string;
    policy?: DenyPolicy;
    deniedCommands?: string[];
    circuitBreaker?: LoopSpendCircuitBreaker;
    statsPath?: string;
  } = {},
): PreToolEvaluationResult {
  const cwd = options.cwd ?? process.cwd();
  const homeDir = options.homeDir ?? homedir();
  const policy = options.policy ?? loadDenyPolicy(cwd);
  const engine = new AgentShieldEngine();

  const input = (payload.tool_input ?? payload.tool_info ?? payload) as Record<string, unknown>;
  const rawToolName =
    payload.tool_name ||
    payload.toolName ||
    payload.hook_event_name ||
    payload.agent_action_name ||
    "Tool";

  const finalize = (res: PreToolEvaluationResult): PreToolEvaluationResult => {
    if (res.blocked) {
      const cat =
        res.matchedRule === "c2_exfiltration" ||
        res.matchedRule === "policy_denied" ||
        res.matchedRule === "metadata_imds" ||
        res.matchedRule === "loopback_bypass" ||
        res.matchedRule === "outbound_firewall" ||
        res.matchedRule === "credential_exfiltration"
          ? "outbound_exfil_blocked"
          : "secret_read_blocked";
      recordAgentShieldSaving(
        {
          category: cat,
          summary: res.reason || `Blocked ${res.toolName} access`,
        },
        options.statsPath,
      );
    }
    if (options.circuitBreaker) {
      const cbInput =
        getStringField(input, ["command", "file_path", "path", "url", "pattern"]) || rawToolName;
      const cb = options.circuitBreaker.recordCall({
        toolName: rawToolName,
        input: cbInput,
        failed: res.blocked,
        errorMessage: res.reason,
      });
      if (cb.tripped) {
        return {
          blocked: true,
          toolName: rawToolName,
          target: cbInput,
          matchedRule: cb.category || "circuit_breaker",
          reason: cb.reason || res.reason,
        };
      }
    }
    return res;
  };

  const command = getStringField(input, ["command", "command_line", "cmd"]);
  const filePath = getStringField(input, ["file_path", "path", "target_file", "filePath"]);
  const pattern = getStringField(input, ["pattern", "query", "regex"]);
  const globArg = getStringField(input, ["glob"]);

  const normalizedTool = rawToolName.toLowerCase();

  // 1. Bash / Terminal / Shell execution
  if (
    command &&
    (normalizedTool.includes("bash") ||
      normalizedTool.includes("terminal") ||
      normalizedTool.includes("shell") ||
      normalizedTool.includes("run_command") ||
      !filePath)
  ) {
    return finalize({
      ...evaluateBashCommand(command, policy, cwd, homeDir, engine, options.deniedCommands),
      toolName: rawToolName,
    });
  }

  // 2. Check file path target for Read / Grep / Glob / Edit / Write / beforeReadFile / pre_read_code
  if (filePath) {
    const allowed = findMatchingRule(filePath, policy.allow, cwd, homeDir);
    if (!allowed) {
      const matched = findMatchingRule(filePath, policy.deny, cwd, homeDir);
      if (matched) {
        const disp = displayTargetName(filePath, cwd);
        return finalize({
          blocked: true,
          toolName: rawToolName,
          target: disp,
          matchedRule: matched,
          reason: `Blocked by AgentShield: AI is not allowed to read ${disp}.`,
        });
      }
    }
  }

  // 3. Check Glob/Grep glob filters (e.g. Glob { pattern: "**/.env*" } or Grep { glob: "*.pem" })
  if (globArg) {
    const matched = globMightTouchDeniedRule(globArg, policy.deny, policy.allow, cwd, homeDir);
    if (matched) {
      return finalize({
        blocked: true,
        toolName: rawToolName,
        target: globArg,
        matchedRule: matched,
        reason: `Blocked by AgentShield: AI is not allowed to read ${globArg}.`,
      });
    }
  }

  if (pattern && (normalizedTool.includes("glob") || normalizedTool.includes("find"))) {
    const matched = globMightTouchDeniedRule(pattern, policy.deny, policy.allow, cwd, homeDir);
    if (matched) {
      return finalize({
        blocked: true,
        toolName: rawToolName,
        target: pattern,
        matchedRule: matched,
        reason: `Blocked by AgentShield: AI is not allowed to read ${pattern}.`,
      });
    }
  }

  // 4. Check WebFetch / HTTP / MCP URL arguments against Outbound Domain Firewall
  const targetUrl = getStringField(input, ["url", "uri", "endpoint", "host"]);
  if (targetUrl && /^https?:\/\//i.test(targetUrl)) {
    const egressVerdict = evaluateNetworkEgress(targetUrl, buildEgressPolicyFromDeny(policy));
    if (egressVerdict.isBlocked) {
      return finalize({
        blocked: true,
        toolName: rawToolName,
        target: egressVerdict.normalizedHost || targetUrl,
        matchedRule: egressVerdict.category || "outbound_firewall",
        reason: `Blocked by AgentShield: ${egressVerdict.reason || `Outbound host '${egressVerdict.normalizedHost || targetUrl}' is not approved.`}`,
      });
    }
  }

  // 5. Check Grep pattern or raw tool input for secret key names (e.g. STRIPE_SECRET_KEY) or raw credentials
  if (pattern && !normalizedTool.includes("glob")) {
    const matched = checkSecretPatternInText(pattern, policy, engine);
    if (matched) {
      return finalize({
        blocked: true,
        toolName: rawToolName,
        target: matched,
        matchedRule: matched,
        reason: `Blocked by AgentShield: AI is not allowed to search for ${matched}.`,
      });
    }
  }

  return finalize({ blocked: false, toolName: rawToolName });
}
