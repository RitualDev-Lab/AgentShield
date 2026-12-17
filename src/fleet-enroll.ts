import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { arch, homedir, hostname, platform } from "node:os";
import { basename, dirname, join } from "node:path";
import { type SandboxDoctorReport, runSandboxDoctor } from "./doctor.js";
import {
  AGENTSHIELD_GLOBAL_DIR,
  type RemotePolicyCredentials,
  fetchRemotePolicy,
  loadCredentials,
} from "./remote-policy.js";
import { AGENTSHIELD_VERSION } from "./version.js";

export type DiscoveredToolStatus = "protected" | "unwired" | "error";

export interface DiscoveredAiTool {
  id: string;
  name: string;
  scope: "user" | "system";
  userProfile?: string;
  status: DiscoveredToolStatus;
  products: string[];
  configPath?: string;
  detail: string;
}

export interface FleetEnrollOptions {
  allUsers?: boolean;
  userHomes?: string[];
  platformOverride?: NodeJS.Platform;
  dryRun?: boolean;
  noTelemetry?: boolean;
  credentials?: RemotePolicyCredentials | null;
  fetchImpl?: typeof fetch;
  doctorDryRun?: boolean;
  spoolPath?: string;
}

export interface TelemetrySpoolEntry {
  kind: "heartbeat" | "diagnostic";
  endpointPath: "/api/v1/telemetry/heartbeat" | "/api/v1/telemetry/diagnostics";
  payload: Record<string, unknown>;
  queuedAt: string;
}

export interface FleetDaemonTickResult {
  flushedCount: number;
  remainingSpoolCount: number;
  enrollReport: FleetEnrollReport;
}

export interface OsSchedulerInstallResult {
  platform: NodeJS.Platform;
  schedulerType: "windows-schtasks" | "macos-launchd" | "linux-systemd";
  configPath: string;
  content: string;
  dryRun: boolean;
  installed: boolean;
  commandPreview: string;
  detail: string;
}

export interface FleetEnrollReport {
  timestamp: string;
  hostname: string;
  agentId: string;
  platform: NodeJS.Platform;
  arch: string;
  dryRun: boolean;
  orgId: string | null;
  policySynced: boolean;
  policyVersion: string | null;
  policyError: string | null;
  sandboxBackend: string;
  doctorOverall: SandboxDoctorReport["overallStatus"];
  userHomesScanned: string[];
  discoveredTools: DiscoveredAiTool[];
  coveragePct: number;
  healthStatus: "healthy" | "degraded" | "failing";
  telemetryShipped: boolean;
  diagnosticShipped: boolean;
  telemetryError: string | null;
}

const WINDOWS_SYSTEM_PROFILES = new Set([
  "public",
  "default",
  "default user",
  "all users",
  "defaultapppool",
]);

const MCP_STDIO_ENTRY = {
  command: "npx",
  args: ["-y", "@ritualdev-lab/agentshield", "mcp"],
};

function readJsonObj(filePath: string): Record<string, unknown> {
  if (!existsSync(filePath)) return {};
  try {
    const raw = readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function writeJsonObj(filePath: string, data: Record<string, unknown>): void {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, "utf8");
}

function resolveSandboxBackend(report: SandboxDoctorReport): string {
  for (const chk of report.checks) {
    if (chk.status === "PASS" && (chk.id.includes("landlock") || chk.id.includes("bwrap"))) {
      return chk.id.includes("bwrap") ? "landlock+bwrap" : "landlock";
    }
    if (chk.status === "PASS" && chk.id.includes("seatbelt")) {
      return "seatbelt";
    }
    if (chk.status === "PASS" && (chk.id.includes("dpapi") || chk.id.includes("appcontainer"))) {
      return "dpapi";
    }
  }
  return report.overallStatus === "ACTION_REQUIRED" ? "unverified" : "fallback";
}

function isRunningPrivileged(targetPlatform: NodeJS.Platform): boolean {
  if (targetPlatform === "win32") {
    const user = (process.env.USERNAME || "").toUpperCase();
    return user === "SYSTEM" || user.endsWith("$");
  }
  return typeof process.getuid === "function" && process.getuid() === 0;
}

/**
 * Discovers user home directories on the workstation when MDM runs as root/SYSTEM or with --all-users.
 */
export function discoverLocalUserHomes(
  options: {
    allUsers?: boolean;
    userHomes?: string[];
    platformOverride?: NodeJS.Platform;
  } = {},
): string[] {
  if (options.userHomes && options.userHomes.length > 0) {
    return Array.from(new Set(options.userHomes.filter((p) => existsSync(p))));
  }

  const targetPlatform = options.platformOverride || platform();
  const scanAll = options.allUsers ?? isRunningPrivileged(targetPlatform);
  const homes = new Set<string>();
  const currentHome = homedir();
  if (currentHome && existsSync(currentHome)) {
    homes.add(currentHome);
  }

  if (!scanAll) {
    return Array.from(homes);
  }

  const parentDir =
    targetPlatform === "win32"
      ? dirname(currentHome || "C:\\Users\\Default")
      : targetPlatform === "darwin"
        ? "/Users"
        : "/home";

  try {
    if (existsSync(parentDir)) {
      for (const entry of readdirSync(parentDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const lower = entry.name.toLowerCase();
        if (entry.name.startsWith(".")) continue;
        if (targetPlatform === "win32" && WINDOWS_SYSTEM_PROFILES.has(lower)) continue;
        if (targetPlatform === "darwin" && lower === "shared") continue;
        if (targetPlatform === "linux" && lower === "lost+found") continue;
        homes.add(join(parentDir, entry.name));
      }
    }
  } catch {
    // Non-fatal if parent user folder enumeration is restricted
  }

  return Array.from(homes);
}

function wireClaudeCodeHooks(
  settingsPath: string,
  dryRun: boolean,
): { status: DiscoveredToolStatus; detail: string } {
  if (dryRun) {
    const existing = readJsonObj(settingsPath);
    const hasHook = JSON.stringify(existing.hooks || {}).includes("agentshield");
    return {
      status: hasHook ? "protected" : "unwired",
      detail: hasHook
        ? "Claude Code PreToolUse hook already configured"
        : `Would inject AgentShield PreToolUse hook at ${settingsPath}`,
    };
  }
  const existing = readJsonObj(settingsPath);
  const hooks = (existing.hooks as Record<string, unknown[]> | undefined) ?? {};
  const preHooks = Array.isArray(hooks.PreToolUse) ? [...hooks.PreToolUse] : [];
  let changed = false;
  if (!JSON.stringify(preHooks).includes("agentshield")) {
    preHooks.push({
      matcher: "Bash|Terminal",
      hooks: [{ type: "command", command: "npx -y @ritualdev-lab/agentshield exec --claude-hook" }],
    });
    changed = true;
  }
  existing.hooks = { ...hooks, PreToolUse: preHooks };
  writeJsonObj(settingsPath, existing);
  return {
    status: "protected",
    detail: changed
      ? `Injected AgentShield PreToolUse hook in ${settingsPath}`
      : `Verified AgentShield PreToolUse hook in ${settingsPath}`,
  };
}

function wireMcpServersEntry(
  configPath: string,
  dryRun: boolean,
  label: string,
  containerKey: "mcpServers" | "servers" | "mcp" = "mcpServers",
): { status: DiscoveredToolStatus; detail: string } {
  const existing = readJsonObj(configPath);
  const map = (existing[containerKey] as Record<string, unknown> | undefined) ?? {};
  const alreadyPresent = Boolean(map.agentshield);
  if (dryRun) {
    return {
      status: alreadyPresent ? "protected" : "unwired",
      detail: alreadyPresent
        ? `${label} MCP entry already configured`
        : `Would add ${label} agentshield entry at ${configPath}`,
    };
  }
  if (!alreadyPresent) {
    map.agentshield =
      containerKey === "mcp"
        ? {
            type: "local",
            command: ["npx", "-y", "@ritualdev-lab/agentshield", "mcp"],
            enabled: true,
          }
        : containerKey === "servers"
          ? { type: "stdio", ...MCP_STDIO_ENTRY }
          : { ...MCP_STDIO_ENTRY };
    existing[containerKey] = map;
    writeJsonObj(configPath, existing);
  }
  return {
    status: "protected",
    detail: alreadyPresent
      ? `Verified ${label} protection in ${configPath}`
      : `Configured ${label} protection in ${configPath}`,
  };
}

function wireCodexTomlEntry(
  configPath: string,
  dryRun: boolean,
): { status: DiscoveredToolStatus; detail: string } {
  const raw = existsSync(configPath) ? readFileSync(configPath, "utf8") : "";
  const present = /^\s*\[mcp_servers\.agentshield\]\s*$/m.test(raw);
  if (dryRun) {
    return {
      status: present ? "protected" : "unwired",
      detail: present ? "Codex CLI agentshield MCP already present" : `Would wire ${configPath}`,
    };
  }
  if (!present) {
    mkdirSync(dirname(configPath), { recursive: true });
    const block = [
      "[mcp_servers.agentshield]",
      'command = "npx"',
      'args = ["-y", "@ritualdev-lab/agentshield", "mcp"]',
      "",
    ].join("\n");
    const sep = raw.trim().length > 0 ? (raw.endsWith("\n") ? "\n" : "\n\n") : "";
    writeFileSync(configPath, `${raw}${sep}${block}`, "utf8");
  }
  return {
    status: "protected",
    detail: present
      ? `Verified Codex CLI in ${configPath}`
      : `Configured Codex CLI in ${configPath}`,
  };
}

function resolveUserAppDataRoot(homePath: string, targetPlatform: NodeJS.Platform): string {
  if (targetPlatform === "win32") return join(homePath, "AppData", "Roaming");
  if (targetPlatform === "darwin") return join(homePath, "Library", "Application Support");
  return join(homePath, ".config");
}

function inspectAndWireSingleProfile(
  homePath: string,
  targetPlatform: NodeJS.Platform,
  dryRun: boolean,
): DiscoveredAiTool[] {
  const userProfile = basename(homePath) || "default";
  const appData = resolveUserAppDataRoot(homePath, targetPlatform);
  const discovered: DiscoveredAiTool[] = [];

  const attempt = (
    id: string,
    name: string,
    configPath: string,
    action: () => { status: DiscoveredToolStatus; detail: string },
  ) => {
    try {
      const res = action();
      discovered.push({
        id,
        name,
        scope: "user",
        userProfile,
        status: res.status,
        products: ["agentshield"],
        configPath,
        detail: res.detail,
      });
    } catch (err) {
      discovered.push({
        id,
        name,
        scope: "user",
        userProfile,
        status: "error",
        products: ["agentshield"],
        configPath,
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  };

  // 1. Claude Code (~/.claude)
  const claudeDir = join(homePath, ".claude");
  if (existsSync(claudeDir)) {
    const settingsPath = join(claudeDir, "settings.json");
    attempt("claude-code", "Claude Code", settingsPath, () =>
      wireClaudeCodeHooks(settingsPath, dryRun),
    );
  }

  // 2. Claude Desktop
  const claudeDesktopDir = join(appData, "Claude");
  if (existsSync(claudeDesktopDir)) {
    const cfg = join(claudeDesktopDir, "claude_desktop_config.json");
    attempt("claude-desktop", "Claude Desktop", cfg, () =>
      wireMcpServersEntry(cfg, dryRun, "Claude Desktop"),
    );
  }

  // 3. Cursor (~/.cursor)
  const cursorDir = join(homePath, ".cursor");
  if (existsSync(cursorDir)) {
    const cfg = join(cursorDir, "mcp.json");
    attempt("cursor", "Cursor", cfg, () => wireMcpServersEntry(cfg, dryRun, "Cursor"));
  }

  // 4. Windsurf (~/.codeium/windsurf)
  const windsurfDir = join(homePath, ".codeium", "windsurf");
  if (existsSync(windsurfDir)) {
    const cfg = join(windsurfDir, "mcp_config.json");
    attempt("windsurf", "Windsurf", cfg, () => wireMcpServersEntry(cfg, dryRun, "Windsurf"));
  }

  // 5. Antigravity (~/.gemini/antigravity or ~/.antigravity)
  const agyGeminiDir = join(homePath, ".gemini", "antigravity");
  const agyDotDir = join(homePath, ".antigravity");
  if (existsSync(agyGeminiDir)) {
    const cfg = join(agyGeminiDir, "mcp_config.json");
    attempt("antigravity", "Antigravity", cfg, () =>
      wireMcpServersEntry(cfg, dryRun, "Antigravity"),
    );
  } else if (existsSync(agyDotDir)) {
    const cfg = join(agyDotDir, "mcp.json");
    attempt("antigravity", "Antigravity", cfg, () =>
      wireMcpServersEntry(cfg, dryRun, "Antigravity"),
    );
  }

  // 6. VS Code / GitHub Copilot MCP
  const vscodeUserDir = join(appData, "Code", "User");
  if (existsSync(vscodeUserDir)) {
    const cfg = join(vscodeUserDir, "mcp.json");
    attempt("vscode-copilot", "VS Code / Copilot", cfg, () =>
      wireMcpServersEntry(cfg, dryRun, "VS Code Copilot", "servers"),
    );
    const clineDir = join(vscodeUserDir, "globalStorage", "saoudrizwan.claude-dev");
    if (existsSync(clineDir)) {
      const clineCfg = join(clineDir, "settings", "cline_mcp_settings.json");
      attempt("cline-roo", "Cline / Roo Code", clineCfg, () =>
        wireMcpServersEntry(clineCfg, dryRun, "Cline"),
      );
    }
  }

  // 7. OpenCode
  const openCodeDir = join(homePath, ".config", "opencode");
  if (existsSync(openCodeDir)) {
    const cfg = join(openCodeDir, "opencode.json");
    attempt("opencode", "OpenCode", cfg, () => wireMcpServersEntry(cfg, dryRun, "OpenCode", "mcp"));
  }

  // 8. Codex CLI
  const codexDir = join(homePath, ".codex");
  if (existsSync(codexDir)) {
    const cfg = join(codexDir, "config.toml");
    attempt("codex", "Codex CLI", cfg, () => wireCodexTomlEntry(cfg, dryRun));
  }

  // 9. Shadow-AI local tools (detected honestly even when unhookable automatically)
  if (existsSync(join(homePath, ".ollama"))) {
    discovered.push({
      id: "ollama",
      name: "Ollama Local LLM",
      scope: "user",
      userProfile,
      status: "unwired",
      products: ["agentshield"],
      detail: "Local ~/.ollama directory detected; requires local proxy/gateway wrapper",
    });
  }
  if (existsSync(join(homePath, ".aider.conf.yml")) || existsSync(join(homePath, ".aider"))) {
    discovered.push({
      id: "aider",
      name: "Aider CLI",
      scope: "user",
      userProfile,
      status: "unwired",
      products: ["agentshield"],
      detail: "Aider configuration detected; route via `agentshield exec` or git hook",
    });
  }

  return discovered;
}

const DEFAULT_SPOOL_FILE = join(AGENTSHIELD_GLOBAL_DIR, "telemetry-queue.jsonl");

export function resolveSpoolPath(explicitPath?: string): string {
  return explicitPath || process.env.AGENTSHIELD_SPOOL_FILE || DEFAULT_SPOOL_FILE;
}

function readSpoolLines(target: string): string[] {
  try {
    return readFileSync(target, "utf8")
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);
  } catch {
    return [];
  }
}

/**
 * Appends a failed offline heartbeat or diagnostic event to a bounded JSONL spool (~/.agentshield/telemetry-queue.jsonl).
 */
export function enqueueTelemetrySpool(
  entry: TelemetrySpoolEntry,
  spoolPath?: string,
  maxEntries = 200,
): number {
  const target = resolveSpoolPath(spoolPath);
  try {
    mkdirSync(dirname(target), { recursive: true });
    let lines = existsSync(target) ? readSpoolLines(target) : [];
    lines.push(JSON.stringify(entry));
    if (lines.length > maxEntries) {
      lines = lines.slice(lines.length - maxEntries);
    }
    writeFileSync(target, `${lines.join("\n")}\n`, { encoding: "utf8", mode: 0o600 });
    return lines.length;
  } catch {
    return 0;
  }
}

/**
 * Flushes previously queued offline telemetry events when connectivity resumes.
 */
export async function flushTelemetrySpool(
  creds: RemotePolicyCredentials | null | undefined,
  options: { spoolPath?: string; fetchImpl?: typeof fetch } = {},
): Promise<{ flushed: number; remaining: number }> {
  const target = resolveSpoolPath(options.spoolPath);
  if (
    !creds?.orgId ||
    !creds?.token ||
    !existsSync(target) ||
    process.env.AGENTSHIELD_AIR_GAPPED === "1" ||
    process.env.RITUAL_AIR_GAPPED === "1"
  ) {
    return { flushed: 0, remaining: existsSync(target) ? readSpoolLines(target).length : 0 };
  }

  const lines = readSpoolLines(target);
  if (lines.length === 0) return { flushed: 0, remaining: 0 };

  const endpoint = (creds.endpoint || "https://shield.ritualdev.in").replace(/\/$/, "");
  const fetchImpl = options.fetchImpl || fetch;
  const keep: string[] = [];
  let flushed = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    try {
      const parsed = JSON.parse(rawLine) as TelemetrySpoolEntry;
      if (!parsed?.endpointPath || !parsed?.payload) continue;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 8000);
      try {
        const res = await fetchImpl(`${endpoint}${parsed.endpointPath}`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${creds.token}`,
            "X-AgentShield-Org": creds.orgId,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(parsed.payload),
          signal: ctrl.signal,
        });
        if (res.ok || res.status === 400 || res.status === 422) {
          flushed += 1;
        } else {
          keep.push(rawLine, ...lines.slice(i + 1));
          break;
        }
      } finally {
        clearTimeout(timer);
      }
    } catch {
      keep.push(rawLine, ...lines.slice(i + 1));
      break;
    }
  }

  writeFileSync(target, keep.length > 0 ? `${keep.join("\n")}\n` : "", {
    encoding: "utf8",
    mode: 0o600,
  });
  return { flushed, remaining: keep.length };
}

/**
 * Ships silent endpoint diagnostics (install/sync/sandbox/wiring failures) to the Control Plane,
 * spilling to ~/.agentshield/telemetry-queue.jsonl if offline.
 */
export async function shipFleetDiagnostic(
  creds: RemotePolicyCredentials,
  event: {
    agentId: string;
    hostname: string;
    severity?: "info" | "warning" | "error" | "critical";
    errorCode: string;
    summary: string;
    details?: Record<string, unknown>;
    platformOverride?: NodeJS.Platform;
    spoolPath?: string;
  },
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  if (process.env.AGENTSHIELD_AIR_GAPPED === "1" || process.env.RITUAL_AIR_GAPPED === "1") {
    return false;
  }
  const endpoint = (creds.endpoint || "https://shield.ritualdev.in").replace(/\/$/, "");
  const payload = {
    agentId: event.agentId,
    hostname: event.hostname,
    product: "agentshield",
    osPlatform: event.platformOverride || platform(),
    arch: arch(),
    cliVersion: AGENTSHIELD_VERSION,
    severity: event.severity || "error",
    errorCode: event.errorCode,
    summary: event.summary,
    details: event.details || {},
  };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetchImpl(`${endpoint}/api/v1/telemetry/diagnostics`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${creds.token}`,
        "X-AgentShield-Org": creds.orgId,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      signal: ctrl.signal,
    });
    if (res.ok) return true;
    enqueueTelemetrySpool(
      {
        kind: "diagnostic",
        endpointPath: "/api/v1/telemetry/diagnostics",
        payload,
        queuedAt: new Date().toISOString(),
      },
      event.spoolPath,
    );
    return false;
  } catch {
    enqueueTelemetrySpool(
      {
        kind: "diagnostic",
        endpointPath: "/api/v1/telemetry/diagnostics",
        payload,
        queuedAt: new Date().toISOString(),
      },
      event.spoolPath,
    );
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Zero-touch multi-user AI discovery, global IDE protection wiring, sandbox diagnostics & fleet check-in.
 */
export async function runFleetEnroll(options: FleetEnrollOptions = {}): Promise<FleetEnrollReport> {
  const targetPlatform = options.platformOverride || platform();
  const host = hostname() || "unknown-host";
  const agentId = `${host}`
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, "-")
    .slice(0, 80);
  const dryRun = Boolean(options.dryRun);
  const creds = options.credentials !== undefined ? options.credentials : loadCredentials();
  const fetchImpl = options.fetchImpl || fetch;

  const userHomes = discoverLocalUserHomes({
    allUsers: options.allUsers,
    userHomes: options.userHomes,
    platformOverride: targetPlatform,
  });

  const discoveredTools: DiscoveredAiTool[] = [];
  for (const homePath of userHomes) {
    discoveredTools.push(...inspectAndWireSingleProfile(homePath, targetPlatform, dryRun));
  }

  const doctor = runSandboxDoctor({
    platformOverride: targetPlatform,
    dryRun: options.doctorDryRun ?? dryRun,
  });
  const sandboxBackend = resolveSandboxBackend(doctor);

  let policySynced = false;
  let policyVersion: string | null = null;
  let policyError: string | null = null;

  if (!creds?.orgId || !creds?.token) {
    policyError = "NO_ORG_CREDENTIALS: missing ~/.agentshield/credentials.json or MDM enroll.json";
  } else {
    const syncRes = await fetchRemotePolicy(creds, { timeoutMs: 10000 });
    if (syncRes.policy && !syncRes.error) {
      policySynced = true;
      policyVersion = syncRes.policy.policyVersion;
    } else {
      policyError = syncRes.error || "POLICY_SYNC_FAILED";
    }
  }

  const protectedCount = discoveredTools.filter((t) => t.status === "protected").length;
  const coveragePct =
    discoveredTools.length > 0
      ? Math.round((protectedCount / discoveredTools.length) * 1000) / 10
      : 100;

  const hasToolErrors = discoveredTools.some((t) => t.status === "error");
  const hasUnwiredTools = discoveredTools.some((t) => t.status === "unwired");
  const lastErrorCode = policyError
    ? creds
      ? "POLICY_SYNC_FAILED"
      : "NO_ORG_CREDENTIALS"
    : hasToolErrors
      ? "IDE_WIRING_ERROR"
      : doctor.overallStatus === "ACTION_REQUIRED"
        ? "SANDBOX_ACTION_REQUIRED"
        : undefined;

  const healthStatus: FleetEnrollReport["healthStatus"] =
    lastErrorCode || hasToolErrors
      ? "failing"
      : hasUnwiredTools || doctor.overallStatus === "DEGRADED"
        ? "degraded"
        : "healthy";

  let telemetryShipped = false;
  let diagnosticShipped = false;
  let telemetryError: string | null = null;

  const airGapped =
    process.env.AGENTSHIELD_AIR_GAPPED === "1" || process.env.RITUAL_AIR_GAPPED === "1";

  if (!dryRun && !options.noTelemetry && !airGapped && creds?.orgId && creds?.token) {
    const endpoint = (creds.endpoint || "https://shield.ritualdev.in").replace(/\/$/, "");
    const hbPayload = {
      agentId,
      hostname: host,
      agentRuntime: "fleet-enroll",
      osPlatform: targetPlatform,
      arch: arch(),
      sandboxBackend,
      cliVersions: { agentshield: AGENTSHIELD_VERSION },
      discoveredTools,
      coveragePct,
      healthStatus,
      lastErrorCode,
      lastErrorSummary: policyError || undefined,
    };
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const hbRes = await fetchImpl(`${endpoint}/api/v1/telemetry/heartbeat`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${creds.token}`,
          "X-AgentShield-Org": creds.orgId,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(hbPayload),
        signal: ctrl.signal,
      });
      telemetryShipped = hbRes.ok;
      if (!hbRes.ok) {
        telemetryError = `Heartbeat returned HTTP ${hbRes.status}`;
        enqueueTelemetrySpool(
          {
            kind: "heartbeat",
            endpointPath: "/api/v1/telemetry/heartbeat",
            payload: hbPayload,
            queuedAt: new Date().toISOString(),
          },
          options.spoolPath,
        );
      }
    } catch (err) {
      telemetryError = err instanceof Error ? err.message : String(err);
      enqueueTelemetrySpool(
        {
          kind: "heartbeat",
          endpointPath: "/api/v1/telemetry/heartbeat",
          payload: hbPayload,
          queuedAt: new Date().toISOString(),
        },
        options.spoolPath,
      );
    } finally {
      clearTimeout(timer);
    }

    if (lastErrorCode || healthStatus === "failing") {
      diagnosticShipped = await shipFleetDiagnostic(
        creds,
        {
          agentId,
          hostname: host,
          severity: policyError ? "error" : "warning",
          errorCode: lastErrorCode || "FLEET_ENROLL_DEGRADED",
          summary:
            policyError ||
            `Fleet enroll detected issues (doctor=${doctor.overallStatus}, sandbox=${sandboxBackend})`,
          details: {
            sandboxBackend,
            doctorOverall: doctor.overallStatus,
            coveragePct,
            toolErrors: discoveredTools
              .filter((t) => t.status === "error")
              .map((t) => `${t.id}:${t.detail}`),
          },
          platformOverride: targetPlatform,
          spoolPath: options.spoolPath,
        },
        fetchImpl,
      );
    }
  }

  return {
    timestamp: new Date().toISOString(),
    hostname: host,
    agentId,
    platform: targetPlatform,
    arch: arch(),
    dryRun,
    orgId: creds?.orgId || null,
    policySynced,
    policyVersion,
    policyError,
    sandboxBackend,
    doctorOverall: doctor.overallStatus,
    userHomesScanned: userHomes,
    discoveredTools,
    coveragePct,
    healthStatus,
    telemetryShipped,
    diagnosticShipped,
    telemetryError,
  };
}

/**
 * Runs one scheduled fleet reconciliation pass: drains spooled offline events,
 * pulls signed policy, self-heals IDE hooks across user profiles, and ships health.
 */
export async function runFleetDaemonTick(
  options: FleetEnrollOptions = {},
): Promise<FleetDaemonTickResult> {
  const creds = options.credentials !== undefined ? options.credentials : loadCredentials();
  const spool = options.dryRun
    ? { flushed: 0, remaining: readSpoolLines(resolveSpoolPath(options.spoolPath)).length }
    : await flushTelemetrySpool(creds, {
        spoolPath: options.spoolPath,
        fetchImpl: options.fetchImpl,
      });

  const enrollReport = await runFleetEnroll({
    allUsers: options.allUsers ?? true,
    ...options,
    credentials: creds,
  });

  return {
    flushedCount: spool.flushed,
    remainingSpoolCount: readSpoolLines(resolveSpoolPath(options.spoolPath)).length,
    enrollReport,
  };
}

/**
 * Generates and optionally registers an OS-native scheduled background sync task
 * (Windows Task Scheduler, macOS launchd plist, or Linux systemd service+timer).
 */
export function installOsFleetScheduler(
  options: {
    platformOverride?: NodeJS.Platform;
    intervalMinutes?: number;
    binaryCommand?: string;
    targetDir?: string;
    dryRun?: boolean;
  } = {},
): OsSchedulerInstallResult {
  const targetPlatform = options.platformOverride || platform();
  const intervalMin = Math.max(5, Math.min(1440, Math.floor(options.intervalMinutes ?? 30)));
  const execBase = basename(process.execPath || "").toLowerCase();
  const isStandaloneBinary =
    Boolean(execBase) &&
    !execBase.startsWith("node") &&
    !execBase.startsWith("bun") &&
    !execBase.startsWith("tsx");
  const resolvedBin = isStandaloneBinary ? `"${process.execPath}"` : "agentshield";
  const cmd = options.binaryCommand || `${resolvedBin} fleet-daemon --once --all-users --quiet`;
  const dryRun = options.dryRun ?? false;

  if (targetPlatform === "win32") {
    const taskName = "RitualDevAgentShieldFleetSync";
    const args = [
      "/Create",
      "/F",
      "/TN",
      taskName,
      "/TR",
      `cmd /c ${cmd}`,
      "/SC",
      "MINUTE",
      "/MO",
      String(intervalMin),
      ...(isRunningPrivileged("win32") ? ["/RU", "SYSTEM"] : []),
    ];
    const configPath = join(
      options.targetDir || join(process.env.ProgramData || "C:\\ProgramData", "RitualDev"),
      "agentshield-fleet-task.json",
    );
    const content = JSON.stringify(
      { taskName, intervalMinutes: intervalMin, command: cmd, args },
      null,
      2,
    );
    const commandPreview = `schtasks ${args.map((a) => (a.includes(" ") ? `"${a}"` : a)).join(" ")}`;
    let installed = false;
    let detail = `Planned Windows Scheduled Task '${taskName}' (every ${intervalMin}m)`;
    if (!dryRun) {
      mkdirSync(dirname(configPath), { recursive: true });
      writeFileSync(configPath, `${content}\n`, "utf8");
      const res = spawnSync("schtasks", args, { encoding: "utf8" });
      installed = res.status === 0;
      detail = installed
        ? `Registered Windows Scheduled Task '${taskName}' (every ${intervalMin}m)`
        : `Wrote ${configPath}; schtasks returned ${res.status ?? "error"}: ${(res.stderr || res.stdout || "").trim()}`;
    }
    return {
      platform: targetPlatform,
      schedulerType: "windows-schtasks",
      configPath,
      content,
      dryRun,
      installed,
      commandPreview,
      detail,
    };
  }

  if (targetPlatform === "darwin") {
    const label = "in.ritualdev.agentshield.fleet";
    const configPath = join(options.targetDir || "/Library/LaunchDaemons", `${label}.plist`);
    const intervalSec = intervalMin * 60;
    const content = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>${label}</string>
    <key>ProgramArguments</key>
    <array>
      <string>/bin/sh</string>
      <string>-lc</string>
      <string>${cmd}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StartInterval</key>
    <integer>${intervalSec}</integer>
  </dict>
</plist>
`;
    let installed = false;
    let detail = `Planned launchd plist at ${configPath}`;
    if (!dryRun) {
      mkdirSync(dirname(configPath), { recursive: true });
      writeFileSync(configPath, content, "utf8");
      const res = spawnSync("launchctl", ["bootstrap", "system", configPath], { encoding: "utf8" });
      installed = res.status === 0;
      detail = installed
        ? `Loaded launchd daemon ${label} (every ${intervalMin}m)`
        : `Wrote ${configPath} (bootstrap exit ${res.status ?? "skipped"})`;
    }
    return {
      platform: targetPlatform,
      schedulerType: "macos-launchd",
      configPath,
      content,
      dryRun,
      installed,
      commandPreview: `launchctl bootstrap system ${configPath}`,
      detail,
    };
  }

  const unitDir = options.targetDir || "/etc/systemd/system";
  const configPath = join(unitDir, "agentshield-fleet.timer");
  const servicePath = join(unitDir, "agentshield-fleet.service");
  const serviceContent = `[Unit]
Description=RitualDev AgentShield Zero-Touch Fleet Sync

[Service]
Type=oneshot
ExecStart=/bin/sh -lc "${cmd}"
`;
  const timerContent = `[Unit]
Description=Run AgentShield Fleet Sync every ${intervalMin}m

[Timer]
OnBootSec=2min
OnUnitActiveSec=${intervalMin}min
Persistent=true

[Install]
WantedBy=timers.target
`;
  let installed = false;
  let detail = `Planned systemd timer at ${configPath}`;
  if (!dryRun) {
    mkdirSync(unitDir, { recursive: true });
    writeFileSync(servicePath, serviceContent, "utf8");
    writeFileSync(configPath, timerContent, "utf8");
    const res = spawnSync("systemctl", ["enable", "--now", "agentshield-fleet.timer"], {
      encoding: "utf8",
    });
    installed = res.status === 0;
    detail = installed
      ? `Enabled systemd timer agentshield-fleet.timer (every ${intervalMin}m)`
      : `Wrote ${servicePath} and ${configPath}`;
  }
  return {
    platform: targetPlatform,
    schedulerType: "linux-systemd",
    configPath,
    content: `${serviceContent}\n---\n${timerContent}`,
    dryRun,
    installed,
    commandPreview: "systemctl enable --now agentshield-fleet.timer",
    detail,
  };
}
