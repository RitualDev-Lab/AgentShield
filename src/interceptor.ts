import { type ChildProcess, spawn } from "node:child_process";
import { homedir, platform } from "node:os";
import { Transform } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { AgentShieldEngine } from "./engine.js";
import {
  type IsolationMechanism,
  KernelSandboxConfinement,
  buildAppContainerCommand,
  buildBubblewrapCommand,
  buildSeatbeltCommand,
} from "./kernel.js";
import { AgentCommandSandbox, type CommandInspectionResult } from "./sandbox.js";

export interface StdioInterceptorOptions {
  workspaceDir?: string;
  enableKernelSandbox?: boolean;
  requireIsolation?: boolean;
  sandboxBackend?: "auto" | "bwrap" | "landlock" | "appcontainer" | "seatbelt" | "process";
  appContainerSid?: string;
  maskStyle?: "token" | "hash" | "asterisk";
  deniedCommands?: string[];
  auditOnly?: boolean;
  onBlock?: (inspection: CommandInspectionResult) => void;
  targetPlatform?: NodeJS.Platform;
  dryRunCommand?: boolean;
}

export type { IsolationMechanism } from "./kernel.js";

export interface InterceptedExecutionResult {
  exitCode: number;
  isBlocked: boolean;
  blockReason?: string;
  totalSecretsScrubbed: number;
  auditBypassed?: boolean;
  isolationMechanism: IsolationMechanism;
  isolationNotice: string;
  downgradedIsolation?: boolean;
}

export interface RedactingStreamOptions {
  maskStyle?: "token" | "hash" | "asterisk";
  onSecretFound?: (count: number) => void;
  maxWindowSize?: number;
  maxMultilineBuffer?: number;
}

const PEM_START_REGEX =
  /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?(?:PRIVATE )?KEY(?: BLOCK)?-----/;
const PEM_END_REGEX =
  /-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?(?:PRIVATE )?KEY(?: BLOCK)?-----/;

function findUnclosedPemStartIndex(text: string): number {
  let searchPos = 0;
  while (searchPos < text.length) {
    const remaining = text.slice(searchPos);
    const startMatch = remaining.match(PEM_START_REGEX);
    if (!startMatch || startMatch.index === undefined) {
      return -1;
    }
    const absStart = searchPos + startMatch.index;
    const afterStart = text.slice(absStart + startMatch[0].length);
    const endMatch = afterStart.match(PEM_END_REGEX);
    if (!endMatch || endMatch.index === undefined) {
      return absStart;
    }
    searchPos = absStart + startMatch[0].length + endMatch.index + endMatch[0].length;
  }
  return -1;
}

function findPotentialPemPrefixIndex(text: string): number {
  if (PEM_END_REGEX.test(text.trimEnd())) return -1;
  const match = text.match(
    /(?<!END [A-Z0-9 ]*)-{1,5}(?:B(?:E(?:G(?:I(?:N(?: (?:[A-Z0-9 ]*)?)?)?)?)?)?)?$/,
  );
  return match && match.index !== undefined ? match.index : -1;
}

/**
 * Boundary-Safe Real-Time Redacting Stream:
 * Protects against stream fragmentation, multi-byte UTF-8 boundary slicing,
 * multiline PEM private key exposure, and oversized payload denial-of-service.
 */
export class RedactingStream extends Transform {
  private engine: AgentShieldEngine;
  private maskStyle: "token" | "hash" | "asterisk";
  private onSecretFound?: (count: number) => void;
  private maxWindowSize: number;
  private maxMultilineBuffer: number;
  private maxUnbrokenBuffer: number;
  private decoder: StringDecoder;
  private pendingBuffer = "";

  constructor(engine: AgentShieldEngine, options: RedactingStreamOptions = {}) {
    super();
    this.engine = engine;
    this.maskStyle = options.maskStyle || "token";
    this.onSecretFound = options.onSecretFound;
    this.maxWindowSize = options.maxWindowSize ?? 512;
    this.maxMultilineBuffer = options.maxMultilineBuffer ?? 64 * 1024;
    this.maxUnbrokenBuffer = 16 * 1024;
    this.decoder = new StringDecoder("utf8");
  }

  override _transform(
    chunk: Buffer | string,
    _encoding: BufferEncoding,
    callback: (error?: Error | null, data?: Buffer) => void,
  ): void {
    const textChunk = Buffer.isBuffer(chunk) ? this.decoder.write(chunk) : chunk;
    this.pendingBuffer += textChunk;

    let candidateText = "";

    // 1. Check for multiline PEM blocks
    const unclosedPemIdx = findUnclosedPemStartIndex(this.pendingBuffer);
    if (unclosedPemIdx !== -1) {
      const openLength = this.pendingBuffer.length - unclosedPemIdx;
      if (openLength > this.maxMultilineBuffer) {
        // Fail-closed: oversized unclosed private key block
        this.pendingBuffer = `${this.pendingBuffer.slice(0, unclosedPemIdx)}[AGENT_SHIELD:PRIVATE_KEY_BLOCK:TRUNCATED_OVERSIZED]`;
        if (this.onSecretFound) this.onSecretFound(1);
        candidateText = this.pendingBuffer;
        this.pendingBuffer = "";
      } else {
        // Hold unclosed PEM block in pendingBuffer; process preceding text
        candidateText = this.pendingBuffer.slice(0, unclosedPemIdx);
        this.pendingBuffer = this.pendingBuffer.slice(unclosedPemIdx);
      }
    } else {
      // Check for partial PEM header at the very tail
      const potentialPemIdx = findPotentialPemPrefixIndex(this.pendingBuffer);
      if (potentialPemIdx !== -1) {
        candidateText = this.pendingBuffer.slice(0, potentialPemIdx);
        this.pendingBuffer = this.pendingBuffer.slice(potentialPemIdx);
      } else {
        candidateText = this.pendingBuffer;
        this.pendingBuffer = "";
      }
    }

    if (candidateText.length === 0) {
      callback(null, Buffer.alloc(0));
      return;
    }

    // 2. Safe single-line & delimiter boundary windowing
    let safeSlice = "";
    let trailingSlice = "";

    // Check if there are closed PEM blocks ending in candidateText to preserve them intact
    let lastClosedPemEnd = -1;
    let pemSearchPos = 0;
    while (pemSearchPos < candidateText.length) {
      const remaining = candidateText.slice(pemSearchPos);
      const startMatch = remaining.match(PEM_START_REGEX);
      if (!startMatch || startMatch.index === undefined) break;
      const absStart = pemSearchPos + startMatch.index;
      const afterStart = candidateText.slice(absStart + startMatch[0].length);
      const endMatch = afterStart.match(PEM_END_REGEX);
      if (!endMatch || endMatch.index === undefined) break;
      const absEnd = absStart + startMatch[0].length + endMatch.index + endMatch[0].length;
      lastClosedPemEnd = absEnd;
      pemSearchPos = absEnd;
    }

    if (lastClosedPemEnd !== -1) {
      safeSlice = candidateText.slice(0, lastClosedPemEnd);
      const postPem = candidateText.slice(lastClosedPemEnd);
      const lastNewline = postPem.lastIndexOf("\n");
      if (lastNewline !== -1) {
        safeSlice += postPem.slice(0, lastNewline + 1);
        trailingSlice = postPem.slice(lastNewline + 1);
      } else {
        trailingSlice = postPem;
      }
    } else {
      const lastNewline = candidateText.lastIndexOf("\n");
      if (lastNewline !== -1) {
        safeSlice = candidateText.slice(0, lastNewline + 1);
        trailingSlice = candidateText.slice(lastNewline + 1);
      } else {
        trailingSlice = candidateText;
      }
    }

    // If trailingSlice without newline exceeds safety threshold, split at safe delimiter
    if (trailingSlice.length > this.maxWindowSize * 2) {
      const adjustSplitForSecrets = (candidateSplit: number): number => {
        let split = candidateSplit;
        const boundaryWindow = trailingSlice.slice(
          0,
          Math.min(trailingSlice.length, split + this.maxWindowSize),
        );
        const findings = this.engine.scan(boundaryWindow, { includeRaw: true });
        let changed = true;
        while (changed) {
          changed = false;
          for (const finding of findings) {
            if (!finding.raw) continue;
            let searchFrom = 0;
            while (searchFrom <= boundaryWindow.length - finding.raw.length) {
              const matchPos = boundaryWindow.indexOf(finding.raw, searchFrom);
              if (matchPos === -1) break;
              const matchEnd = matchPos + finding.raw.length;
              if (split > matchPos && split < matchEnd) {
                split = matchPos;
                changed = true;
                break;
              }
              searchFrom = matchPos + Math.max(1, finding.raw.length);
            }
          }
        }
        return split;
      };

      let splitIndex = -1;
      const searchEnd = trailingSlice.length - this.maxWindowSize;
      for (let i = searchEnd; i >= 0; i--) {
        const char = trailingSlice[i];
        if (
          char === " " ||
          char === "\t" ||
          char === "," ||
          char === ";" ||
          char === "}" ||
          char === "]"
        ) {
          splitIndex = i + 1;
          break;
        }
      }

      if (splitIndex !== -1) {
        splitIndex = adjustSplitForSecrets(splitIndex);
      }

      if (splitIndex > 0) {
        safeSlice += trailingSlice.slice(0, splitIndex);
        trailingSlice = trailingSlice.slice(splitIndex);
      } else if (trailingSlice.length > this.maxUnbrokenBuffer) {
        // Fail-closed forced cut for unbroken oversized tokens, preserving any straddling secret
        const candidateForced = trailingSlice.length - this.maxWindowSize;
        const adjustedForced = adjustSplitForSecrets(candidateForced);
        const forcedSplit = adjustedForced > 0 ? adjustedForced : candidateForced;
        safeSlice += trailingSlice.slice(0, forcedSplit);
        trailingSlice = trailingSlice.slice(forcedSplit);
      }
    }

    // Restore trailingSlice to front of pendingBuffer
    this.pendingBuffer = trailingSlice + this.pendingBuffer;

    if (safeSlice.length > 0) {
      const result = this.engine.scanAndRedact(safeSlice, { maskStyle: this.maskStyle });
      if (result.hasSecrets && this.onSecretFound) {
        this.onSecretFound(result.totalFound);
      }
      callback(null, Buffer.from(result.sanitizedText, "utf8"));
    } else {
      callback(null, Buffer.alloc(0));
    }
  }

  override _flush(callback: (error?: Error | null, data?: Buffer) => void): void {
    const trailingUtf8 = this.decoder.end();
    this.pendingBuffer += trailingUtf8;

    if (this.pendingBuffer.length === 0) {
      callback();
      return;
    }

    // Fail-closed check: unclosed PEM block or partial header at EOF
    const unclosedIdx = findUnclosedPemStartIndex(this.pendingBuffer);
    if (unclosedIdx !== -1) {
      this.pendingBuffer = `${this.pendingBuffer.slice(0, unclosedIdx)}[AGENT_SHIELD:PRIVATE_KEY_BLOCK:TRUNCATED]`;
      if (this.onSecretFound) this.onSecretFound(1);
    } else {
      const partialHeaderIdx = findPotentialPemPrefixIndex(this.pendingBuffer);
      if (partialHeaderIdx !== -1 && this.pendingBuffer.slice(partialHeaderIdx).length >= 5) {
        this.pendingBuffer = `${this.pendingBuffer.slice(0, partialHeaderIdx)}[AGENT_SHIELD:PRIVATE_KEY_BLOCK:TRUNCATED]`;
        if (this.onSecretFound) this.onSecretFound(1);
      }
    }

    const result = this.engine.scanAndRedact(this.pendingBuffer, { maskStyle: this.maskStyle });
    if (result.hasSecrets && this.onSecretFound) {
      this.onSecretFound(result.totalFound);
    }

    this.pendingBuffer = "";
    callback(null, Buffer.from(result.sanitizedText, "utf8"));
  }
}

/**
 * Creates a Node.js Transform stream that transparently scrubs credentials and high-entropy
 * secrets from output streams chunk-by-chunk in real time.
 */
export function createRedactingStream(
  engine: AgentShieldEngine,
  maskStyle: "token" | "hash" | "asterisk" = "token",
  onSecretFound?: (count: number) => void,
  options?: Omit<RedactingStreamOptions, "maskStyle" | "onSecretFound">,
): RedactingStream {
  return new RedactingStream(engine, {
    ...options,
    maskStyle,
    onSecretFound,
  });
}

/**
 * High-Assurance Agent Stdio Interceptor:
 * Replaces pure regex blocklists with real-time stream scrubbing and OS-level containment.
 */
/**
 * Sanitizes the host environment before passing it to sandboxed agent child processes.
 * Strips or redacts any variables containing secret keywords (KEY, SECRET, TOKEN, PASSWORD, etc.)
 * to prevent cleartext credential leaks via /proc/self/environ or shell parameter expansion.
 */
export function sanitizeProcessEnvironment(
  sourceEnv: NodeJS.ProcessEnv = process.env,
  customAllowlist: string[] = [],
): NodeJS.ProcessEnv {
  const safeEnv: NodeJS.ProcessEnv = {};

  const ALWAYS_ALLOWED = new Set([
    "PATH",
    "NODE_PATH",
    "HOME",
    "USER",
    "USERNAME",
    "LOGNAME",
    "SHELL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PWD",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SHLVL",
    "EDITOR",
    "VISUAL",
    "COLORTERM",
    "FORCE_COLOR",
    "NODE_ENV",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "OS",
    "PROCESSOR_ARCHITECTURE",
  ]);

  const SENSITIVE_KEY_PATTERN =
    /(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE|APIKEY|ACCESS|WEBHOOK|SIGNING|HASH|BEARER|SSH|CERT|PGPASS|DATABASE_URL|CONN_STR)/i;

  for (const [key, val] of Object.entries(sourceEnv)) {
    if (val === undefined) continue;

    if (customAllowlist.includes(key)) {
      safeEnv[key] = val;
      continue;
    }

    if (ALWAYS_ALLOWED.has(key.toUpperCase())) {
      safeEnv[key] = val;
      continue;
    }

    if (SENSITIVE_KEY_PATTERN.test(key)) {
      safeEnv[key] = "[REDACTED_BY_AGENTSHIELD_ENV_GATE]";
      continue;
    }

    safeEnv[key] = val;
  }

  return safeEnv;
}

export class AgentStdioInterceptor {
  private engine: AgentShieldEngine;
  private sandbox: AgentCommandSandbox;
  private kernel: KernelSandboxConfinement;

  constructor(engine?: AgentShieldEngine, workspaceDir: string = process.cwd()) {
    this.engine = engine || new AgentShieldEngine();
    this.sandbox = new AgentCommandSandbox();
    this.kernel = new KernelSandboxConfinement(workspaceDir);
  }

  /**
   * Evaluates command against AST heuristics and kernel isolation rules, then executes
   * with transparent bi-directional stream redaction.
   */
  public async execute(
    command: string,
    options: StdioInterceptorOptions = {},
  ): Promise<InterceptedExecutionResult> {
    let auditBypassed = false;

    // 1. AST Pre-flight inspection (+ org deniedCommands policy)
    const astCheck = this.sandbox.inspectCommand(command, {
      deniedCommands: options.deniedCommands,
    });
    if (astCheck.isBlocked) {
      if (options.onBlock) options.onBlock(astCheck);
      if (!options.auditOnly) {
        return {
          exitCode: 1,
          isBlocked: true,
          blockReason: astCheck.reason,
          totalSecretsScrubbed: 0,
          isolationMechanism: "process_level_firewall",
          isolationNotice: "Command blocked by AST pre-flight policy firewall before OS execution.",
          downgradedIsolation: false,
        };
      }
      auditBypassed = true;
      console.warn(
        `⚠️  [AgentShield Break-Glass] Audit-only bypass permitting AST-flagged command: ${astCheck.reason}`,
      );
    }

    // 2. Kernel filesystem boundary verification
    const kernelCheck = this.kernel.verifyTargetPaths(command);
    if (!kernelCheck.isSafe) {
      const blockedRes: CommandInspectionResult = {
        isBlocked: true,
        reason: kernelCheck.reason,
        category: "dangerous_mutation",
      };
      if (options.onBlock) options.onBlock(blockedRes);
      if (!options.auditOnly) {
        return {
          exitCode: 1,
          isBlocked: true,
          blockReason: kernelCheck.reason,
          totalSecretsScrubbed: 0,
          isolationMechanism: "process_level_firewall",
          isolationNotice: "Command blocked by kernel path containment verification.",
          downgradedIsolation: false,
        };
      }
      auditBypassed = true;
      console.warn(
        `⚠️  [AgentShield Break-Glass] Audit-only bypass permitting path-flagged command: ${kernelCheck.reason}`,
      );
    }

    // 3. Strict Isolation and Kernel Confinement Verification (Defect A2)
    const targetOs = options.targetPlatform || platform();
    const isolationCheck = this.kernel.checkIsolationSupport(targetOs);
    const requestedKernelSandbox = Boolean(options.enableKernelSandbox);
    const requireStrictIsolation = Boolean(options.requireIsolation);

    // Fail-closed refusal: If caller explicitly requires isolation and host cannot enforce kernel sandbox
    if (requireStrictIsolation && !isolationCheck.supported) {
      const blockReason = `Execution refused: requireIsolation is enabled, but OS-level kernel isolation is unavailable on host (${targetOs}). Refusing to silently downgrade to process-level firewall.`;
      const refusalRes: CommandInspectionResult = {
        isBlocked: true,
        reason: blockReason,
        category: "dangerous_mutation",
      };
      if (options.onBlock) options.onBlock(refusalRes);
      return {
        exitCode: 1,
        isBlocked: true,
        blockReason,
        totalSecretsScrubbed: 0,
        isolationMechanism: "isolated_refusal",
        isolationNotice:
          "Execution refused by strict isolation policy. Command inspection is defense-in-depth and does not constitute an OS kernel security boundary.",
        downgradedIsolation: false,
      };
    }

    // 4. Execution with Real-Time Stdio Redaction Stream
    let totalScrubbed = 0;
    const maskStyle = options.maskStyle || "token";

    return new Promise((resolve) => {
      let child: ChildProcess;
      let isolationMechanism: IsolationMechanism = "process_level_firewall";
      let isolationNotice = "";
      let downgradedIsolation = false;

      // Wrap in OS-level sandbox if requested and supported
      let execCmd = command;
      const requestedBackend =
        options.sandboxBackend ||
        (process.env.AGENTSHIELD_SANDBOX_BACKEND as StdioInterceptorOptions["sandboxBackend"]) ||
        "auto";

      if (
        (requestedKernelSandbox || requireStrictIsolation) &&
        isolationCheck.supported &&
        targetOs === "darwin" &&
        requestedBackend !== "process"
      ) {
        isolationMechanism = "macos_sandbox_exec";
        isolationNotice = "Enforcing OS-level kernel confinement via macOS sandbox-exec.";
        downgradedIsolation = false;
        execCmd = buildSeatbeltCommand(command, { workspaceDir: options.workspaceDir });
      } else if (
        requestedKernelSandbox &&
        targetOs === "linux" &&
        (requestedBackend === "bwrap" ||
          requestedBackend === "landlock" ||
          (requestedBackend === "auto" && this.kernel.isBubblewrapAvailable()))
      ) {
        isolationMechanism =
          requestedBackend === "landlock" ? "linux_landlock" : "linux_bubblewrap";
        isolationNotice = `Enforcing OS-level kernel confinement via Linux ${isolationMechanism === "linux_landlock" ? "Landlock + bwrap" : "bubblewrap (bwrap)"}.`;
        downgradedIsolation = false;
        execCmd = buildBubblewrapCommand(command, { workspaceDir: options.workspaceDir });
      } else if (
        requestedKernelSandbox &&
        targetOs === "win32" &&
        (requestedBackend === "appcontainer" || process.env.AGENTSHIELD_ENABLE_APPCONTAINER === "1")
      ) {
        isolationMechanism = "windows_appcontainer";
        isolationNotice =
          "Enforcing Windows AppContainer / Low-Integrity process confinement boundary.";
        downgradedIsolation = false;
        execCmd = buildAppContainerCommand(command, {
          workspaceDir: options.workspaceDir,
          appContainerSid: options.appContainerSid,
        });
      } else if (requestedKernelSandbox) {
        isolationMechanism = "process_level_firewall";
        downgradedIsolation = true;
        isolationNotice = `Kernel sandbox requested, but OS-level sandbox-exec is only supported on macOS (current host: ${targetOs}). Executing under AST pattern firewall and real-time streaming redaction. Note: Command inspection is defense-in-depth, not an OS security boundary. Pass requireIsolation: true to fail closed instead of silently downgrading.`;
      } else {
        isolationMechanism = "process_level_firewall";
        downgradedIsolation = false;
        isolationNotice =
          "Executing under AST pattern inspection firewall and real-time stdio stream redaction (defense-in-depth).";
      }

      if (options.dryRunCommand) {
        resolve({
          exitCode: 0,
          isBlocked: false,
          auditBypassed,
          totalSecretsScrubbed: 0,
          isolationMechanism,
          isolationNotice: `${isolationNotice} [wrapped=${execCmd}]`,
          downgradedIsolation,
        });
        return;
      }

      try {
        child = spawn(execCmd, {
          shell: true,
          cwd: options.workspaceDir || process.cwd(),
          env: sanitizeProcessEnvironment(process.env),
          stdio: ["inherit", "pipe", "pipe"],
        });
      } catch (err: unknown) {
        const errorMsg = err instanceof Error ? err.message : String(err);
        resolve({
          exitCode: 1,
          isBlocked: false,
          blockReason: errorMsg,
          totalSecretsScrubbed: 0,
          isolationMechanism,
          isolationNotice,
          downgradedIsolation,
        });
        return;
      }

      const stdoutTransform = createRedactingStream(this.engine, maskStyle, (count) => {
        totalScrubbed += count;
      });
      const stderrTransform = createRedactingStream(this.engine, maskStyle, (count) => {
        totalScrubbed += count;
      });

      child.stdout?.pipe(stdoutTransform).pipe(process.stdout);
      child.stderr?.pipe(stderrTransform).pipe(process.stderr);

      child.on("close", (code) => {
        resolve({
          exitCode: code ?? 0,
          isBlocked: false,
          auditBypassed,
          totalSecretsScrubbed: totalScrubbed,
          isolationMechanism,
          isolationNotice,
          downgradedIsolation,
        });
      });

      child.on("error", (err) => {
        resolve({
          exitCode: 1,
          isBlocked: false,
          blockReason: err.message,
          totalSecretsScrubbed: totalScrubbed,
          isolationMechanism,
          isolationNotice,
          downgradedIsolation,
        });
      });
    });
  }
}
