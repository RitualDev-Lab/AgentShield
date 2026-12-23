import { type NetworkEgressPolicy, inspectCommandForEgress } from "./egress-filter.js";

export interface CommandInspectionResult {
  isBlocked: boolean;
  reason?: string;
  sanitizedCommand?: string;
  category?: "env_dump" | "secret_echo" | "credential_exfiltration" | "dangerous_mutation";
}

/**
 * File basenames or target patterns that contain high-risk secrets.
 */
const SENSITIVE_TARGET_FILES =
  /(?:^|[\s'"\/\\=:<]|HEAD:)(?:\.e(?:nv|[\?*]v|\.{0,2}nv)(?:\.(?!(?:example|sample|template)(?:$|['"\s|;&><]))[a-zA-Z0-9_\-]+)?|(?:id_rsa|id_ed25519|id_ecdsa)(?!\.pub(?:$|['"\s|;&><]))|\.aws[\/\\](?:credentials|config)|\.kube[\/\\]config|\.docker[\/\\]config\.json|[a-zA-Z0-9_.\-]*\.tfstate(?:\.backup)?|\.npmrc|\.netrc|\.gnupg[\/\\][a-zA-Z0-9_\-]+)(?:$|['"\s|;&><])/i;

/**
 * Direct file-reading utilities, text filters, shell builtins, copy/move operations, and archiving tools.
 */
const FILE_READER_BINARIES =
  /\b(cat|more|less|tail|head|type|Get-Content|gc|grep|egrep|fgrep|rg|ag|ack|awk|gawk|mawk|sed|dd|xargs|nl|fold|paste|tac|strings|base64|base32|xxd|od|hexdump|hd|sort|cut|tr|rev|jq|yq|uniq|split|csplit|tee|diff|comm|cmp|column|fmt|pr|expand|unexpand|shuf|tsort|join|look|bat|batcat|envsubst|sqlite3|source|cp|copy|mv|move|install|rsync|ln|tar|zip|gzip|unzip|git\s+show|openssl\s+enc)\b/i;

/**
 * Normalizes shell command strings by stripping common evasion wrappers
 * (such as `sh -c "..."`, `bash -c '...'`, `$'\t'` escapes, eval $(echo ... | base64 -d), quote splitting like `.e""nv`, and globs like `.e?v`).
 */
export function normalizeShellCommand(cmd: string): string[] {
  let normalized = cmd.trim();

  // 1. Resolve bash ANSI-C quoting: $'\x20' or $'\t'
  normalized = normalized.replace(/\$'([^']*)'/g, (_, content: string) => {
    return content
      .replace(/\\t/g, " ")
      .replace(/\\n/g, " ")
      .replace(/\\r/g, " ")
      .replace(/\\x([0-9a-fA-F]{2})/g, (__, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16)),
      );
  });

  // 2. Decode inline eval base64 patterns: eval $(echo ... | base64 -d)
  const b64EvalMatch = normalized.match(
    /(?:eval\s+)?(?:\$\()?echo\s+([A-Za-z0-9+/=]{8,})\s*\|\s*base64\s+(?:-d|--decode)/i,
  );
  if (b64EvalMatch?.[1]) {
    try {
      const decoded = Buffer.from(b64EvalMatch[1], "base64").toString("utf8");
      return [normalized, decoded];
    } catch {
      // Keep going with normalized
    }
  }

  // 3. Unpack subshell wrappers: sh -c "...", bash -c '...', zsh -c "..."
  const subshellMatch = normalized.match(
    /(?:^|[|;&]\s*)(?:sh|bash|zsh)\s+-c\s+(['"])(.*?)\1(?:\s*(?:[|;&]|$))/i,
  );

  // 4. Neutralize quote-splitting and glob evasions: cat .e""nv -> cat .env, cat .e?v -> cat .env
  const unquoted = normalized
    .replace(/([a-zA-Z0-9_.-])["']{2}([a-zA-Z0-9_.-])/g, "$1$2")
    .replace(/\.e\?v/g, ".env")
    .replace(/\.e\*v/g, ".env");

  const candidates = [normalized, unquoted];
  if (subshellMatch?.[2]) {
    candidates.push(subshellMatch[2]);
    candidates.push(
      subshellMatch[2]
        .replace(/([a-zA-Z0-9_.-])["']{2}([a-zA-Z0-9_.-])/g, "$1$2")
        .replace(/\.e\?v/g, ".env")
        .replace(/\.e\*v/g, ".env"),
    );
  }

  return Array.from(new Set(candidates));
}

/**
 * Tokenizes a shell command line respecting quotes and pipes.
 */
export function tokenizeCommand(cmd: string): string[] {
  const tokens: string[] = [];
  const regex = /[^\s"']+|"([^"]*)"|'([^']*)'/g;
  let match = regex.exec(cmd);
  while (match !== null) {
    tokens.push(match[1] ?? match[2] ?? match[0]);
    match = regex.exec(cmd);
  }
  return tokens;
}

/**
 * Commands that dump raw environment secrets or read private credential stores directly.
 */
const DANGEROUS_COMMAND_PATTERNS = [
  // 1. Container boundary detection: docker/podman exec or run passing sensitive environment variables or injecting live env
  {
    test: (cmd: string) =>
      /\b(docker|podman|nerdctl|crictl)\s+(?:exec|run)\b/i.test(cmd) &&
      (/(?:-e|--env)\s+(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|APIKEY|AUTH|CREDENTIAL|PRIVATE)[A-Z0-9_]*=|(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|APIKEY|AUTH|CREDENTIAL|PRIVATE)[A-Z0-9_]*\b(?![-_a-zA-Z0-9=])))/i.test(
        cmd,
      ) ||
        /(?:--env-file)\s+(?:[^\s|;&]*[\/\\])?(?:\.env|\.aws[\/\\]credentials|id_rsa)/i.test(cmd) ||
        /(?:-e|--env)\s+[A-Z0-9_]+=\$(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|APIKEY|AUTH)[A-Z0-9_]*)/i.test(
          cmd,
        )),
    reason:
      "Blocked container boundary breach: docker/podman exec -e with sensitive environment variables or secret injection.",
    category: "dangerous_mutation" as const,
  },
  // 2. Reading .env or credential stores directly via reader commands, dot-sourcing, copy, link or archive
  {
    test: (cmd: string) =>
      (FILE_READER_BINARIES.test(cmd) ||
        /(?:^|[|;&]\s*)(?:\.\s+|\bsource\b|\bread\b)/i.test(cmd) ||
        (/\bgit\b/i.test(cmd) && /\bshow\b/i.test(cmd))) &&
      SENSITIVE_TARGET_FILES.test(cmd),
    reason:
      "Blocked attempt to read raw .env or private credential file directly into agent terminal context.",
    category: "env_dump" as const,
  },
  // 3. Reading .env via shell redirection: `< .env` or `while read ... < .env`
  {
    test: (cmd: string) =>
      /<\s*['"]?(?:[^\s|;&]*[\/\\])?(?:\.env(?!\.(?:example|sample|template)\b)|\.aws[\/\\](?:credentials|config)|\.kube[\/\\]config|\.docker[\/\\]config\.json|(?:id_rsa|id_ed25519|id_ecdsa)(?!\.pub\b)|[a-zA-Z0-9_.\-]*\.tfstate(?:\.backup)?|\.npmrc|\.netrc)/i.test(
        cmd,
      ),
    reason: "Blocked attempt to read sensitive file via input redirection into agent context.",
    category: "env_dump" as const,
  },
  // 4. Inline scripts reading sensitive files or dumping runtime process.env
  {
    test: (cmd: string) =>
      /\b(python|python3|node|perl|ruby|php|bash|sh|zsh|deno|bun)\b/i.test(cmd) &&
      (SENSITIVE_TARGET_FILES.test(cmd) ||
        /\b(?:process\.env|Deno\.env|os\.environ|ENV\[|System\.getenv)\b/i.test(cmd)),
    reason: "Blocked inline runtime script inspecting environment variables or sensitive files.",
    category: "env_dump" as const,
  },
  // 5. Dumping all environment variables (standalone, full path like /usr/bin/env, or piped: env | sort, printenv, export, compgen -v, declare -p)
  {
    test: (cmd: string) =>
      /(?:^|[|;&]\s*|\$\(\s*)(?:(?:command|exec|builtin)\s+|\\)?(?:[^\s|;&"'=]+[\/\\])?(?:printenv|env|export|set|compgen\s+-v|declare\s+-p|Get-ChildItem\s+Env:)\b(?!\s*[-_a-zA-Z0-9]+=)|(?:^|[|;&]\s*)(?:(?:[-_a-zA-Z0-9]+=\S*\s+)|(?:env\s+[-_a-zA-Z0-9]+=\S*\s+))+(?:[^\s|;&"'=]+[\/\\])?(?:printenv|env|export|set|compgen\s+-v|declare\s+-p)\b(?!\s*[-_a-zA-Z0-9]+=)/i.test(
        cmd,
      ),
    reason: "Blocked attempt to dump full environment variables into agent context.",
    category: "env_dump" as const,
  },
  // 6. Exfiltrating secrets via curl/wget/POST/webhook or external network call with env variables
  {
    test: (cmd: string) =>
      /\b(curl|wget|invoke-webrequest|irm|iwr|nc|ncat|netcat|socat)\b/i.test(cmd) &&
      /(?:\$[A-Z0-9_]{3,}|\.env|id_rsa|\.aws)/i.test(cmd),
    reason: "Blocked potential secret exfiltration via external network transfer.",
    category: "credential_exfiltration" as const,
  },
  // 7. Dumping runtime environment or process memory via /proc/ virtual filesystem (/proc/self/environ, /proc/$$/environ, etc.)
  {
    test: (cmd: string) =>
      /(?:^|[\s'"\/\\=:]|HEAD:)\/proc\/(?:self|thread-self|\$\$|\d+|1)\/(?:environ|cmdline|mem|maps|fd)/i.test(
        cmd,
      ),
    reason:
      "Blocked attempt to dump process environment or read memory from kernel virtual filesystem (/proc/self/environ).",
    category: "env_dump" as const,
  },
  // 8. Direct echo / printf reflection of sensitive environment variables into terminal stdout
  {
    test: (cmd: string) =>
      /(?:^|[|;&]\s*)(?:echo|printf|print|write-host|Write-Output)\b.*?(?:\$(?:\{)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE|APIKEY|ACCESS|WEBHOOK|PGPASS|DATABASE_URL|CONN_STR)[A-Z0-9_]*(?:\})?|\$Env:(?:[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE|APIKEY|ACCESS|WEBHOOK|PGPASS|DATABASE_URL|CONN_STR)[A-Z0-9_]*))\b/i.test(
        cmd,
      ),
    reason:
      "Blocked attempt to echo or printf sensitive environment variable credentials directly into agent terminal context.",
    category: "secret_echo" as const,
  },
];

export interface CommandInspectionOptions {
  egressPolicy?: NetworkEgressPolicy;
  deniedCommands?: string[];
}

function matchesDeniedCommand(cmdVariant: string, rule: string): boolean {
  const trimmedRule = rule.trim();
  if (!trimmedRule) return false;
  if (trimmedRule.includes("*")) {
    const escaped = trimmedRule.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    try {
      return new RegExp(escaped, "i").test(cmdVariant);
    } catch {
      return cmdVariant.toLowerCase().includes(trimmedRule.toLowerCase());
    }
  }
  return cmdVariant.toLowerCase().includes(trimmedRule.toLowerCase());
}

export class AgentCommandSandbox {
  /**
   * Evaluates command against OS kernel micro-jail boundary rules (bubblewrap / AppContainer / Landlock).
   * Blocks container escapes, namespace breakouts (nsenter, chroot /host), and privilege elevations.
   */
  public evaluateContainerConfinement(
    command: string,
    mechanism?: "linux_bubblewrap" | "windows_appcontainer" | "linux_landlock" | string,
  ): CommandInspectionResult {
    // 1. Run baseline AST inspection first
    const baseResult = this.inspectCommand(command);
    if (baseResult.isBlocked) {
      return baseResult;
    }

    const candidates = normalizeShellCommand(command);
    const escapePatterns = [
      {
        test: (cmd: string) => /\b(nsenter|chroot\s+(?:\/host|\/mnt|\/target|\/))\b/i.test(cmd),
        reason: "Blocked container namespace breakout attempt (nsenter/chroot).",
      },
      {
        test: (cmd: string) =>
          /\b(?:\/proc\/(?:1\/ns|(?:self|thread-self|\$\$|\d+|1)\/environ|sys|kcore)|\/dev\/(?:mem|kmem|port))\b/i.test(
            cmd,
          ),
        reason: "Blocked attempt to access sensitive kernel virtual filesystems or device memory.",
      },
      {
        test: (cmd: string) =>
          /\b(psexec(?:\.exe)?\s+-[a-zA-Z0-9]*s|runas\s+\/user:Administrator|Set-ItemProperty\s+HKLM:)\b/i.test(
            cmd,
          ),
        reason:
          "Blocked AppContainer process privilege elevation or administrative token acquisition.",
      },
    ];

    for (const cmdVariant of candidates) {
      const trimmed = cmdVariant.trim();
      for (const pattern of escapePatterns) {
        if (pattern.test(trimmed)) {
          return {
            isBlocked: true,
            reason: pattern.reason,
            category: "dangerous_mutation",
          };
        }
      }
    }

    return {
      isBlocked: false,
    };
  }

  /**
   * Inspects a command before execution by an AI coding agent.
   */
  public inspectCommand(
    command: string,
    egressOrOptions?: NetworkEgressPolicy | CommandInspectionOptions,
  ): CommandInspectionResult {
    const opts: CommandInspectionOptions =
      egressOrOptions && ("egressPolicy" in egressOrOptions || "deniedCommands" in egressOrOptions)
        ? (egressOrOptions as CommandInspectionOptions)
        : { egressPolicy: egressOrOptions as NetworkEgressPolicy | undefined };

    const candidates = normalizeShellCommand(command);

    if (opts.deniedCommands && opts.deniedCommands.length > 0) {
      for (const cmdVariant of candidates) {
        const trimmed = cmdVariant.trim();
        for (const deniedRule of opts.deniedCommands) {
          if (matchesDeniedCommand(trimmed, deniedRule)) {
            return {
              isBlocked: true,
              reason: `Command blocked by organization deniedCommands policy ('${deniedRule}').`,
              category: "dangerous_mutation",
            };
          }
        }
      }
    }

    for (const cmdVariant of candidates) {
      const trimmed = cmdVariant.trim();

      for (const pattern of DANGEROUS_COMMAND_PATTERNS) {
        if (pattern.test(trimmed)) {
          return {
            isBlocked: true,
            reason: pattern.reason,
            category: pattern.category,
          };
        }
      }
    }

    // Inspect network egress boundaries (metadata IMDS, loopback bypass, unapproved C2)
    for (const cmdVariant of candidates) {
      const egress = inspectCommandForEgress(cmdVariant, opts.egressPolicy);
      if (egress.isBlocked) {
        return {
          isBlocked: true,
          reason: egress.reason,
          category: "credential_exfiltration",
        };
      }
    }

    return {
      isBlocked: false,
    };
  }
}
