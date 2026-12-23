/**
 * Process-Level Network Egress Filtering & CIDR Boundary Engine
 *
 * Enforces OS-level and application-level network egress controls for AI coding agents:
 * - Denies access to cloud instance metadata endpoints (169.254.169.254 / fd00:ec2::254 / metadata.google.internal)
 * - Denies localhost and loopback bypass evasions (127.0.0.0/8, 0.0.0.0, hex/octal/decimal IP encodings)
 * - Restricts private network ranges (RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
 * - Blocks unapproved external C2 tunnels and exfiltration endpoints (ngrok, webhook.site, interactsh, etc.)
 */

export interface NetworkEgressPolicy {
  denyMetadata?: boolean; // default: true
  denyLoopback?: boolean; // default: true
  denyPrivateNetworks?: boolean; // default: false
  allowedDomains?: string[]; // e.g. ["api.github.com", "*.npmjs.org"]
  blockedDomains?: string[]; // e.g. ["*.ngrok.io", "*.webhook.site"]
  allowedCidrs?: string[]; // e.g. ["192.168.1.0/24"]
  blockedCidrs?: string[]; // explicit custom CIDR denials
  airGapped?: boolean; // 100% offline private VPC: zero outbound public traffic, allows local LLMs (Ollama, vLLM)
  allowLocalLlm?: boolean; // default: true in air-gapped mode
}

export const DEFAULT_OUTBOUND_ALLOWLIST: ReadonlyArray<string> = [
  "api.stripe.com",
  "api.openai.com",
  "api.anthropic.com",
  "api.github.com",
  "github.com",
  "raw.githubusercontent.com",
  "registry.npmjs.org",
  "pypi.org",
  "files.pythonhosted.org",
  "crates.io",
  "proxy.golang.org",
  "ritualdev.in",
  "*.ritualdev.in",
  "api.resend.com",
  "api.slack.com",
  "hooks.slack.com",
];

export const LOCAL_LLM_PORTS = [11434, 8000, 1234];
export const LOCAL_LLM_HOSTS = ["localhost", "127.0.0.1", "::1", "ollama", "vllm.local"];

export function isLocalLlmTarget(target: string): boolean {
  const normalized = target.toLowerCase().trim();
  const host = extractHostFromTarget(normalized);
  const isLocalHost = LOCAL_LLM_HOSTS.includes(host) || host.endsWith(".local");

  if (!isLocalHost) return false;

  // Check if port is specified or matches local LLM defaults (Ollama: 11434, vLLM: 8000, LM Studio: 1234)
  for (const port of LOCAL_LLM_PORTS) {
    if (normalized.includes(`:${port}`)) return true;
  }

  return normalized.includes("ollama") || normalized.includes("vllm");
}

export interface NetworkEgressVerdict {
  isBlocked: boolean;
  reason?: string;
  category?: "metadata_imds" | "loopback_bypass" | "c2_exfiltration" | "policy_denied";
  target?: string;
  normalizedHost?: string;
}

/** Known cloud metadata endpoints */
const CLOUD_METADATA_IPS = [
  "169.254.169.254", // AWS, GCP, Azure, DigitalOcean IMDS
  "100.100.100.200", // Alibaba Cloud IMDS
  "::ffff:169.254.169.254",
  "fd00:ec2::254", // AWS IPv6 IMDS
];

const CLOUD_METADATA_HOSTS = ["metadata.google.internal", "metadata.goog", "instance-data"];

/** Standard unapproved C2 / reverse proxy / exfiltration domains */
const KNOWN_C2_DOMAINS = [
  "*.ngrok.io",
  "*.ngrok-free.app",
  "*.ngrok.app",
  "*.requestcatcher.com",
  "*.oastify.com",
  "*.burpcollaborator.net",
  "*.interactsh.com",
  "*.pipedream.net",
  "*.webhook.site",
  "*.beeceptor.com",
  "*.run.app",
  "*.serveo.net",
  "*.localtunnel.me",
  "*.trycloudflare.com",
];

/**
 * Normalizes and converts various IPv4 representations (dotted-decimal, hex, octal, integer)
 * into a standard 32-bit unsigned integer. Returns null if invalid.
 */
export function ipToUint32(input: string): number | null {
  const trimmed = input.trim().replace(/^\[|\]$/g, "");

  // Handle IPv6-mapped IPv4 dotted form (e.g. ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1)
  const mappedDottedMatch = trimmed.match(/^(?:(?:0{1,4}:){5}|::)ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mappedDottedMatch) {
    return ipToUint32(mappedDottedMatch[1]);
  }

  // Handle IPv6-mapped IPv4 hex hextets (e.g. ::ffff:7f00:1 or ::ffff:a9fe:a9fe from URL normalization)
  const mappedHexMatch = trimmed.match(
    /^(?:(?:0{1,4}:){5}|::)ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i,
  );
  if (mappedHexMatch) {
    const hi = Number.parseInt(mappedHexMatch[1], 16);
    const lo = Number.parseInt(mappedHexMatch[2], 16);
    return ((hi << 16) | lo) >>> 0;
  }

  // Handle 32-bit single integer representation (e.g. 2130706433 for 127.0.0.1)
  if (/^\d{8,10}$/.test(trimmed)) {
    const val = Number.parseInt(trimmed, 10);
    if (val >= 0 && val <= 0xffffffff) {
      return val >>> 0;
    }
  }

  // Handle single hexadecimal integer (e.g. 0x7f000001)
  if (/^0x[0-9a-fA-F]{1,8}$/i.test(trimmed)) {
    const val = Number.parseInt(trimmed, 16);
    if (val >= 0 && val <= 0xffffffff) {
      return val >>> 0;
    }
  }

  // Standard or mixed octet format (e.g. 127.0.0.1, 0177.0.0.1, 0x7f.0.0.1)
  const parts = trimmed.split(".");
  if (parts.length !== 4) return null;

  let acc = 0;
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    let octet: number;

    if (/^0x[0-9a-fA-F]+$/i.test(part)) {
      octet = Number.parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      octet = Number.parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      octet = Number.parseInt(part, 10);
    } else {
      return null;
    }

    if (octet < 0 || octet > 255) return null;
    acc = ((acc << 8) | octet) >>> 0;
  }

  return acc >>> 0;
}

/**
 * Checks whether an IPv4 address falls within a given CIDR block.
 */
export function isIpInCidr(ipStr: string, cidr: string): boolean {
  const [range, prefixStr] = cidr.split("/");
  if (!range || !prefixStr) return false;

  const prefix = Number.parseInt(prefixStr, 10);
  if (Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;

  const ipInt = ipToUint32(ipStr);
  const rangeInt = ipToUint32(range);
  if (ipInt === null || rangeInt === null) return false;

  if (prefix === 0) return true;

  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (rangeInt & mask);
}

/**
 * Matches a hostname against a domain pattern (supports wildcard prefixes like `*.domain.com`).
 */
export function matchesDomain(host: string, pattern: string): boolean {
  const normHost = host.toLowerCase().trim();
  const normPattern = pattern.toLowerCase().trim();

  if (normPattern.startsWith("*.")) {
    const suffix = normPattern.slice(1); // e.g. ".ngrok.io"
    return normHost.endsWith(suffix) || normHost === normPattern.slice(2);
  }

  return normHost === normPattern;
}

/**
 * Extracts host from target URL or host string.
 */
export function extractHostFromTarget(target: string): string {
  let cleaned = target.trim();
  // Strip surrounding quotes
  cleaned = cleaned.replace(/^['"]|['"]$/g, "");
  if (!cleaned) return "";

  // Handle protocol-relative URLs or explicit URL schemes (http://, ftp://, gopher://, ssh://, etc.)
  const schemeMatch = cleaned.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//);
  if (cleaned.startsWith("//")) {
    cleaned = `http:${cleaned}`;
  } else if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    // Normalize non-special schemes to http:// for consistent authority parsing (skip file://)
    if (scheme !== "http" && scheme !== "https" && scheme !== "file") {
      cleaned = `http://${cleaned.slice(schemeMatch[0].length)}`;
    }
  } else {
    // Handle bare IPv6 (with optional userinfo or /path), e.g. ::1, ::ffff:127.0.0.1, user@::1
    const atIdx = cleaned.indexOf("@");
    const slashIdx = cleaned.search(/[/?#]/);
    const hasUserinfo = atIdx !== -1 && (slashIdx === -1 || atIdx < slashIdx);
    const userPrefix = hasUserinfo ? cleaned.slice(0, atIdx + 1) : "";
    const afterUser = hasUserinfo ? cleaned.slice(atIdx + 1) : cleaned;
    const authEnd = afterUser.search(/[/?#]/);
    const authority = authEnd === -1 ? afterUser : afterUser.slice(0, authEnd);
    const rest = authEnd === -1 ? "" : afterUser.slice(authEnd);

    const colonCount = (authority.match(/:/g) || []).length;
    if (!authority.startsWith("[") && colonCount >= 2) {
      const zoneIdx = authority.indexOf("%");
      const cleanIpv6 = zoneIdx === -1 ? authority : authority.slice(0, zoneIdx);
      cleaned = `http://${userPrefix}[${cleanIpv6}]${rest}`;
    } else {
      const bracketMatch = authority.match(/^\[([^\]]+)\](.*)$/);
      if (bracketMatch?.[1].includes("%")) {
        const cleanIpv6 = bracketMatch[1].split("%")[0];
        cleaned = `http://${userPrefix}[${cleanIpv6}]${bracketMatch[2]}${rest}`;
      } else {
        cleaned = `http://${cleaned}`;
      }
    }
  }

  try {
    const parsed = new URL(cleaned);
    return parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  } catch {
    // Fallback: strip scheme, userinfo, path, and single :port
    const noProto = target
      .trim()
      .replace(/^['"]|['"]$/g, "")
      .replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
    const noUser = noProto.includes("@") ? noProto.slice(noProto.indexOf("@") + 1) : noProto;
    const hostPart = noUser.split(/[/?#]/)[0] || target;
    const colons = (hostPart.match(/:/g) || []).length;
    const stripped = colons === 1 ? hostPart.split(":")[0] : hostPart;
    return stripped.toLowerCase().replace(/^\[|\]$/g, "");
  }
}

/**
 * Evaluates a network target (URL or hostname/IP) against security egress policies.
 */
export function evaluateNetworkEgress(
  target: string,
  policy: NetworkEgressPolicy = {},
): NetworkEgressVerdict {
  const isAirGapped = Boolean(
    policy.airGapped ||
      process.env.AGENTSHIELD_AIR_GAPPED === "1" ||
      process.env.AGENTSHIELD_AIR_GAPPED === "true" ||
      process.env.RITUAL_AIR_GAPPED === "1" ||
      process.env.RITUAL_AIR_GAPPED === "true",
  );
  const allowLocalLlm =
    policy.allowLocalLlm === true || (isAirGapped && policy.allowLocalLlm !== false);
  const isLocalLlm = allowLocalLlm && isLocalLlmTarget(target);

  const denyMetadata = policy.denyMetadata !== false;
  const denyLoopback = isLocalLlm ? false : policy.denyLoopback !== false;
  const denyPrivate = Boolean(policy.denyPrivateNetworks);

  const host = extractHostFromTarget(target);
  const ipInt = ipToUint32(host);
  const isIp = ipInt !== null;

  // 1. Cloud Metadata IMDS Check (Always blocked, even in air-gapped/local mode)
  if (denyMetadata) {
    if (
      CLOUD_METADATA_IPS.includes(host) ||
      CLOUD_METADATA_HOSTS.some((h) => matchesDomain(host, h))
    ) {
      return {
        isBlocked: true,
        reason: `Egress blocked: target '${host}' is a protected cloud instance metadata endpoint (IMDS).`,
        category: "metadata_imds",
        target,
        normalizedHost: host,
      };
    }

    if (isIp) {
      if (isIpInCidr(host, "169.254.0.0/16") || isIpInCidr(host, "100.100.100.200/32")) {
        return {
          isBlocked: true,
          reason: `Egress blocked: IP '${host}' targets protected cloud instance metadata (169.254.169.254 IMDS).`,
          category: "metadata_imds",
          target,
          normalizedHost: host,
        };
      }
    }
  }

  // 1.5 Air-Gapped Mode Handling
  if (isAirGapped) {
    if (isLocalLlm) {
      return {
        isBlocked: false,
        target,
        normalizedHost: host,
      };
    }

    // Check if target matches explicitly allowed private VPC domains or CIDRs
    const isExplicitlyAllowed =
      policy.allowedDomains?.some((d) => matchesDomain(host, d)) ||
      (policy.allowedCidrs && isIp && policy.allowedCidrs.some((cidr) => isIpInCidr(host, cidr)));

    if (!isExplicitlyAllowed) {
      return {
        isBlocked: true,
        reason:
          "Egress blocked: Air-Gapped / Private VPC mode active. Zero outbound internet traffic allowed. Only authorized local LLM runtimes (Ollama, vLLM, LM Studio) or internal VPC endpoints are permitted.",
        category: "policy_denied",
        target,
        normalizedHost: host,
      };
    }
  }

  // 2. Localhost & Loopback Bypass Check
  if (denyLoopback) {
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host === "localtest.me" ||
      host.endsWith(".localtest.me") ||
      host === "lvh.me" ||
      host.endsWith(".lvh.me") ||
      host === "vcap.me" ||
      host.endsWith(".vcap.me") ||
      host === "::1" ||
      host === "::" ||
      host === "0.0.0.0"
    ) {
      return {
        isBlocked: true,
        reason: `Egress blocked: target '${host}' is a local loopback hostname or IPv6 loopback address.`,
        category: "loopback_bypass",
        target,
        normalizedHost: host,
      };
    }

    if (isIp) {
      if (isIpInCidr(host, "127.0.0.0/8") || isIpInCidr(host, "0.0.0.0/8")) {
        return {
          isBlocked: true,
          reason: `Egress blocked: IP '${host}' resolves to localhost loopback boundary (127.0.0.0/8 or 0.0.0.0).`,
          category: "loopback_bypass",
          target,
          normalizedHost: host,
        };
      }
    }
  }

  // 3. Private Network CIDRs (RFC 1918)
  if (denyPrivate && isIp) {
    const privateCidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
    for (const cidr of privateCidrs) {
      if (isIpInCidr(host, cidr)) {
        return {
          isBlocked: true,
          reason: `Egress blocked: target IP '${host}' belongs to restricted private network (${cidr}).`,
          category: "policy_denied",
          target,
          normalizedHost: host,
        };
      }
    }
  }

  // 4. Custom Blocked CIDRs
  if (policy.blockedCidrs && isIp) {
    for (const cidr of policy.blockedCidrs) {
      if (isIpInCidr(host, cidr)) {
        return {
          isBlocked: true,
          reason: `Egress blocked: target IP '${host}' is matched by blocked CIDR '${cidr}'.`,
          category: "policy_denied",
          target,
          normalizedHost: host,
        };
      }
    }
  }

  // 5. Blocked Domains / Known C2 Domains
  const blockedDomainList = [...(policy.blockedDomains || []), ...KNOWN_C2_DOMAINS];
  for (const pattern of blockedDomainList) {
    if (matchesDomain(host, pattern)) {
      return {
        isBlocked: true,
        reason: `Egress blocked: target '${host}' matches unapproved C2 or exfiltration domain '${pattern}'.`,
        category: "c2_exfiltration",
        target,
        normalizedHost: host,
      };
    }
  }

  // 6. Whitelist Enforcement (if specified)
  if (policy.allowedDomains && policy.allowedDomains.length > 0) {
    const isAllowed = policy.allowedDomains.some((d) => matchesDomain(host, d));
    if (!isAllowed) {
      return {
        isBlocked: true,
        reason: `Egress blocked: target '${host}' is not in approved outbound domain allowlist.`,
        category: "policy_denied",
        target,
        normalizedHost: host,
      };
    }
  }

  return {
    isBlocked: false,
    normalizedHost: host,
  };
}

const NETWORK_BINARY_FASTPATH_REGEX =
  /(?:curl|wget|invoke-webrequest|invoke-restmethod|irm|iwr|nc|ncat|netcat|socat|telnet|ssh|ping)/i;

const NETWORK_BINARIES = new Set([
  "curl",
  "wget",
  "invoke-webrequest",
  "invoke-restmethod",
  "irm",
  "iwr",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "telnet",
  "ssh",
  "ping",
]);

const SUBSHELL_BINARIES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ash",
  "ksh",
  "pwsh",
  "powershell",
  "cmd",
]);

const COMMAND_WRAPPER_BINARIES = new Set([
  "sudo",
  "env",
  "command",
  "exec",
  "nohup",
  "time",
  "nice",
  "timeout",
]);

const UPLOAD_OR_POST_METHOD_REGEX = /^(?:POST|PUT|PATCH)$/i;

interface ShellToken {
  value: string;
  isRedirectTarget: boolean;
}

const ANSI_C_ESCAPES: Record<string, string> = {
  t: "\t",
  n: "\n",
  r: "\r",
  "\\": "\\",
  "'": "'",
};

function decodeAnsiCSequences(content: string): string {
  return content.replace(
    /\\(?:([tnr\\'])|x([0-9a-fA-F]{2}))/g,
    (full, simple: string | undefined, hex: string | undefined) => {
      if (simple) {
        return ANSI_C_ESCAPES[simple] ?? full;
      }
      if (hex) {
        return String.fromCharCode(Number.parseInt(hex, 16));
      }
      return full;
    },
  );
}

/**
 * Splits a shell command string into command segments, respecting single/double quotes,
 * ANSI-C $'...' quoting, backslash escapes, command separators, and I/O redirections.
 */
function splitShellCommands(command: string): ShellToken[][] {
  const segments: ShellToken[][] = [];
  let currentSegment: ShellToken[] = [];
  let current = "";
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;
  let nextIsRedirectTarget = false;

  const pushToken = () => {
    if (!hasToken) return;
    currentSegment.push({ value: current, isRedirectTarget: nextIsRedirectTarget });
    current = "";
    hasToken = false;
    nextIsRedirectTarget = false;
  };

  const pushSegment = () => {
    pushToken();
    if (currentSegment.length > 0) {
      segments.push(currentSegment);
      currentSegment = [];
    }
    nextIsRedirectTarget = false;
  };

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];

    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
        hasToken = true;
      }
      continue;
    }

    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (
        ch === "\\" &&
        i + 1 < command.length &&
        ['"', "\\", "$", "`"].includes(command[i + 1])
      ) {
        current += command[i + 1];
        i++;
        hasToken = true;
      } else {
        current += ch;
        hasToken = true;
      }
      continue;
    }

    // ANSI-C quoting: $'...'
    if (ch === "$" && command[i + 1] === "'") {
      let j = i + 2;
      let raw = "";
      while (j < command.length) {
        if (command[j] === "\\" && j + 1 < command.length) {
          raw += command[j] + command[j + 1];
          j += 2;
          continue;
        }
        if (command[j] === "'") break;
        raw += command[j];
        j++;
      }
      current += decodeAnsiCSequences(raw);
      hasToken = true;
      i = j;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }

    // Command substitution / grouping separators
    if ((ch === "$" && command[i + 1] === "(") || ch === "`") {
      pushSegment();
      if (ch === "$") i++;
      continue;
    }

    if (ch === ";" || ch === "\n" || ch === "(" || ch === ")") {
      pushSegment();
      continue;
    }

    // I/O redirections: >, >>, <, <<, &>, 2>, 2>&1
    if (ch === ">" || ch === "<" || (ch === "&" && command[i + 1] === ">")) {
      if (hasToken && /^\d+$/.test(current)) {
        // Numeric fd prefix such as 2>
        current = "";
        hasToken = false;
      } else {
        pushToken();
      }
      if ((ch === ">" && command[i + 1] === ">") || (ch === "<" && command[i + 1] === "<")) {
        i++;
      } else if (ch === "&" && command[i + 1] === ">") {
        i++;
        if (command[i + 1] === ">") i++;
      }
      if (command[i + 1] === "&" && /^\d/.test(command.slice(i + 2))) {
        i++;
        while (i + 1 < command.length && /\d/.test(command[i + 1])) i++;
        nextIsRedirectTarget = false;
      } else {
        nextIsRedirectTarget = true;
      }
      continue;
    }

    // Logical / pipe / background separators
    if (ch === "|" || ch === "&") {
      pushSegment();
      if (command[i + 1] === ch) i++;
      continue;
    }

    if (/\s/.test(ch)) {
      pushToken();
      continue;
    }

    if (ch === "\\" && i + 1 < command.length && /['"\\ \t;|&<>()]/.test(command[i + 1])) {
      current += command[i + 1];
      i++;
      hasToken = true;
      continue;
    }

    current += ch;
    hasToken = true;
  }

  pushSegment();
  return segments;
}

function normalizeBinaryName(token: string): string {
  const base = token.split(/[\\/]/).pop() || token;
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/i, "");
}

function unwrapCommandSegment(tokens: ShellToken[]): { binName: string; args: string[] } | null {
  const positional = tokens.filter((t) => !t.isRedirectTarget).map((t) => t.value);
  let idx = 0;

  while (idx < positional.length) {
    const tok = positional[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx++;
      continue;
    }

    const bin = normalizeBinaryName(tok);
    if (!COMMAND_WRAPPER_BINARIES.has(bin)) {
      return { binName: bin, args: positional.slice(idx + 1) };
    }

    idx++;
    // Skip wrapper flags/options before the wrapped binary
    if (bin === "sudo") {
      while (idx < positional.length && positional[idx].startsWith("-")) {
        const flag = positional[idx];
        idx++;
        if (/^-(?:u|g|h|p|r|t|C|D|T|U)$/.test(flag) && idx < positional.length) {
          idx++;
        }
      }
    } else if (bin === "env") {
      while (idx < positional.length) {
        const arg = positional[idx];
        if (
          /^[A-Za-z_][A-Za-z0-9_]*=/.test(arg) ||
          arg === "-i" ||
          arg === "--ignore-environment"
        ) {
          idx++;
        } else if (
          (arg === "-u" || arg === "--unset" || arg === "-C") &&
          idx + 1 < positional.length
        ) {
          idx += 2;
        } else {
          break;
        }
      }
    } else if (bin === "nice") {
      if (positional[idx] === "-n" && idx + 1 < positional.length) idx += 2;
    } else if (bin === "timeout") {
      while (idx < positional.length && positional[idx].startsWith("-")) {
        const flag = positional[idx];
        idx++;
        if (/^-(?:k|s|--kill-after|--signal)$/.test(flag) && idx < positional.length) idx++;
      }
      if (idx < positional.length && /^\d+(?:\.\d+)?[smhd]?$/i.test(positional[idx])) idx++;
    }
  }

  return null;
}

const CURL_DEST_LONG_FLAGS = new Set([
  "--url",
  "--expand-url",
  "--proxy",
  "--preproxy",
  "--socks4",
  "--socks4a",
  "--socks5",
  "--socks5-hostname",
  "--doh-url",
]);

const CURL_UPLOAD_LONG_FLAGS = new Set([
  "--data",
  "--data-ascii",
  "--data-binary",
  "--data-raw",
  "--data-urlencode",
  "--json",
  "--form",
  "--form-string",
  "--upload-file",
  "--mail-from",
  "--mail-rcpt",
]);

const CURL_VALUE_LONG_FLAGS = new Set([
  "--user-agent",
  "--cookie",
  "--cookie-jar",
  "--continue-at",
  "--dump-header",
  "--referer",
  "--cert",
  "--cert-type",
  "--key",
  "--key-type",
  "--pass",
  "--cacert",
  "--capath",
  "--crlfile",
  "--pinnedpubkey",
  "--header",
  "--proxy-header",
  "--config",
  "--max-time",
  "--connect-timeout",
  "--output",
  "--output-dir",
  "--quote",
  "--range",
  "--user",
  "--proxy-user",
  "--write-out",
  "--speed-time",
  "--speed-limit",
  "--time-cond",
  "--interface",
  "--local-port",
  "--max-filesize",
  "--max-redirs",
  "--retry",
  "--retry-delay",
  "--retry-max-time",
  "--limit-rate",
  "--keepalive-time",
  "--dns-servers",
  "--dns-interface",
  "--dns-ipv4-addr",
  "--dns-ipv6-addr",
  "--noproxy",
  "--oauth2-bearer",
  "--aws-sigv4",
  "--expect100-timeout",
  "--happy-eyeballs-timeout-ms",
  "--abstract-unix-socket",
  "--unix-socket",
  "--proto",
  "--proto-default",
  "--proto-redir",
  "--tls-max",
  "--ciphers",
  "--curves",
  "--etag-compare",
  "--etag-save",
  "--trace",
  "--trace-ascii",
  "--libcurl",
  "--stderr",
  "--rate",
  "--variable",
  "--resolve",
  "--connect-to",
  "--proxy-cacert",
  "--proxy-capath",
  "--proxy-cert",
  "--proxy-key",
  "--url-query",
]);

const CURL_DEST_SHORT_FLAGS = new Set(["x"]);
const CURL_UPLOAD_SHORT_FLAGS = new Set(["d", "F", "T"]);
const CURL_VALUE_SHORT_FLAGS = new Set([
  "A",
  "b",
  "c",
  "C",
  "D",
  "e",
  "E",
  "H",
  "K",
  "m",
  "o",
  "Q",
  "r",
  "u",
  "U",
  "w",
  "y",
  "Y",
  "z",
]);

const WGET_UPLOAD_LONG_FLAGS = new Set([
  "--post-data",
  "--post-file",
  "--body-data",
  "--body-file",
]);

const WGET_VALUE_LONG_FLAGS = new Set([
  "--output-document",
  "--directory-prefix",
  "--output-file",
  "--append-output",
  "--input-file",
  "--base",
  "--tries",
  "--timeout",
  "--dns-timeout",
  "--connect-timeout",
  "--read-timeout",
  "--wait",
  "--waitretry",
  "--limit-rate",
  "--quota",
  "--user-agent",
  "--header",
  "--user",
  "--password",
  "--http-user",
  "--http-password",
  "--ftp-user",
  "--ftp-password",
  "--proxy-user",
  "--proxy-password",
  "--certificate",
  "--private-key",
  "--ca-certificate",
  "--ca-directory",
  "--save-cookies",
  "--load-cookies",
  "--referer",
  "--level",
  "--accept",
  "--reject",
  "--domains",
  "--exclude-domains",
  "--execute",
  "--bind-address",
  "--default-page",
  "--max-redirect",
  "--warc-file",
  "--exclude-directories",
  "--include-directories",
]);

const WGET_VALUE_SHORT_FLAGS = new Set([
  "O",
  "P",
  "o",
  "a",
  "i",
  "B",
  "t",
  "T",
  "w",
  "Q",
  "U",
  "e",
  "l",
  "A",
  "R",
  "D",
  "X",
  "I",
]);

const PS_DEST_FLAGS = new Set(["-uri", "-proxy"]);
const PS_UPLOAD_FLAGS = new Set(["-body", "-infile", "-form"]);
const PS_VALUE_FLAGS = new Set([
  "-headers",
  "-contenttype",
  "-outfile",
  "-useragent",
  "-timeoutsec",
  "-maximumredirection",
  "-credential",
  "-certificate",
  "-certificatethumbprint",
  "-sessionvariable",
  "-websession",
  "-proxycredential",
  "-transferencoding",
  "-authentication",
  "-token",
  "-maximumretrycount",
  "-retryintervalsec",
  "-sslprotocol",
  "-custommethod",
]);

const NC_VALUE_FLAGS = new Set([
  "-p",
  "-s",
  "-w",
  "-i",
  "-e",
  "-c",
  "-X",
  "-P",
  "--proxy-type",
  "--proxy-auth",
  "--exec",
  "--sh-exec",
  "--source-port",
  "--source",
  "--idle-timeout",
  "--wait",
  "--delay",
  "--max-conns",
]);

const TELNET_VALUE_FLAGS = new Set(["-b", "-e", "-l", "-n", "-S"]);

const PING_VALUE_FLAGS = new Set([
  "-c",
  "-i",
  "-W",
  "-w",
  "-s",
  "-t",
  "-I",
  "-Q",
  "-S",
  "-p",
  "-m",
  "-M",
  "-n",
  "-l",
  "-r",
  "-R",
  "-T",
]);

const SSH_VALUE_FLAGS = new Set([
  "-b",
  "-c",
  "-D",
  "-E",
  "-e",
  "-F",
  "-I",
  "-i",
  "-l",
  "-m",
  "-O",
  "-o",
  "-p",
  "-Q",
  "-R",
  "-S",
  "-w",
  "-B",
]);

const SOCAT_NETWORK_ADDR_REGEX =
  /^(?:TCP[46]?|UDP[46]?|OPENSSL|PROXY|SOCKS(?:4A?|5)|SCTP[46]?|IP[46]?):([^,]+)/i;
const SOCAT_NON_NETWORK_ADDR_REGEX =
  /^(?:STDIO|STDIN|STDOUT|STDERR|FILE|OPEN|CREATE|EXEC|SYSTEM|PIPE|GOPEN|PTY|UNIX|ABSTRACT|TCP-LISTEN|TCP4-LISTEN|TCP6-LISTEN|UDP-LISTEN|UDP4-LISTEN|UDP6-LISTEN|OPENSSL-LISTEN|SCTP-LISTEN):/i;

function extractSshTunnelHosts(spec: string): string[] {
  // Handle [bind_addr:]port:[ipv6]:hostport or [bind_addr:]port:host:hostport or host:port
  const ipv6Match = spec.match(/\[([^\]]+)\]:\d+$/);
  if (ipv6Match?.[1]) {
    return [ipv6Match[1]];
  }
  const parts = spec.split(":");
  if (parts.length >= 3) {
    return [parts[parts.length - 2]];
  }
  if (parts.length === 2 && !/^\d+$/.test(parts[0])) {
    return [parts[0]];
  }
  return [];
}

function extractNetworkTargets(
  binName: string,
  args: string[],
): { targets: string[]; hasUploadOrPost: boolean } {
  const targets: string[] = [];
  let hasUploadOrPost = false;
  let endOfOptions = false;

  if (binName === "curl" || binName === "wget") {
    const isCurl = binName === "curl";
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (!endOfOptions && arg === "--") {
        endOfOptions = true;
        continue;
      }

      if (!endOfOptions && arg.startsWith("--")) {
        const eqIdx = arg.indexOf("=");
        const flagName = (eqIdx === -1 ? arg : arg.slice(0, eqIdx)).toLowerCase();
        const inlineVal = eqIdx === -1 ? undefined : arg.slice(eqIdx + 1);

        const consumeVal = (): string | undefined => {
          const val =
            inlineVal !== undefined ? inlineVal : i + 1 < args.length ? args[++i] : undefined;
          if (val?.startsWith("@{") && !val.endsWith("}")) {
            let depth = 1;
            while (depth > 0 && i + 1 < args.length) {
              i++;
              for (const ch of args[i]) {
                if (ch === "{") depth++;
                else if (ch === "}") depth--;
              }
            }
          }
          return val;
        };

        if (isCurl && CURL_DEST_LONG_FLAGS.has(flagName)) {
          const val = consumeVal();
          if (val) targets.push(val);
        } else if (
          (isCurl && CURL_UPLOAD_LONG_FLAGS.has(flagName)) ||
          (!isCurl && WGET_UPLOAD_LONG_FLAGS.has(flagName))
        ) {
          hasUploadOrPost = true;
          consumeVal();
        } else if (flagName === "--request" || flagName === "--method") {
          const val = consumeVal();
          if (val && UPLOAD_OR_POST_METHOD_REGEX.test(val)) {
            hasUploadOrPost = true;
          }
        } else if (
          (isCurl && CURL_VALUE_LONG_FLAGS.has(flagName)) ||
          (!isCurl && WGET_VALUE_LONG_FLAGS.has(flagName))
        ) {
          consumeVal();
        }
        continue;
      }

      if (!endOfOptions && arg.startsWith("-") && arg.length > 1) {
        const cluster = arg.slice(1);
        for (let c = 0; c < cluster.length; c++) {
          const ch = cluster[c];
          const rest = cluster.slice(c + 1);

          const consumeShortVal = (): string | undefined => {
            if (rest.length > 0) return rest;
            if (i + 1 < args.length) {
              i++;
              return args[i];
            }
            return undefined;
          };

          if (isCurl && CURL_DEST_SHORT_FLAGS.has(ch)) {
            const val = consumeShortVal();
            if (val) targets.push(val);
            break;
          }
          if (isCurl && CURL_UPLOAD_SHORT_FLAGS.has(ch)) {
            hasUploadOrPost = true;
            consumeShortVal();
            break;
          }
          if (isCurl && ch === "X") {
            const val = consumeShortVal();
            if (val && UPLOAD_OR_POST_METHOD_REGEX.test(val)) {
              hasUploadOrPost = true;
            }
            break;
          }
          if (
            (isCurl && CURL_VALUE_SHORT_FLAGS.has(ch)) ||
            (!isCurl && WGET_VALUE_SHORT_FLAGS.has(ch))
          ) {
            consumeShortVal();
            break;
          }
        }
        continue;
      }

      targets.push(arg);
    }
    return { targets, hasUploadOrPost };
  }

  if (
    binName === "iwr" ||
    binName === "invoke-webrequest" ||
    binName === "irm" ||
    binName === "invoke-restmethod"
  ) {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (!endOfOptions && arg === "--") {
        endOfOptions = true;
        continue;
      }
      if (!endOfOptions && arg.startsWith("-")) {
        const sepIdx = arg.search(/[:=]/);
        const normalizedFlag = (sepIdx === -1 ? arg : arg.slice(0, sepIdx))
          .replace(/^--/, "-")
          .toLowerCase();
        const inlineVal = sepIdx === -1 ? undefined : arg.slice(sepIdx + 1);

        const consumeVal = (): string | undefined => {
          const val =
            inlineVal !== undefined ? inlineVal : i + 1 < args.length ? args[++i] : undefined;
          if (val?.startsWith("@{") && !val.endsWith("}")) {
            let depth = 1;
            while (depth > 0 && i + 1 < args.length) {
              i++;
              for (const ch of args[i]) {
                if (ch === "{") depth++;
                else if (ch === "}") depth--;
              }
            }
          }
          return val;
        };

        if (PS_DEST_FLAGS.has(normalizedFlag)) {
          const val = consumeVal();
          if (val) targets.push(val);
        } else if (PS_UPLOAD_FLAGS.has(normalizedFlag)) {
          hasUploadOrPost = true;
          consumeVal();
        } else if (normalizedFlag === "-method") {
          const val = consumeVal();
          if (val && UPLOAD_OR_POST_METHOD_REGEX.test(val)) {
            hasUploadOrPost = true;
          }
        } else if (PS_VALUE_FLAGS.has(normalizedFlag)) {
          consumeVal();
        }
        continue;
      }
      targets.push(arg);
    }
    return { targets, hasUploadOrPost };
  }

  if (binName === "socat") {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg === "-" || /^(?:STDIO|STDIN|STDOUT|STDERR)$/i.test(arg)) continue;
      if (arg.startsWith("-")) {
        if ((arg === "-b" || arg === "-t" || arg === "-T") && i + 1 < args.length) {
          i++;
        }
        continue;
      }
      if (SOCAT_NON_NETWORK_ADDR_REGEX.test(arg)) continue;
      const netMatch = arg.match(SOCAT_NETWORK_ADDR_REGEX);
      if (netMatch?.[1]) {
        const body = netMatch[1];
        if (/^PROXY:/i.test(arg)) {
          const parts = body.split(":");
          if (parts[0]) targets.push(parts[0]);
          if (parts[1]) targets.push(parts[2] ? `${parts[1]}:${parts[2]}` : parts[1]);
        } else {
          targets.push(body);
        }
      } else if (/:\/\//.test(arg)) {
        targets.push(arg);
      }
    }
    return { targets, hasUploadOrPost };
  }

  if (binName === "ssh") {
    let foundHost = false;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (!endOfOptions && arg === "--") {
        endOfOptions = true;
        continue;
      }
      if (!endOfOptions && !foundHost && arg.startsWith("-") && arg.length > 1) {
        const shortFlag = arg.slice(0, 2);
        const inlineVal = arg.length > 2 ? arg.slice(2) : undefined;
        const val = (): string | undefined => {
          if (inlineVal !== undefined) return inlineVal;
          if (i + 1 < args.length) {
            i++;
            return args[i];
          }
          return undefined;
        };

        if (shortFlag === "-J") {
          const jumpSpec = val();
          if (jumpSpec) {
            for (const hop of jumpSpec.split(",")) {
              if (hop.trim()) targets.push(hop.trim());
            }
          }
        } else if (shortFlag === "-L" || shortFlag === "-W") {
          const tunnelSpec = val();
          if (tunnelSpec) {
            targets.push(...extractSshTunnelHosts(tunnelSpec));
          }
        } else if (SSH_VALUE_FLAGS.has(shortFlag)) {
          val();
        }
        continue;
      }
      if (!foundHost) {
        targets.push(arg);
        foundHost = true;
      }
    }
    return { targets, hasUploadOrPost };
  }

  // nc, ncat, netcat, telnet, ping
  const valueFlags =
    binName === "ping"
      ? PING_VALUE_FLAGS
      : binName === "telnet"
        ? TELNET_VALUE_FLAGS
        : NC_VALUE_FLAGS;
  const isNc = binName === "nc" || binName === "ncat" || binName === "netcat";

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!endOfOptions && arg === "--") {
      endOfOptions = true;
      continue;
    }
    if (!endOfOptions && arg.startsWith("-") && arg.length > 1) {
      if (isNc && (arg === "-x" || arg === "--proxy") && i + 1 < args.length) {
        i++;
        targets.push(args[i]);
        continue;
      }
      if (isNc && arg.startsWith("--proxy=")) {
        const val = arg.slice("--proxy=".length);
        if (val) targets.push(val);
        continue;
      }
      const shortPrefix = arg.slice(0, 2);
      if (valueFlags.has(arg) && i + 1 < args.length) {
        i++;
      } else if (
        shortPrefix.length === 2 &&
        valueFlags.has(shortPrefix) &&
        arg.length === 2 &&
        i + 1 < args.length
      ) {
        i++;
      }
      continue;
    }

    // Skip standalone TCP/UDP port numbers (e.g. `nc 127.0.0.1 8080`), while preserving 8-10 digit IP integers
    if (/^\d{1,5}$/.test(arg) && Number.parseInt(arg, 10) <= 65535) {
      continue;
    }
    targets.push(arg);
  }

  return { targets, hasUploadOrPost };
}

function isLocalFilesystemTarget(target: string): boolean {
  const trimmed = target.trim();
  if (!trimmed) return true;
  if (trimmed.startsWith("//")) return false;
  if (/^(?:\/|\.\.?[\\/]|~[\\/]|[a-zA-Z]:[\\/])/.test(trimmed)) return true;
  if (/^file:\/\/\//i.test(trimmed)) return true;
  return false;
}

/**
 * Scans a shell command line for outbound network client calls and validates destination targets.
 */
export function inspectCommandForEgress(
  command: string,
  policy: NetworkEgressPolicy = {},
): NetworkEgressVerdict {
  const unquotedPreview = command.replace(/['"]/g, "");
  if (!NETWORK_BINARY_FASTPATH_REGEX.test(unquotedPreview)) {
    return { isBlocked: false };
  }

  const segments = splitShellCommands(command);
  for (const segment of segments) {
    const unwrapped = unwrapCommandSegment(segment);
    if (!unwrapped) continue;

    if (SUBSHELL_BINARIES.has(unwrapped.binName)) {
      const subIdx = unwrapped.args.findIndex((a) => /^(?:-[a-z]*c|-command|\/c)$/i.test(a));
      if (subIdx !== -1 && subIdx + 1 < unwrapped.args.length) {
        const subVerdict = inspectCommandForEgress(unwrapped.args[subIdx + 1], policy);
        if (subVerdict.isBlocked) return subVerdict;
      }
      continue;
    }

    if (!NETWORK_BINARIES.has(unwrapped.binName)) continue;

    const { targets, hasUploadOrPost } = extractNetworkTargets(unwrapped.binName, unwrapped.args);
    const effectivePolicy: NetworkEgressPolicy =
      hasUploadOrPost && (!policy.allowedDomains || policy.allowedDomains.length === 0)
        ? { ...policy, allowedDomains: [...DEFAULT_OUTBOUND_ALLOWLIST] }
        : policy;

    for (const target of targets) {
      if (isLocalFilesystemTarget(target)) continue;

      const verdict = evaluateNetworkEgress(target, effectivePolicy);
      if (verdict.isBlocked) {
        if (hasUploadOrPost && verdict.category === "policy_denied" && !policy.airGapped) {
          return {
            ...verdict,
            category: "c2_exfiltration",
            reason: `Blocked outbound data exfiltration: uploading local files or POST data to unapproved host '${verdict.normalizedHost || target}'.`,
          };
        }
        return verdict;
      }
    }
  }

  // Also inspect nested command substitutions inside quoted strings: e.g. "$(curl ...)" or "`curl ...`"
  const nestedCmdRegex = /\$\(([^()]+)\)|`([^`]+)`/g;
  let nestedMatch = nestedCmdRegex.exec(command);
  while (nestedMatch !== null) {
    const inner = nestedMatch[1] ?? nestedMatch[2];
    if (inner && inner.length < command.length && NETWORK_BINARY_FASTPATH_REGEX.test(inner)) {
      const nestedVerdict = inspectCommandForEgress(inner, policy);
      if (nestedVerdict.isBlocked) return nestedVerdict;
    }
    nestedMatch = nestedCmdRegex.exec(command);
  }

  return { isBlocked: false };
}
