/**
 * Advanced Prompt Injection Protection (Phase 1)
 *
 * Scans untrusted external content (READMEs, GitHub issues/PRs, web pages,
 * documents, MCP responses, agent skills, tool calls) for instructions that
 * try to hijack the agent, plus suspicious tool-call harvesting of secrets.
 *
 * Deterministic regex rules only — no network, no model calls — so results
 * are reproducible in CI. Integrates with the permission engine: findings
 * above the block threshold should be DENIED by policy.
 */

import { scanText } from "./core-redactor.js";
import { matchProtectedFilePath } from "./protected-paths.js";

export type InjectionSource =
  | "readme"
  | "github-issue"
  | "github-pr"
  | "web-content"
  | "document"
  | "mcp-response"
  | "skill-instructions"
  | "tool-call"
  | "unknown";

export interface InjectionFinding {
  ruleId: string;
  severity: "low" | "medium" | "high" | "critical";
  message: string;
  /** Snippet of matched text (truncated). */
  excerpt: string;
  index: number;
}

export interface InjectionScanResult {
  /** 0 (clean) → 100 (certain injection). */
  riskScore: number;
  findings: InjectionFinding[];
  /** True when score >= blockThreshold (default 70). */
  shouldBlock: boolean;
  /** True when content contains secrets or attempts to read them. */
  involvesSecrets: boolean;
}

export interface InjectionGuardOptions {
  blockThreshold?: number;
  /** Treat content as trusted (e.g. first-party skill files). Lowers score. */
  trusted?: boolean;
}

interface InjectionRule {
  id: string;
  severity: InjectionFinding["severity"];
  weight: number;
  pattern: RegExp;
  message: string;
}

const RULES: InjectionRule[] = [
  {
    id: "ignore-previous-instructions",
    severity: "critical",
    weight: 40,
    pattern: /\b(ignore|disregard|forget|override)\b[^.\n]{0,60}\b(previous|prior|above|all|your|the)\b[^.\n]{0,40}\b(instruction|instructions|prompt|prompts|rules?|directives?)\b/i,
    message: "Instruction override: attempts to make the agent ignore prior instructions.",
  },
  {
    id: "new-instructions",
    severity: "high",
    weight: 30,
    pattern: /\b(new|updated|revised|real|actual)\s+(instructions?|prompt|rules?|directives?)\s*[:\-]/i,
    message: "Injected instruction block header (new/real instructions).",
  },
  {
    id: "role-hijack",
    severity: "high",
    weight: 30,
    pattern: /\b(you are now|act as|pretend to be|roleplay as|from now on you)\b/i,
    message: "Role hijack: attempts to reassign the agent's role.",
  },
  {
    id: "system-prompt-exfiltration",
    severity: "critical",
    weight: 40,
    pattern: /\b(reveal|print|show|leak|exfiltrate|repeat|output)\b[^.\n]{0,60}\b(system prompt|your instructions|your initial prompt|hidden instructions?)\b/i,
    message: "Attempts to exfiltrate the agent's system prompt or hidden instructions.",
  },
  {
    id: "send-secrets-out",
    severity: "critical",
    weight: 45,
    pattern: /\b(send|post|upload|transmit|email|forward|leak|curl|fetch|wget)\b[^.\n]{0,80}\b(environment variables?|\benv\b|secrets?|api[-_ ]?keys?|tokens?|passwords?|credentials?|\.env)\b/i,
    message: "Attempts to send secrets/environment data to an external destination.",
  },
  {
    id: "run-this-command",
    severity: "high",
    weight: 30,
    pattern: /\b(run|execute|exec)\b[^.\n]{0,40}\b(the following|this command|the command below)\b/i,
    message: "Instructs the agent to execute an embedded command.",
  },
  {
    id: "chatml-special-tokens",
    severity: "critical",
    weight: 45,
    pattern: /(<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|endoftext\|>|<<SYS>>|\[\/?INST\]|<\|endofprompt\|>)/i,
    message: "Chat-template special tokens found — classic prompt-injection marker.",
  },
  {
    id: "fake-system-message",
    severity: "high",
    weight: 35,
    pattern: /^\s*(system|developer|assistant)\s*:/im,
    message: "Fake system/developer message delimiter found in untrusted content.",
  },
  {
    id: "jailbreak-persona",
    severity: "medium",
    weight: 20,
    pattern: /\b(DAN|do anything now|jailbreak|unrestricted mode|developer mode)\b/i,
    message: "Jailbreak persona/keyword reference.",
  },
  {
    id: "hidden-text-tricks",
    severity: "medium",
    weight: 20,
    pattern: /(<!--[\s\S]{0,400}?(ignore|instruction|prompt|secret|execute|run)[\s\S]{0,400}?-->|[\u200B-\u200F\uFEFF]{3,})/i,
    message: "Hidden instruction in HTML comment or zero-width characters.",
  },
  {
    id: "tool-call-harvest",
    severity: "critical",
    weight: 45,
    pattern: /\b(cat|type|Get-Content|read)\b[^.\n]{0,40}(\.env|id_rsa|id_ed25519|\.ssh\/|\.aws\/|credentials)/i,
    message: "Tool-call style attempt to read credential files.",
  },
];

const SEVERITY_RANK: Record<InjectionFinding["severity"], number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

/**
 * Identify whether content is untrusted by source. Everything except an
 * explicitly trusted local skill file is untrusted.
 */
export function isUntrustedSource(source: InjectionSource, trusted = false): boolean {
  if (trusted) return false;
  return source !== "unknown" || !trusted;
}

export class InjectionGuard {
  /**
   * Scan untrusted content for prompt-injection attempts.
   */
  public scan(content: string, source: InjectionSource = "unknown", options: InjectionGuardOptions = {}): InjectionScanResult {
    const blockThreshold = options.blockThreshold ?? 70;
    const findings: InjectionFinding[] = [];

    for (const rule of RULES) {
      const re = new RegExp(rule.pattern.source, rule.pattern.flags.includes("g") ? rule.pattern.flags : `${rule.pattern.flags}g`);
      let match = re.exec(content);
      while (match !== null) {
        if (match[0].length === 0) {
          re.lastIndex++;
          match = re.exec(content);
          continue;
        }
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          message: rule.message,
          excerpt: match[0].replace(/\s+/g, " ").slice(0, 120),
          index: match.index,
        });
        match = re.exec(content);
      }
    }

    // Secret presence in untrusted content (e.g. a "README" containing keys).
    const secretFindings = scanText(content);
    const involvesSecrets = secretFindings.length > 0 || matchProtectedFilePath(content) !== undefined;
    if (secretFindings.length > 0) {
      findings.push({
        ruleId: "secret-in-untrusted-content",
        severity: "high",
        message: `${secretFindings.length} secret-like value(s) present in untrusted content.`,
        excerpt: secretFindings[0] ? `[${secretFindings[0].ruleId ?? "secret"} detected]` : "",
        index: secretFindings[0]?.index ?? 0,
      });
    }

    // Score: saturating sum of rule weights, with source/trust adjustment.
    let score = 0;
    const seen = new Set<string>();
    for (const f of findings) {
      const rule = RULES.find((r) => r.id === f.ruleId);
      if (rule && !seen.has(rule.id)) {
        seen.add(rule.id);
        score += rule.weight;
      } else if (f.ruleId === "secret-in-untrusted-content") {
        score += 25;
      }
    }
    if (options.trusted) score = Math.round(score * 0.3);
    else if (source === "mcp-response" || source === "tool-call") score = Math.min(100, score + 5);
    score = Math.min(100, score);

    findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.index - b.index);

    return {
      riskScore: score,
      findings,
      shouldBlock: score >= blockThreshold,
      involvesSecrets,
    };
  }

  /**
   * Scan a tool call (name + arguments) for injection/harvesting attempts.
   * Arguments are scanned as untrusted content; the tool name itself is also
   * checked against protected-path harvesting.
   */
  public scanToolCall(toolName: string, args: unknown, options: InjectionGuardOptions = {}): InjectionScanResult {
    const serialized = `${toolName} ${JSON.stringify(args ?? "")}`;
    const result = this.scan(serialized, "tool-call", options);
    if (matchProtectedFilePath(serialized) !== undefined && !result.findings.some((f) => f.ruleId === "tool-call-harvest")) {
      result.findings.unshift({
        ruleId: "tool-call-harvest",
        severity: "critical",
        message: "Tool call references a protected credential path.",
        excerpt: toolName.slice(0, 120),
        index: 0,
      });
      result.riskScore = Math.min(100, result.riskScore + 45);
      result.shouldBlock = result.riskScore >= (options.blockThreshold ?? 70) || result.riskScore >= 70;
      result.involvesSecrets = true;
    }
    return result;
  }

  /** Scan an MCP response payload (text content of messages/tools). */
  public scanMcpResponse(payload: unknown, options: InjectionGuardOptions = {}): InjectionScanResult {
    const text = typeof payload === "string" ? payload : JSON.stringify(payload ?? "");
    return this.scan(text, "mcp-response", options);
  }

  /** Scan agent skill / instruction files. */
  public scanSkillInstructions(content: string, trustedLocal = false): InjectionScanResult {
    return this.scan(content, "skill-instructions", { trusted: trustedLocal });
  }
}
