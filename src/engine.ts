import { hkdfSync } from "node:crypto";
import { calculateShannonEntropy, isHighEntropySecret, isLikelyFalsePositive } from "./entropy.js";
import { BUILTIN_PATTERNS } from "./patterns.js";
import type { DetectedSecret, ScanOptions, ScanResult, SecretPattern } from "./types.js";

export class AgentShieldEngine {
  private patterns: SecretPattern[];
  private vaultMap: Map<string, string> = new Map();
  private reverseVaultMap: Map<string, string> = new Map();

  constructor(customPatterns?: SecretPattern[]) {
    this.patterns = [...BUILTIN_PATTERNS, ...(customPatterns || [])];
  }

  /**
   * Returns active secret patterns.
   */
  public getPatterns(): SecretPattern[] {
    return [...this.patterns];
  }

  /**
   * Scans text and returns detected secrets list.
   */
  public scan(text: string, options: ScanOptions = {}): DetectedSecret[] {
    return this.scanAndRedact(text, options).findings;
  }

  /**
   * Scans text content, detects known and unknown high-entropy secrets, and redacts them safely.
   */
  public scanAndRedact(text: string, options: ScanOptions = {}): ScanResult {
    const candidates: Array<{
      finding: DetectedSecret;
      tokenStart: number;
      tokenEnd: number;
    }> = [];
    const allowlist = new Set(options.allowlist || []);
    const entropyThreshold = options.entropyThreshold ?? 4.5;
    const detectedSecretsSet = new Set<string>();
    let sanitizedText = text;

    const activePatterns = [...this.patterns, ...(options.customPatterns || [])];

    // Collect pre-existing AgentShield redaction placeholders in linear time so
    // scan -> redact -> scan stays idempotent without re-flagging placeholder tokens.
    const existingPlaceholderRanges: Array<{ start: number; end: number }> = [];
    for (const prefix of ["[AGENT_SHIELD:", "[AGENTSHIELD_REDACTED:"]) {
      let pos = text.indexOf(prefix);
      while (pos !== -1) {
        const closeIdx = text.indexOf("]", pos + prefix.length);
        if (closeIdx === -1) break;
        const body = text.slice(pos + prefix.length, closeIdx);
        const colonIdx = body.indexOf(":");
        if (
          colonIdx > 0 &&
          colonIdx < body.length - 1 &&
          !body.includes("\n") &&
          !body.includes("\r") &&
          !body.includes("[")
        ) {
          existingPlaceholderRanges.push({ start: pos, end: closeIdx + 1 });
          pos = text.indexOf(prefix, closeIdx + 1);
        } else {
          pos = text.indexOf(prefix, pos + prefix.length);
        }
      }
    }
    const overlapsExistingPlaceholder = (start: number, end: number): boolean =>
      existingPlaceholderRanges.some((r) => start < r.end && end > r.start);

    // 1. Pattern-based detection
    for (const pattern of activePatterns) {
      // Ensure global flag 'g' is present to prevent zero-length match infinite loops
      const flags = pattern.regex.flags.includes("g")
        ? pattern.regex.flags
        : `${pattern.regex.flags}g`;
      const regex = new RegExp(pattern.regex.source, flags);
      let match = regex.exec(text);

      while (match !== null) {
        // Guard against infinite loops with zero-length matching regex patterns
        if (match[0].length === 0) {
          regex.lastIndex++;
          match = regex.exec(text);
          continue;
        }

        // match[1] if capture group exists, else match[0]
        const rawSecret = match[1] || match[0];

        if (allowlist.has(rawSecret) || isLikelyFalsePositive(rawSecret)) {
          match = regex.exec(text);
          continue;
        }

        detectedSecretsSet.add(rawSecret);

        const secretOffset = match[1] ? match[0].indexOf(rawSecret) : 0;
        const tokenStart = match.index + (secretOffset >= 0 ? secretOffset : 0);
        const tokenEnd = tokenStart + rawSecret.length;

        if (overlapsExistingPlaceholder(tokenStart, tokenEnd)) {
          match = regex.exec(text);
          continue;
        }

        // Calculate line and column at the actual secret token start
        const preMatch = text.substring(0, tokenStart);
        const line = preMatch.split("\n").length;
        const lastNewline = preMatch.lastIndexOf("\n");
        const column = lastNewline === -1 ? tokenStart + 1 : tokenStart - lastNewline;

        const entropy = calculateShannonEntropy(rawSecret);

        // Generate deterministic 16-hex collision-resistant token
        const placeholder = this.getOrCreateRedactedToken(rawSecret, pattern.id, options.maskStyle);

        candidates.push({
          tokenStart,
          tokenEnd,
          finding: {
            patternId: pattern.id,
            patternName: pattern.name,
            category: pattern.category,
            severity: pattern.severity,
            raw: rawSecret,
            redacted: placeholder,
            line,
            column,
            entropy,
          },
        });

        match = regex.exec(text);
      }
    }

    // 2. Active High-Entropy Discovery for unknown credentials / passwords
    // Tokenizes assignments, quotes, and standalone candidate alphanumeric strings
    const tokenRegex = /(?:["'`=:\s])([a-zA-Z0-9+/=_\-]{20,128})(?:["'`\s;\n]|$)/g;
    let tokenMatch = tokenRegex.exec(text);

    while (tokenMatch !== null) {
      if (tokenMatch[0].length === 0) {
        tokenRegex.lastIndex++;
        tokenMatch = tokenRegex.exec(text);
        continue;
      }

      const candidate = tokenMatch[1];
      if (
        !detectedSecretsSet.has(candidate) &&
        !allowlist.has(candidate) &&
        !isLikelyFalsePositive(candidate)
      ) {
        const { isSecret, entropy } = isHighEntropySecret(candidate, entropyThreshold);
        if (isSecret) {
          detectedSecretsSet.add(candidate);

          const candidateOffset = tokenMatch[0].indexOf(candidate);
          const tokenStart = tokenMatch.index + (candidateOffset >= 0 ? candidateOffset : 0);
          const tokenEnd = tokenStart + candidate.length;

          if (overlapsExistingPlaceholder(tokenStart, tokenEnd)) {
            tokenMatch = tokenRegex.exec(text);
            continue;
          }

          const preMatch = text.substring(0, tokenStart);
          const line = preMatch.split("\n").length;
          const lastNewline = preMatch.lastIndexOf("\n");
          const column = lastNewline === -1 ? tokenStart + 1 : tokenStart - lastNewline;

          const placeholder = this.getOrCreateRedactedToken(
            candidate,
            "high-entropy-secret",
            options.maskStyle,
          );

          candidates.push({
            tokenStart,
            tokenEnd,
            finding: {
              patternId: "high-entropy-secret",
              patternName: "Generic High-Entropy Secret",
              category: "generic",
              severity: "high",
              raw: candidate,
              redacted: placeholder,
              line,
              column,
              entropy,
            },
          });
        }
      }

      tokenMatch = tokenRegex.exec(text);
    }

    // 3. Deduplicate overlapping token spans (prefer higher severity and specific rules over generic)
    const severityRank: Record<DetectedSecret["severity"], number> = {
      critical: 3,
      high: 2,
      medium: 1,
    };
    const isGenericRule = (patternId: string): boolean =>
      patternId === "generic-secret-assignment" || patternId === "high-entropy-secret";

    const prioritized = [...candidates].sort((a, b) => {
      const sevDiff = severityRank[b.finding.severity] - severityRank[a.finding.severity];
      if (sevDiff !== 0) return sevDiff;
      const specDiff = Number(isGenericRule(a.finding.patternId)) - Number(isGenericRule(b.finding.patternId));
      if (specDiff !== 0) return specDiff;
      const lenDiff = b.tokenEnd - b.tokenStart - (a.tokenEnd - a.tokenStart);
      if (lenDiff !== 0) return lenDiff;
      return a.tokenStart - b.tokenStart;
    });

    const accepted: typeof candidates = [];
    for (const candidate of prioritized) {
      const overlaps = accepted.some(
        (existing) =>
          candidate.tokenStart < existing.tokenEnd && candidate.tokenEnd > existing.tokenStart,
      );
      if (!overlaps) {
        accepted.push(candidate);
      }
    }

    accepted.sort((a, b) => a.tokenStart - b.tokenStart);
    const findings = accepted.map((item) => item.finding);

    // 3. Perform safe deterministic redactions
    // Sort descending by raw secret length to prevent shorter substrings colliding with longer tokens
    const uniqueRedactions = Array.from(
      new Map(findings.map((f) => [f.raw, f.redacted])).entries(),
    ).sort((a, b) => b[0].length - a[0].length);

    for (const [raw, redacted] of uniqueRedactions) {
      sanitizedText = sanitizedText.split(raw).join(redacted);
    }

    // 4. Default raw masking in findings unless explicitly opted in
    const safeFindings = findings.map((f) => ({
      ...f,
      raw: options.includeRaw ? f.raw : f.redacted,
    }));

    return {
      hasSecrets: findings.length > 0,
      totalFound: findings.length,
      findings: safeFindings,
      sanitizedText,
      vaultMap: options.includeRaw ? new Map(this.vaultMap) : new Map(),
    };
  }

  /**
   * Rehydrates a redacted text string back to its original secrets using the in-memory vault.
   */
  public rehydrate(redactedText: string): string {
    let rehydrated = redactedText;
    for (const [placeholder, original] of this.vaultMap.entries()) {
      rehydrated = rehydrated.split(placeholder).join(original);
    }
    return rehydrated;
  }

  /**
   * Generates deterministic, collision-resistant redaction tokens using SHA-256 (16 hex chars).
   */
  private getOrCreateRedactedToken(
    raw: string,
    patternId: string,
    maskStyle: "token" | "hash" | "asterisk" = "token",
  ): string {
    const existing = this.reverseVaultMap.get(raw);
    if (existing) {
      return existing;
    }

    let token = "";
    if (maskStyle === "asterisk") {
      token = raw.substring(0, 4) + "*".repeat(Math.max(6, raw.length - 8)) + raw.slice(-4);
    } else {
      // 16 hex chars of keyed HKDF-SHA256: stable so the same secret maps to
      // the same token, keyed so it cannot be reproduced/brute-forced offline.
      // This is a deterministic redaction fingerprint, NOT password storage:
      // the raw secret is never persisted, and the output is a truncated token
      // ID. The derivation must stay cheap to fit the 25ms redaction budget.
      const hexHash = Buffer.from(
        hkdfSync(
          "sha256",
          raw,
          process.env.AGENTSHIELD_REDACTION_KEY ?? "agentshield-default-redaction-key",
          "agentshield-redaction-token",
          8,
        ),
      ).toString("hex");
      const cleanId = patternId.toUpperCase().replace(/[^A-Z0-9]/g, "_");
      token = `[AGENT_SHIELD:${cleanId}:${hexHash}]`;
    }

    this.vaultMap.set(token, raw);
    this.reverseVaultMap.set(raw, token);
    return token;
  }
}
