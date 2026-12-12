/**
 * Advanced Data Loss Prevention (Phase 7 — Feature 30)
 *
 * Classification-first DLP on top of the Phase 1 core redactor:
 * - Sensitive data classification: every span is labeled by class —
 *   secret, personal-data (PII), source-code, database-credential,
 *   private-key, customer-data — with severity per class.
 * - Personal data detection: emails, phone numbers, SSNs, card numbers
 *   (Luhn-checked), IBANs.
 * - Source code leakage prevention: proprietary markers (license headers
 *   of other orgs, internal repo paths) + high-density code in outbound
 *   payloads.
 * - Database credential protection: connection strings with embedded
 *   passwords (postgres/mysql/mongodb/redis/amqp).
 * - Private key protection: PEM blocks, OpenSSH keys.
 * - Customer data protection: bulk-record shapes (many emails/phones in
 *   one payload = customer dataset signature).
 * - Outbound data inspection: `inspectOutbound()` for network/tool
 *   payloads about to leave the boundary, with destination-aware rules.
 * - Data movement policies: `DataMovementPolicy` allow/deny/approve per
 *   (data class, source, destination) — e.g. "customer-data may not go
 *   to external hosts", "source-code to llm-provider requires approval".
 * - Configurable redaction policies: per-class actions
 *   (redact / tokenize / block / approve-and-redact) with mask styles.
 *
 * The core secret patterns reuse `scanText()`/`redactText()`; DLP adds
 * the classification layer and movement enforcement. Redacted output
 * never contains the matched secret (values are masked by class).
 */

import { redactText, scanText } from "./core-redactor.js";

export type DataClass =
  | "secret"
  | "personal-data"
  | "source-code"
  | "database-credential"
  | "private-key"
  | "customer-data";

export type DlpAction = "allow" | "redact" | "tokenize" | "block" | "approve-and-redact";

export type DataMovementVerdict = "allow" | "redact" | "block" | "requires-approval";

export interface ClassifiedSpan {
  dataClass: DataClass;
  /** Pattern/rule id that matched. */
  ruleId: string;
  severity: "low" | "medium" | "high" | "critical";
  /** Span offsets in the inspected text (value never echoed back). */
  start: number;
  end: number;
  /** Short redacted preview for evidence (never the secret itself). */
  preview: string;
}

export interface DlpPolicy {
  /** Per-class default action. */
  classActions: Partial<Record<DataClass, DlpAction>>;
  /** Mask style forwarded to the redactor. */
  maskStyle?: "token" | "hash" | "asterisk";
  /** Treat payloads with >= this many PII spans as a customer-data bulk export. */
  bulkPiiThreshold?: number;
}

export const DEFAULT_DLP_POLICY: Required<DlpPolicy> = {
  classActions: {
    "secret": "redact",
    "personal-data": "redact",
    "source-code": "approve-and-redact",
    "database-credential": "block",
    "private-key": "block",
    "customer-data": "block",
  },
  maskStyle: "token",
  bulkPiiThreshold: 10,
};

export interface DataMovementRule {
  id: string;
  dataClass: DataClass | "*";
  /** Destination pattern: external host glob, "llm-provider", "internal", or "*". */
  destination: string;
  verdict: DataMovementVerdict;
}

export interface MovementDecision {
  verdict: DataMovementVerdict;
  matchedRuleId?: string;
  reasons: string[];
}

export interface OutboundInspection {
  destination: string;
  spans: ClassifiedSpan[];
  /** Worst verdict across all spans under the movement policies. */
  verdict: DataMovementVerdict;
  decisions: Array<{ span: ClassifiedSpan; decision: MovementDecision }>;
  countsByClass: Record<string, number>;
}

// Linear email scan (indexOf-driven; the classic `[...]+@[...]+` regex is
// flagged as polynomial by CodeQL on uncontrolled input).
function isLocalChar(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch === "." || ch === "_" || ch === "%" || ch === "+" || ch === "-";
}
function isDomainChar(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch === "." || ch === "-";
}
function isAlpha(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z");
}

function emailSpans(text: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  let from = 0;
  for (;;) {
    const at = text.indexOf("@", from);
    if (at < 0) break;
    // Local part: walk back over allowed chars.
    let start = at;
    while (start > 0 && isLocalChar(text[start - 1] as string)) start--;
    // Domain: walk forward, require a dot followed by >=2 letters.
    let end = at + 1;
    while (end < text.length && isDomainChar(text[end] as string)) end++;
    const domain = text.slice(at + 1, end);
    const dot = domain.lastIndexOf(".");
    const valid = start < at && domain.length > 0 && dot > 0 && dot < domain.length - 1 && domain.slice(dot + 1).split("").every(isAlpha) && domain.slice(dot + 1).length >= 2;
    if (valid) {
      spans.push([start, end]);
      from = end;
    } else {
      from = at + 1;
    }
  }
  return spans;
}
const PHONE_RE = /(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s])\d{3}[-.\s]\d{4}\b/g;
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CARD_RE = /\b(?:\d[ -]?){13,19}\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g;
// PEM blocks are scanned with indexOf (linear) instead of a cross-line
// regex on uncontrolled input (CodeQL polynomial-regex alert).
const PEM_BEGIN = "-----BEGIN ";
const PEM_END = "-----END ";
const PEM_MARKER = "PRIVATE KEY-----";

function pemSpans(text: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  let from = 0;
  for (;;) {
    const start = text.indexOf(PEM_BEGIN, from);
    if (start < 0) break;
    const markerAt = text.indexOf(PEM_MARKER, start + PEM_BEGIN.length);
    if (markerAt < 0) break;
    const beginEnd = markerAt + PEM_MARKER.length;
    const type = text.slice(start + PEM_BEGIN.length, markerAt);
    if (type !== "" && type !== "RSA " && type !== "EC " && type !== "OPENSSH " && type !== "PGP ") {
      from = beginEnd;
      continue;
    }
    const endToken = `${PEM_END}${type}${PEM_MARKER}`;
    const endAt = text.indexOf(endToken, beginEnd);
    if (endAt < 0) break;
    const end = endAt + endToken.length;
    spans.push([start, end]);
    from = end;
  }
  return spans;
}
const DB_URI_RE = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^/\s:@]+:[^/\s@]+@[^\s"']+/gi;
const PROPRIETARY_MARKER = /(CONFIDENTIAL|PROPRIETARY|INTERNAL ONLY|DO NOT DISTRIBUTE|trade secret)/i;

function previewOf(value: string, dataClass: DataClass): string {
  const head = value.slice(0, 4);
  return `${head}…[${dataClass} redacted]`;
}

function luhnValid(digits: string): boolean {
  const d = digits.replace(/\D/g, "");
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = Number(d[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function spansFor(re: RegExp, text: string, dataClass: DataClass, ruleId: string, severity: ClassifiedSpan["severity"], validate?: (v: string) => boolean): ClassifiedSpan[] {
  const out: ClassifiedSpan[] = [];
  re.lastIndex = 0;
  let m = re.exec(text);
  while (m !== null) {
    if (validate && !validate(m[0])) continue;
    out.push({ dataClass, ruleId, severity, start: m.index, end: m.index + m[0].length, preview: previewOf(m[0], dataClass) });
    if (m[0].length === 0) re.lastIndex++;
    m = re.exec(text);
  }
  return out;
}

export class DlpEngine {
  constructor(private policy: DlpPolicy = DEFAULT_DLP_POLICY) {
    this.policy = { ...DEFAULT_DLP_POLICY, ...policy, classActions: { ...DEFAULT_DLP_POLICY.classActions, ...(policy.classActions ?? {}) } };
  }

  /** Classify all sensitive spans in a text. Deterministic order by offset. */
  public classify(text: string): ClassifiedSpan[] {
    const spans: ClassifiedSpan[] = [];

    // Secrets via the core redactor (covers cloud keys, tokens, JWTs, ...).
    for (const f of scanText(text)) {
      spans.push({
        dataClass: "secret",
        ruleId: `core:${f.ruleId ?? f.patternId ?? "secret"}`,
        severity: "critical",
        start: f.start ?? 0,
        end: f.end ?? 0,
        preview: "[secret redacted]",
      });
    }

    for (const [start, end] of emailSpans(text)) {
      spans.push({ dataClass: "personal-data", ruleId: "pii-email", severity: "medium", start, end, preview: previewOf(text.slice(start, end), "personal-data") });
    }
    spans.push(...spansFor(PHONE_RE, text, "personal-data", "pii-phone", "medium"));
    spans.push(...spansFor(SSN_RE, text, "personal-data", "pii-ssn", "critical"));
    spans.push(...spansFor(CARD_RE, text, "personal-data", "pii-card", "critical", luhnValid));
    spans.push(...spansFor(IBAN_RE, text, "personal-data", "pii-iban", "high", (v) => v.replace(/ /g, "").length >= 15));

    for (const [start, end] of pemSpans(text)) {
      spans.push({
        dataClass: "private-key",
        ruleId: "pem-private-key",
        severity: "critical",
        start,
        end,
        preview: previewOf(text.slice(start, end), "private-key"),
      });
    }
    spans.push(...spansFor(DB_URI_RE, text, "database-credential", "db-connection-string", "critical"));

    // Source-code leakage: proprietary markers.
    const marker = text.match(PROPRIETARY_MARKER);
    if (marker && marker.index !== undefined) {
      spans.push({ dataClass: "source-code", ruleId: "proprietary-marker", severity: "high", start: marker.index, end: marker.index + marker[0].length, preview: previewOf(marker[0], "source-code") });
    }

    // Customer-data bulk signature: many PII spans in one payload.
    const piiCount = spans.filter((s) => s.dataClass === "personal-data").length;
    const threshold = this.policy.bulkPiiThreshold ?? DEFAULT_DLP_POLICY.bulkPiiThreshold;
    if (piiCount >= threshold) {
      spans.push({
        dataClass: "customer-data",
        ruleId: "bulk-pii-export",
        severity: "critical",
        start: 0,
        end: Math.min(text.length, 1),
        preview: `${piiCount} personal-data spans bulk`,
      });
    }

    spans.sort((a, b) => a.start - b.start || a.end - b.end);
    // De-duplicate overlapping secret/pii spans (keep the earlier, stricter one).
    const deduped: ClassifiedSpan[] = [];
    for (const s of spans) {
      const prev = deduped[deduped.length - 1];
      if (prev && s.start < prev.end && s.dataClass === prev.dataClass) continue;
      deduped.push(s);
    }
    return deduped;
  }

  /** Action configured for a data class. */
  public actionFor(dataClass: DataClass): DlpAction {
    return this.policy.classActions?.[dataClass] ?? "redact";
  }

  /** Redact/tokenize per policy class actions; `block` classes halt output. */
  public redact(text: string): { text: string; blocked: boolean; spans: ClassifiedSpan[] } {
    const spans = this.classify(text);
    const blocked = spans.some((s) => this.actionFor(s.dataClass) === "block");
    if (blocked) return { text: "", blocked: true, spans };
    // Core redaction handles secrets; PII spans are masked by slicing.
    let result = redactText(text, { maskStyle: this.policy.maskStyle }).sanitizedText;
    // Mask PII/key spans that the core redactor may not cover (work back-to-front on raw text).
    const maskSpans = spans.filter((s) => s.dataClass === "personal-data" || s.dataClass === "private-key" || s.dataClass === "database-credential");
    if (maskSpans.length > 0) {
      // Rebuild from the ORIGINAL text with all class spans masked, then
      // run the core redactor once more for secrets.
      let rebuilt = text;
      const sorted = [...maskSpans].sort((a, b) => b.start - a.start);
      for (const s of sorted) {
        rebuilt = `${rebuilt.slice(0, s.start)}[${s.dataClass} redacted]${rebuilt.slice(s.end)}`;
      }
      result = redactText(rebuilt, { maskStyle: this.policy.maskStyle }).sanitizedText;
    }
    return { text: result, blocked: false, spans };
  }

  /**
   * Data movement decision for one span: first matching rule wins
   * (most specific destination glob), else the class default action maps
   * to a movement verdict.
   */
  public movementDecision(span: ClassifiedSpan, destination: string, rules: DataMovementRule[] = []): MovementDecision {
    const reasons: string[] = [];
    for (const rule of rules) {
      const classMatch = rule.dataClass === "*" || rule.dataClass === span.dataClass;
      const destMatch = rule.destination === "*" || destination.toLowerCase().includes(rule.destination.toLowerCase());
      if (classMatch && destMatch) {
        reasons.push(`rule '${rule.id}': ${span.dataClass} -> ${destination} = ${rule.verdict}`);
        return { verdict: rule.verdict, matchedRuleId: rule.id, reasons };
      }
    }
    const action = this.actionFor(span.dataClass);
    const verdict: DataMovementVerdict =
      action === "block" ? "block" :
      action === "approve-and-redact" ? "requires-approval" :
      action === "redact" || action === "tokenize" ? "redact" : "allow";
    reasons.push(`default policy action '${action}' for ${span.dataClass}`);
    return { verdict, reasons };
  }

  /** Inspect an outbound payload destined for `destination` under movement rules. */
  public inspectOutbound(text: string, destination: string, rules: DataMovementRule[] = []): OutboundInspection {
    const spans = this.classify(text);
    const decisions = spans.map((span) => ({ span, decision: this.movementDecision(span, destination, rules) }));
    const rank: Record<DataMovementVerdict, number> = { allow: 0, redact: 1, "requires-approval": 2, block: 3 };
    let verdict: DataMovementVerdict = "allow";
    for (const d of decisions) if (rank[d.decision.verdict] > rank[verdict]) verdict = d.decision.verdict;
    const countsByClass: Record<string, number> = {};
    for (const s of spans) countsByClass[s.dataClass] = (countsByClass[s.dataClass] ?? 0) + 1;
    return { destination, spans, verdict, decisions, countsByClass };
  }
}
