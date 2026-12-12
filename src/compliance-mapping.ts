/**
 * Compliance Mapping (Phase 8 — Feature 32)
 *
 * Maps AgentShield capabilities (Phases 1-7) onto the frameworks
 * enterprise customers are audited against:
 * - OWASP Top 10 for Agentic AI (T1..T15: tool misuse, goal hijack,
 *   memory poisoning, supply-chain, privilege compromise, ...)
 * - OWASP Top 10 for LLM Applications (LLM01..LLM10)
 * - NIST AI Risk Management Framework (GOVERN/MAP/MEASURE/MANAGE)
 * - NIST Cybersecurity Framework 2.0 (GV/ID/PR/DE/RS/RC)
 * - SOC 2 Trust Services Criteria (CC-series evidence support)
 * - ISO/IEC 27001:2022 Annex A controls
 *
 * Each mapping names the implementing AgentShield module(s), the
 * evidence the engine can produce, and an HONEST tracking status:
 * `implemented` (engine exists and is tested), `partial` (engine
 * exists but a human process is also required), or `not-implemented`
 * (AgentShield does not address it — never claimed).
 *
 * IMPORTANT: mappings and evidence support an organization's audit;
 * they do NOT make an organization compliant or certified. Every
 * report carries this disclaimer (see ComplianceReporter).
 */

import type { ComplianceFramework } from "./compliance.js";

export type MappingFramework =
  | "owasp-agentic"
  | "owasp-llm"
  | "nist-ai-rmf"
  | "nist-csf"
  | "soc2"
  | "iso27001";

export type MappingStatus = "implemented" | "partial" | "not-implemented";

export interface FrameworkMapping {
  framework: MappingFramework;
  /** Framework control/risk id (e.g. "T1", "LLM06", "PR.AA-01", "CC6.1", "A.8.2"). */
  id: string;
  name: string;
  /** AgentShield module(s) implementing/supporting this control. */
  modules: string[];
  status: MappingStatus;
  /** What evidence the engine can produce for auditors. */
  evidence: string[];
  /** Manual/process work still required of the customer (honesty). */
  customerResponsibility?: string;
}

export const COMPLIANCE_DISCLAIMER =
  "AgentShield mappings and evidence support an organization's compliance program; they do not make an organization compliant, certified, or attested under any framework. Certification and attestation require accredited auditors and organization-wide processes beyond this product.";

/** OWASP Top 10 for Agentic AI applications (T1–T15, 2025). */
export const OWASP_AGENTIC_MAPPINGS: FrameworkMapping[] = [
  { framework: "owasp-agentic", id: "T1", name: "Agent Goal Hijack", modules: ["injection-guard", "permissions"], status: "implemented", evidence: ["injection-guard findings in audit trail", "blocked-goal-hijack audit events"] },
  { framework: "owasp-agentic", id: "T2", name: "Tool Misuse and Exploitation", modules: ["permissions", "approvals", "sandbox-verify"], status: "implemented", evidence: ["permission decisions (allow/deny/approval)", "approval records with audit trail", "sandbox verification results"] },
  { framework: "owasp-agentic", id: "T3", name: "Agent Privilege Compromise", modules: ["agent-identity", "jit-credentials", "multi-agent"], status: "implemented", evidence: ["identity lifecycle history", "JIT credential issue/redemption records", "inter-agent policy denials"] },
  { framework: "owasp-agentic", id: "T4", name: "Supply-chain Vulnerabilities", modules: ["mcp-scanner", "skill-scanner", "dependency-security"], status: "implemented", evidence: ["MCP/skill scan reports", "CycloneDX SBOM", "dependency findings"] },
  { framework: "owasp-agentic", id: "T5", name: "Unexpected Code Execution (RCE)", modules: ["sandbox-verify", "permissions", "behavioral-intelligence"], status: "implemented", evidence: ["sandbox verification mode", "unseen-command anomalies"] },
  { framework: "owasp-agentic", id: "T6", name: "Memory & Context Poisoning", modules: ["injection-guard", "config-security"], status: "partial", evidence: ["instruction-file scan findings", "drift detections"], customerResponsibility: "Review agent memory stores and retrieval corpora for poisoned content." },
  { framework: "owasp-agentic", id: "T7", name: "Insecure Inter-Agent Communication", modules: ["multi-agent"], status: "implemented", evidence: ["communication policy decisions", "denied channel records"] },
  { framework: "owasp-agentic", id: "T8", name: "Cascading Failures", modules: ["incident-response", "risk-engine"], status: "partial", evidence: ["incident timelines", "lockdown engagement records"], customerResponsibility: "Define blast-radius limits and circuit-breaker runbooks per workflow." },
  { framework: "owasp-agentic", id: "T9", name: "Human Oversight & Accountability Gaps", modules: ["approvals", "enterprise-approvals", "audit-system"], status: "implemented", evidence: ["approval audit trails", "escalation/delegation records", "hash-chained activity log"] },
  { framework: "owasp-agentic", id: "T10", name: "Rogue Agents", modules: ["agent-identity", "behavioral-intelligence", "incident-response"], status: "implemented", evidence: ["identity suspension/revocation history", "behavioral anomaly reports", "quarantine records"] },
  { framework: "owasp-agentic", id: "T11", name: "Memory Theft / Data Exfiltration", modules: ["dlp", "audit-system"], status: "implemented", evidence: ["DLP outbound inspection verdicts", "data movement decisions"] },
  { framework: "owasp-agentic", id: "T12", name: "Tool/API Misuse via Untrusted Inputs", modules: ["injection-guard", "mcp-scanner"], status: "implemented", evidence: ["tool-description injection findings", "MCP capability reports"] },
  { framework: "owasp-agentic", id: "T13", name: "Agent Identity & Authentication Abuse", modules: ["agent-identity", "enterprise-auth"], status: "implemented", evidence: ["challenge-response auth outcomes", "SSO session records"] },
  { framework: "owasp-agentic", id: "T14", name: "Overwhelming Human-in-the-Loop", modules: ["enterprise-approvals"], status: "partial", evidence: ["queue statistics", "escalation records"], customerResponsibility: "Staff approval queues and tune quorum/timeout policies to operational load." },
  { framework: "owasp-agentic", id: "T15", name: "Human Manipulation via Agent Output", modules: ["injection-guard", "dlp"], status: "partial", evidence: ["output redaction records"], customerResponsibility: "Train users to verify agent outputs for manipulative content." },
];

/** OWASP Top 10 for LLM Applications (2025). */
export const OWASP_LLM_MAPPINGS: FrameworkMapping[] = [
  { framework: "owasp-llm", id: "LLM01", name: "Prompt Injection", modules: ["injection-guard"], status: "implemented", evidence: ["injection findings with rule ids"] },
  { framework: "owasp-llm", id: "LLM02", name: "Sensitive Information Disclosure", modules: ["core-redactor", "dlp", "audit-system"], status: "implemented", evidence: ["redaction records", "DLP classification spans", "audit redaction-by-default"] },
  { framework: "owasp-llm", id: "LLM03", name: "Supply Chain", modules: ["mcp-scanner", "skill-scanner", "dependency-security", "threat-intel"], status: "implemented", evidence: ["scanner reports", "SBOM", "malicious-package intel hits"] },
  { framework: "owasp-llm", id: "LLM04", name: "Data and Model Poisoning", modules: ["config-security"], status: "partial", evidence: ["instruction/config drift findings"], customerResponsibility: "Control training/fine-tuning data provenance outside AgentShield." },
  { framework: "owasp-llm", id: "LLM05", name: "Improper Output Handling", modules: ["permissions", "sandbox-verify"], status: "partial", evidence: ["execution gate decisions"], customerResponsibility: "Validate agent outputs before downstream execution in host applications." },
  { framework: "owasp-llm", id: "LLM06", name: "Excessive Agency", modules: ["permissions", "jit-credentials", "enterprise-approvals"], status: "implemented", evidence: ["least-privilege policy decisions", "short-lived credential records", "approval requirements"] },
  { framework: "owasp-llm", id: "LLM07", name: "System Prompt Leakage", modules: ["dlp", "core-redactor"], status: "partial", evidence: ["outbound inspection verdicts"], customerResponsibility: "Keep system prompts free of secrets; AgentShield cannot classify prompt text it never sees." },
  { framework: "owasp-llm", id: "LLM08", name: "Vector and Embedding Weaknesses", modules: [], status: "not-implemented", evidence: [], customerResponsibility: "AgentShield does not operate vector stores; apply access control and tenant isolation in that layer." },
  { framework: "owasp-llm", id: "LLM09", name: "Misinformation", modules: [], status: "not-implemented", evidence: [], customerResponsibility: "Truthfulness evaluation belongs to model/application QA, outside AgentShield's scope." },
  { framework: "owasp-llm", id: "LLM10", name: "Unbounded Consumption", modules: ["public-api", "agent-sessions"], status: "partial", evidence: ["API rate-limit records", "session activity counts"], customerResponsibility: "Set cost/token budgets in the provider layer; AgentShield rate-limits its own API surface." },
];

/** NIST AI Risk Management Framework 1.0 functions. */
export const NIST_AI_RMF_MAPPINGS: FrameworkMapping[] = [
  { framework: "nist-ai-rmf", id: "GOVERN", name: "Govern: policies, accountability, oversight", modules: ["enterprise-org", "policy-management", "enterprise-governance"], status: "implemented", evidence: ["policy ownership records", "approval governance log", "risk acceptance records"] },
  { framework: "nist-ai-rmf", id: "MAP", name: "Map: context, categorization, benefits/risks", modules: ["context-engine", "risk-engine", "enterprise-dashboard"], status: "implemented", evidence: ["context evaluations", "project/agent risk inventories"] },
  { framework: "nist-ai-rmf", id: "MEASURE", name: "Measure: testing, evaluation, tracking", modules: ["security-regression", "threat-detection", "behavioral-intelligence"], status: "implemented", evidence: ["regression suite results", "threat alerts", "behavioral reports"] },
  { framework: "nist-ai-rmf", id: "MANAGE", name: "Manage: prioritize, respond, recover", modules: ["incident-response", "enterprise-approvals"], status: "implemented", evidence: ["incident timelines", "response actions", "escalation records"] },
];

/** NIST Cybersecurity Framework 2.0 categories most relevant here. */
export const NIST_CSF_MAPPINGS: FrameworkMapping[] = [
  { framework: "nist-csf", id: "GV.OC", name: "Organizational context & risk strategy", modules: ["policy-management", "enterprise-org"], status: "partial", evidence: ["scoped policy records"], customerResponsibility: "Publish an organizational risk strategy; AgentShield enforces the technical slice." },
  { framework: "nist-csf", id: "ID.AM", name: "Asset management (agent/developer/project inventories)", modules: ["enterprise-dashboard", "agent-identity"], status: "implemented", evidence: ["dashboard inventories"] },
  { framework: "nist-csf", id: "ID.RA", name: "Risk assessment", modules: ["risk-engine", "context-engine"], status: "implemented", evidence: ["posture assessments", "context risk evaluations"] },
  { framework: "nist-csf", id: "PR.AA", name: "Identity management, authentication, access control", modules: ["enterprise-auth", "enterprise-org", "agent-identity", "jit-credentials"], status: "implemented", evidence: ["SSO/MFA session records", "RBAC decisions", "JIT credential records"] },
  { framework: "nist-csf", id: "PR.DS", name: "Data security (DLP, redaction, encryption at rest is host's)", modules: ["dlp", "core-redactor"], status: "partial", evidence: ["DLP verdicts", "redaction records"], customerResponsibility: "Encryption at rest/in transit for stores is provided by your platform." },
  { framework: "nist-csf", id: "PR.PS", name: "Platform security (supply-chain + config hardening)", modules: ["dependency-security", "mcp-scanner", "skill-scanner", "config-security"], status: "implemented", evidence: ["scanner reports", "SBOM", "drift findings"] },
  { framework: "nist-csf", id: "DE.CM", name: "Continuous monitoring", modules: ["threat-detection", "behavioral-intelligence", "audit-system"], status: "implemented", evidence: ["alerts", "anomaly reports", "audit queries"] },
  { framework: "nist-csf", id: "DE.AE", name: "Adverse event analysis", modules: ["incident-response"], status: "implemented", evidence: ["incident reports with timelines"] },
  { framework: "nist-csf", id: "RS.MA", name: "Incident management & response", modules: ["incident-response"], status: "implemented", evidence: ["response action records", "lockdown history"] },
  { framework: "nist-csf", id: "RC.RP", name: "Recovery planning & execution", modules: ["enterprise-dashboard (DeploymentManager)"], status: "partial", evidence: ["backup manifests", "restore plans"], customerResponsibility: "Test restores and conduct tabletop exercises in your environment." },
];

/** SOC 2 Trust Services Criteria — evidence-supporting slice only. */
export const SOC2_MAPPINGS: FrameworkMapping[] = [
  { framework: "soc2", id: "CC6.1", name: "Logical access security (identity, MFA, least privilege)", modules: ["enterprise-auth", "enterprise-org", "permissions", "jit-credentials"], status: "implemented", evidence: ["access review records", "MFA step-up decisions", "permission decisions"] },
  { framework: "soc2", id: "CC6.6", name: "Boundary protection (egress control)", modules: ["context-engine", "dlp", "control-plane"], status: "implemented", evidence: ["egress policy decisions", "DLP movement verdicts"] },
  { framework: "soc2", id: "CC7.2", name: "Monitoring for anomalies (system operations)", modules: ["threat-detection", "behavioral-intelligence", "audit-system"], status: "implemented", evidence: ["alerts", "anomaly reports", "audit chain verification"] },
  { framework: "soc2", id: "CC7.3", name: "Incident response evaluation", modules: ["incident-response"], status: "partial", evidence: ["incident timelines"], customerResponsibility: "Run incident-response exercises with staff; tooling records them but cannot drill people." },
  { framework: "soc2", id: "CC8.1", name: "Change management (policy versioning/deployment)", modules: ["policy-management"], status: "implemented", evidence: ["policy version history", "deployment + rollback log"] },
];

/** ISO/IEC 27001:2022 Annex A controls with an AgentShield-supported slice. */
export const ISO27001_MAPPINGS: FrameworkMapping[] = [
  { framework: "iso27001", id: "A.5.15", name: "Access control", modules: ["enterprise-org", "permissions"], status: "implemented", evidence: ["RBAC matrix decisions", "access review records"] },
  { framework: "iso27001", id: "A.5.17", name: "Authentication information", modules: ["enterprise-auth", "agent-identity"], status: "implemented", evidence: ["SSO/MFA records", "identity auth outcomes"] },
  { framework: "iso27001", id: "A.5.19", name: "Supplier relationships (MCP/skill/package vetting)", modules: ["mcp-scanner", "skill-scanner", "dependency-security"], status: "implemented", evidence: ["vetting reports", "SBOM"] },
  { framework: "iso27001", id: "A.5.24", name: "Incident management planning", modules: ["incident-response"], status: "partial", evidence: ["incident records"], customerResponsibility: "Own the incident plan document and exercises." },
  { framework: "iso27001", id: "A.5.31", name: "Legal/regulatory requirements identification", modules: ["compliance-mapping"], status: "partial", evidence: ["framework mapping register"], customerResponsibility: "Legal must confirm which requirements apply to your organization." },
  { framework: "iso27001", id: "A.5.33", name: "Protection of records (evidence integrity)", modules: ["audit-system", "ledger"], status: "implemented", evidence: ["hash-chained audit log", "chain verification results"] },
  { framework: "iso27001", id: "A.5.34", name: "Privacy & PII protection", modules: ["dlp"], status: "implemented", evidence: ["PII classification + movement verdicts"] },
  { framework: "iso27001", id: "A.8.2", name: "Privileged access rights", modules: ["enterprise-org", "context-engine"], status: "implemented", evidence: ["privileged action authorizations", "MFA step-up records"] },
  { framework: "iso27001", id: "A.8.9", name: "Configuration management", modules: ["config-security", "policy-management"], status: "implemented", evidence: ["drift detections", "policy deployment log"] },
  { framework: "iso27001", id: "A.8.15", name: "Logging", modules: ["audit-system"], status: "implemented", evidence: ["tamper-evident audit exports"] },
  { framework: "iso27001", id: "A.8.16", name: "Monitoring activities", modules: ["threat-detection", "behavioral-intelligence"], status: "implemented", evidence: ["alerts", "anomaly reports"] },
];

export const ALL_FRAMEWORK_MAPPINGS: FrameworkMapping[] = [
  ...OWASP_AGENTIC_MAPPINGS,
  ...OWASP_LLM_MAPPINGS,
  ...NIST_AI_RMF_MAPPINGS,
  ...NIST_CSF_MAPPINGS,
  ...SOC2_MAPPINGS,
  ...ISO27001_MAPPINGS,
];

export interface FrameworkSummary {
  framework: MappingFramework;
  total: number;
  implemented: number;
  partial: number;
  notImplemented: number;
  /** implemented / (implemented+partial) — honest coverage, excluding honest gaps. */
  coveragePercent: number;
}

/** Coverage summary for one framework (or all when omitted). */
export function frameworkSummary(framework?: MappingFramework): FrameworkSummary[] {
  const frameworks: MappingFramework[] = framework
    ? [framework]
    : ["owasp-agentic", "owasp-llm", "nist-ai-rmf", "nist-csf", "soc2", "iso27001"];
  return frameworks.map((fw) => {
    const rows = ALL_FRAMEWORK_MAPPINGS.filter((m) => m.framework === fw);
    const implemented = rows.filter((r) => r.status === "implemented").length;
    const partial = rows.filter((r) => r.status === "partial").length;
    const notImplemented = rows.filter((r) => r.status === "not-implemented").length;
    const denom = implemented + partial;
    return {
      framework: fw,
      total: rows.length,
      implemented,
      partial,
      notImplemented,
      coveragePercent: denom === 0 ? 0 : Math.round((implemented / denom) * 100),
    };
  });
}

/**
 * Render the security policy documentation: every mapping as a table row
 * with modules, status, and evidence — the artifact auditors ask for.
 */
export function renderPolicyDocumentation(framework?: MappingFramework): string {
  const rows = ALL_FRAMEWORK_MAPPINGS.filter((m) => !framework || m.framework === framework);
  const lines: string[] = [
    "# AgentShield Security Policy Documentation (control mapping register)",
    "",
    `> ${COMPLIANCE_DISCLAIMER}`,
    "",
    "| Framework | ID | Control | Status | AgentShield modules | Evidence produced | Customer responsibility |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const m of rows) {
    lines.push(
      `| ${m.framework} | ${m.id} | ${m.name} | ${m.status} | ${m.modules.join(", ") || "—"} | ${m.evidence.join("; ") || "—"} | ${m.customerResponsibility ?? "—"} |`,
    );
  }
  lines.push("", "Coverage summary:");
  for (const s of frameworkSummary(framework)) {
    lines.push(`- ${s.framework}: ${s.implemented} implemented, ${s.partial} partial, ${s.notImplemented} not-implemented (coverage ${s.coveragePercent}%)`);
  }
  return lines.join("\n");
}

/** Legacy-framework bridge: existing ComplianceFramework values we can map. */
export function legacyFrameworkToMapping(fw: ComplianceFramework): MappingFramework | null {
  switch (fw) {
    case "soc2": return "soc2";
    case "iso27001": return "iso27001";
    default: return null;
  }
}
