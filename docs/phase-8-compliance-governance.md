# AgentShield Phase 8 — Compliance, Reporting & Enterprise Governance

Phase 8 makes AgentShield suitable for organizations with formal
security requirements: auditable framework mappings, sealed evidence
exports, and the governance workflows security leaders operate.
It composes the existing scope-honest `SecretControlAssessmentEngine`
(`src/compliance.ts`) and the Phase 5 dashboard — it does not replace
them.

> **Important:** providing mappings and evidence does not automatically
> make an organization compliant or certified. Every report and export
> carries this disclaimer, and every mapping states what remains the
> customer's responsibility.

## 32. Compliance Mapping — `src/compliance-mapping.ts`

A control-mapping register (`ALL_FRAMEWORK_MAPPINGS`, 50 rows) across
six frameworks, each row naming the implementing AgentShield module(s),
the evidence the engine can produce, and an honest status:

- **OWASP Top 10 for Agentic AI (T1–T15)**: goal hijack
  (`injection-guard`), tool misuse (permissions/approvals/sandbox),
  privilege compromise (identity/JIT), supply chain (MCP/skill/
  dependency scanners), cascading failures, oversight gaps, rogue
  agents, exfiltration (DLP), identity abuse, HITL overload…
- **OWASP Top 10 for LLM (LLM01–LLM10)**: prompt injection, sensitive
  disclosure, supply chain, poisoning (partial), excessive agency,
  output handling (partial) — and honestly `not-implemented` for
  vector/embedding weaknesses (LLM08) and misinformation (LLM09),
  which live outside AgentShield's scope.
- **NIST AI RMF 1.0**: GOVERN/MAP/MEASURE/MANAGE mapped to governance,
  context-engine, regression suite, and incident response.
- **NIST CSF 2.0**: GV.OC, ID.AM, ID.RA, PR.AA, PR.DS, PR.PS, DE.CM,
  DE.AE, RS.MA, RC.RP — with partials called out (e.g. encryption at
  rest is the host platform's job).
- **SOC 2 (CC-series)**: CC6.1 logical access, CC6.6 boundary
  protection, CC7.2 monitoring, CC7.3 incident evaluation (partial —
  exercises need people), CC8.1 change management via policy
  versioning/deployment log.
- **ISO/IEC 27001:2022 Annex A**: A.5.15 access control, A.5.17
  authentication, A.5.19 suppliers, A.5.33 records protection
  (hash-chained audit), A.8.2 privileged access, A.8.9 configuration,
  A.8.15 logging, A.8.16 monitoring, A.5.34 PII.

- **Control implementation tracking**: `frameworkSummary()` reports
  implemented/partial/not-implemented counts and honest coverage %.
- **Security policy documentation**: `renderPolicyDocumentation()`
  emits the full register as a Markdown table with disclaimer and
  per-control customer responsibilities.
- Partial rows always name the customer-side process still required —
  no silent gaps.

## 33. Compliance Reporting — `src/compliance-reporting.ts`

`ComplianceReporter` generates (all with the scope disclaimer):

- **Organization security reports**: posture score/trend, inventories,
  security status, framework coverage rollup, recommendations.
- **Agent security reports**: inventory with per-agent risk + active
  threat alerts.
- **Policy compliance reports**: policies by scope/version, conflict
  detection results, per-target enforcement rollups
  (enforced/stale/never-deployed).
- **Access control reports**: member roster with roles/permissions,
  audited denial and revocation counts (from the Phase 5 org audit).
- **Incident reports**: incidents with severity and full timelines.
- **Audit evidence exports**: `collectEvidence()` seals an
  **EvidenceBundle** — posture, coverage, inventories, policy state,
  incidents, org-audit tail, and (when wired) the secret-control
  assessment — with a sha256 hash per artifact plus a bundle hash
  over canonical JSON. `verifyEvidenceBundle()` re-checks every hash:
  any tampered artifact fails verification closed.
- **Historical security comparisons**: `compareSnapshots()` produces
  score/critical-alert/incident/blocked deltas with a narrative.
- **Compliance evidence collection**: one call gathers the bundle an
  auditor would ask for; verification is independent of the producer.

## 34. Enterprise Governance — `src/enterprise-governance.ts`

`EnterpriseGovernance` — the operating layer over Phases 2–5:

- **Security policy ownership**: `assignPolicyOwner()` binds a named
  active member to every managed policy; `unownedPolicies()` flags
  policies with no owner or a departed owner (review fails closed).
- **Approval governance**: quorum validation (1–10) via
  `setApprovalQuorum()`, plus `approvalStats()` decision SLAs —
  counts by outcome and median decision time from real queue data.
- **Agent lifecycle governance**: identity transitions are logged with
  actor + reason (`recordAgentLifecycle`); `orphanedAgents()` finds
  active agents whose owner left or was revoked.
- **Access review**: certification campaigns (`startAccessReview` →
  `decideAccessReview`) with deadlines; a "not certified" decision
  revokes the member immediately; past-deadline undecided members are
  governance findings.
- **Permission review**: `reviewPermissions()` diffs held permissions
  against exercised ones and flags unused grants for removal.
- **Risk acceptance records**: signed, expiring acceptances with
  justification; `hasActiveRiskAcceptance()` is false the moment an
  acceptance expires or is revoked (fail-closed).
- **Exception management**: time-boxed, owned policy exceptions with
  the same fail-closed expiry semantics; `sweepFindings()` reports
  expired exceptions/acceptances as findings.
- **Security administration logs**: append-only governance trail
  (`adminLog()`) recording every governance action with actor,
  timestamp, and detail — the artifact auditors sample.

Covered by `tests/phase8-compliance.test.ts` (11 tests).
Full suite: 426/426.
