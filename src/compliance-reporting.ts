/**
 * Compliance Reporting (Phase 8 — Feature 33)
 *
 * Report generators over the Phase 1-7 engines, each carrying the
 * scope disclaimer (mappings/evidence ≠ certification):
 * - Organization security report: posture score + framework coverage.
 * - Agent security report: per-agent risk, detections, behavioral notes.
 * - Policy compliance report: scoped policies, conflicts, enforcement.
 * - Access control report: members, roles, permissions, revocations.
 * - Incident report: incidents with timelines and response actions.
 * - Audit evidence exports: hash-sealed JSON bundles (integrity hash
 *   over canonical content) that auditors can verify independently.
 * - Historical security comparisons: score/trend deltas between two
 *   snapshots.
 * - Compliance evidence collection: `collectEvidence()` gathers the
 *   artifacts above into one sealed bundle with per-artifact hashes;
 *   `verifyEvidenceBundle()` re-checks every hash (tamper-evident).
 *
 * Existing `SecretControlAssessmentEngine` (secret-control scope) and
 * `EnterpriseDashboard.securityReport` are composed, not replaced.
 */

import { createHash } from "node:crypto";
import type { AuditSystem } from "./audit-system.js";
import { COMPLIANCE_DISCLAIMER, frameworkSummary, type MappingFramework } from "./compliance-mapping.js";
import type { SecretControlAssessmentEngine } from "./compliance.js";
import type { EnterpriseDashboard } from "./enterprise-dashboard.js";
import type { EnterpriseOrgManager } from "./enterprise-org.js";
import type { IncidentResponder } from "./incident-response.js";
import type { PolicyManager } from "./policy-management.js";
import type { RiskEngine } from "./risk-engine.js";
import type { ThreatDetector } from "./threat-detection.js";
import { canonicalJson } from "./threat-intel.js";

export interface ReportingDeps {
  orgs: EnterpriseOrgManager;
  dashboard: EnterpriseDashboard;
  audit: AuditSystem;
  risk: RiskEngine;
  detector: ThreatDetector;
  policies: PolicyManager;
  incidents: IncidentResponder;
  secretAssessment?: SecretControlAssessmentEngine;
}

export interface EvidenceBundle {
  bundleId: string;
  orgId: string;
  generatedAt: number;
  disclaimer: string;
  /** artifact name -> content (canonical-JSON-able). */
  artifacts: Record<string, unknown>;
  /** artifact name -> sha256 of canonical content. */
  hashes: Record<string, string>;
  /** sha256 over the sorted artifact hashes (bundle integrity). */
  bundleHash: string;
}

function sha256(canonical: string): string {
  return createHash("sha256").update(canonical).digest("hex");
}

export class ComplianceReporter {
  constructor(private deps: ReportingDeps) {}

  /** Organization security report (posture + coverage + disclaimer). */
  public organizationReport(orgId: string, now: number = Date.now()): string {
    const overview = this.deps.dashboard.overview(orgId, now);
    if (!overview) return `Organization not found.\n\n${COMPLIANCE_DISCLAIMER}`;
    const lines = [
      `# Organization Security Report — ${overview.organization.name}`,
      `Generated: ${new Date(now).toISOString()}`,
      "",
      `> ${COMPLIANCE_DISCLAIMER}`,
      "",
      `Security score: ${overview.organization.securityScore}/100 (${overview.organization.securityLevel}), trend: ${overview.organization.trend}`,
      `Agents: ${overview.inventories.agents}, Developers: ${overview.inventories.developers}, Teams: ${overview.inventories.teams}, Projects: ${overview.inventories.projects}`,
      `Blocked (24h): ${overview.securityStatus.blockedActions24h}, Critical alerts: ${overview.securityStatus.criticalAlerts}, Open incidents: ${overview.securityStatus.openIncidents}, Pending approvals: ${overview.securityStatus.pendingApprovals}, Lockdown: ${overview.securityStatus.lockdownEngaged ? "ENGAGED" : "off"}`,
      "",
      "Framework coverage (AgentShield-supported slice):",
      ...frameworkSummary().map((s) => `- ${s.framework}: ${s.implemented}/${s.total} implemented, ${s.partial} partial, ${s.notImplemented} not-implemented (coverage ${s.coveragePercent}%)`),
      "",
      "Recommendations:",
      ...overview.recommendations.map((r) => `- ${r}`),
    ];
    return lines.join("\n");
  }

  /** Agent security report (inventory + risk + alerts). */
  public agentReport(now: number = Date.now()): string {
    const inventory = this.deps.dashboard.agentInventory(now);
    const lines = [
      "# Agent Security Report",
      `Generated: ${new Date(now).toISOString()}`,
      "",
      `> ${COMPLIANCE_DISCLAIMER}`,
      "",
    ];
    if (inventory.length === 0) lines.push("No agents registered.");
    for (const a of inventory) {
      lines.push(`- ${a.agentId} (${a.name}) owner=${a.ownerId} status=${a.status} risk=${a.risk} projects=[${a.projects.join(", ")}]`);
    }
    const alerts = this.deps.detector.listAlerts();
    lines.push("", `Active threat alerts: ${alerts.length}`);
    for (const al of alerts.slice(0, 20)) lines.push(`- [${al.severity}] ${al.type} agent=${al.agentId}: ${al.message}`);
    return lines.join("\n");
  }

  /** Policy compliance report (policies, conflicts, enforcement rollup). */
  public policyComplianceReport(orgId: string, targetIds: string[] = [], now: number = Date.now()): string {
    const lines = [
      `# Policy Compliance Report — ${orgId}`,
      `Generated: ${new Date(now).toISOString()}`,
      "",
      `> ${COMPLIANCE_DISCLAIMER}`,
      "",
    ];
    const policies = this.deps.policies.listByScope(orgId);
    lines.push(`Policies: ${policies.length}`);
    for (const p of policies) lines.push(`- ${p.name} [${p.scope.kind}:${p.scope.scopeId}] v${p.currentVersion}`);
    const conflicts = this.deps.policies.detectConflicts(orgId);
    lines.push("", `Conflicts: ${conflicts.length}`);
    for (const c of conflicts) lines.push(`- ${c.scopeOverlap}: ${c.message}`);
    for (const targetId of targetIds) {
      const statuses = this.deps.policies.enforcementStatus(targetId, orgId);
      const byStatus: Record<string, number> = {};
      for (const s of statuses) byStatus[s.status] = (byStatus[s.status] ?? 0) + 1;
      lines.push(`Target ${targetId}: enforced=${byStatus["enforced"] ?? 0} stale=${byStatus["stale"] ?? 0} never-deployed=${byStatus["never-deployed"] ?? 0}`);
    }
    return lines.join("\n");
  }

  /** Access control report (members, roles, revocations, denials). */
  public accessControlReport(orgId: string, now: number = Date.now()): string {
    const lines = [
      `# Access Control Report — ${orgId}`,
      `Generated: ${new Date(now).toISOString()}`,
      "",
      `> ${COMPLIANCE_DISCLAIMER}`,
      "",
    ];
    const members = this.deps.orgs.listMembers(orgId);
    lines.push(`Members: ${members.length}`);
    for (const m of members) {
      const perms = m.status === "active" ? this.deps.orgs.permissionsFor(m.memberId).size : 0;
      lines.push(`- ${m.email} status=${m.status} roles=[${m.roles.join(",")}] teams=${m.teamIds.length} permissions=${perms}`);
    }
    const denials = this.deps.orgs.auditHistory(orgId).filter((e) => e.event === "permission-denied").length;
    const revocations = this.deps.orgs.auditHistory(orgId).filter((e) => e.event === "member-revoked" || e.event === "role-revoked").length;
    lines.push("", `Permission denials (audited): ${denials}`, `Revocations: ${revocations}`);
    return lines.join("\n");
  }

  /** Incident report (open + resolved with timelines). */
  public incidentReport(now: number = Date.now()): string {
    const all = this.deps.incidents.list({});
    const lines = [
      "# Incident Report",
      `Generated: ${new Date(now).toISOString()}`,
      "",
      `> ${COMPLIANCE_DISCLAIMER}`,
      "",
      `Incidents: ${all.length}`,
    ];
    for (const inc of all) {
      lines.push(`- ${inc.id} [${inc.status}] severity=${inc.severity} agent=${inc.agentId}: ${inc.title}`);
      for (const t of inc.timeline ?? []) lines.push(`    ${new Date(t.at).toISOString()} ${t.actor}: ${t.event} ${t.detail ?? ""}`);
    }
    return lines.join("\n");
  }

  /**
   * Collect a sealed evidence bundle for an organization: posture,
   * framework coverage, agent inventory, policy state, access roster,
   * incidents, and (when wired) the secret-control assessment.
   */
  public collectEvidence(
    orgId: string,
    opts: { frameworks?: MappingFramework[]; secretFindings?: Parameters<SecretControlAssessmentEngine["audit"]>[0]; now?: number } = {},
  ): EvidenceBundle {
    const now = opts.now ?? Date.now();
    const overview = this.deps.dashboard.overview(orgId, now);
    const artifacts: Record<string, unknown> = {
      organization: overview,
      frameworkSummary: frameworkSummary(),
      agents: this.deps.dashboard.agentInventory(now),
      developers: this.deps.dashboard.developerInventory(orgId),
      policies: this.deps.dashboard.policySummary(orgId),
      incidents: this.deps.incidents.list({}),
      orgAuditTail: this.deps.orgs.auditHistory(orgId).slice(-200),
    };
    if (opts.frameworks) artifacts["frameworksRequested"] = opts.frameworks;
    if (this.deps.secretAssessment && opts.secretFindings) {
      artifacts["secretControlAssessment"] = this.deps.secretAssessment.audit(opts.secretFindings);
    }
    const hashes: Record<string, string> = {};
    for (const [name, content] of Object.entries(artifacts)) hashes[name] = sha256(canonicalJson(content));
    const bundleHash = sha256(Object.entries(hashes).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}=${v}`).join("\n"));
    return {
      bundleId: `evidence-${orgId}-${now}`,
      orgId,
      generatedAt: now,
      disclaimer: COMPLIANCE_DISCLAIMER,
      artifacts,
      hashes,
      bundleHash,
    };
  }

  /** Verify a bundle's per-artifact hashes and overall bundle hash. */
  public verifyEvidenceBundle(bundle: EvidenceBundle): { valid: boolean; failures: string[] } {
    const failures: string[] = [];
    for (const [name, content] of Object.entries(bundle.artifacts)) {
      const expected = bundle.hashes[name];
      if (!expected) {
        failures.push(`missing hash for artifact '${name}'`);
        continue;
      }
      if (sha256(canonicalJson(content)) !== expected) failures.push(`artifact '${name}' hash mismatch (tampered?)`);
    }
    const recomputed = sha256(Object.entries(bundle.hashes).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}=${v}`).join("\n"));
    if (recomputed !== bundle.bundleHash) failures.push("bundle hash mismatch");
    return { valid: failures.length === 0, failures };
  }

  /** Historical comparison between two posture snapshots (score deltas). */
  public compareSnapshots(
    before: { score: number; criticalAlerts: number; openIncidents: number; blockedActions24h: number; at: number },
    after: { score: number; criticalAlerts: number; openIncidents: number; blockedActions24h: number; at: number },
  ): { scoreDelta: number; criticalDelta: number; incidentsDelta: number; blockedDelta: number; narrative: string } {
    const scoreDelta = after.score - before.score;
    const criticalDelta = after.criticalAlerts - before.criticalAlerts;
    const incidentsDelta = after.openIncidents - before.openIncidents;
    const blockedDelta = after.blockedActions24h - before.blockedActions24h;
    const fmt = (n: number) => (n > 0 ? `+${n}` : `${n}`);
    const narrative =
      `Score ${fmt(scoreDelta)} (${before.score} -> ${after.score}), critical alerts ${fmt(criticalDelta)}, open incidents ${fmt(incidentsDelta)}, blocked actions ${fmt(blockedDelta)} between ${new Date(before.at).toISOString()} and ${new Date(after.at).toISOString()}.`;
    return { scoreDelta, criticalDelta, incidentsDelta, blockedDelta, narrative };
  }
}
