/**
 * Enterprise Dashboard Model + Deployment (Phase 5)
 *
 * Feature 18 (dashboard) is delivered as a deterministic view-model builder
 * the web UI renders: organization overview, agent/developer/project
 * inventories, security status, threat alerts, policy management summary,
 * approval queue, audit logs, incident management, security reports, and
 * usage analytics — all derived from the Phase 1–4 engines (no duplicated
 * state). Feature 23 (deployment) ships:
 * - Self-hosted/private-network configuration generation (control plane +
 *   policy server endpoints, air-gap flags).
 * - Backup/restore snapshot manifests with integrity hashes.
 * - Deployment health monitoring (component probes).
 * - High-availability validation (replica/quorum expectations).
 */

import { createHash } from "node:crypto";
import type { AgentIdentityRegistry } from "./agent-identity.js";
import type { AuditSystem } from "./audit-system.js";
import type { EnterpriseOrgManager } from "./enterprise-org.js";
import type { EnterpriseApprovalManager } from "./enterprise-approvals.js";
import type { IncidentResponder } from "./incident-response.js";
import type { PolicyManager } from "./policy-management.js";
import type { RiskEngine } from "./risk-engine.js";
import type { ThreatDetector } from "./threat-detection.js";

// ---------------------------------------------------------------------------
// Dashboard view model (Feature 18)
// ---------------------------------------------------------------------------

export interface DashboardOverview {
  orgId: string;
  generatedAt: number;
  organization: {
    name: string;
    status: string;
    securityScore: number;
    securityLevel: string;
    trend: string;
  };
  inventories: {
    agents: number;
    developers: number;
    teams: number;
    projects: number;
  };
  securityStatus: {
    blockedActions24h: number;
    criticalAlerts: number;
    openIncidents: number;
    pendingApprovals: number;
    lockdownEngaged: boolean;
  };
  topRiskAgents: Array<{ agentId: string; score: number; level: string }>;
  usageAnalytics: {
    eventsByCategory: Record<string, number>;
    eventsByVerdict: Record<string, number>;
    events24h: number;
    activeSessions: number;
  };
  recommendations: string[];
}

export class EnterpriseDashboard {
  constructor(
    private deps: {
      orgs: EnterpriseOrgManager;
      identities: AgentIdentityRegistry;
      audit: AuditSystem;
      detector: ThreatDetector;
      risk: RiskEngine;
      incidents: IncidentResponder;
      approvals: EnterpriseApprovalManager;
      policies: PolicyManager;
    },
  ) {}

  /** Build the full dashboard view model for an organization. */
  public overview(orgId: string, now: number = Date.now()): DashboardOverview | null {
    const org = this.deps.orgs.getOrganization(orgId);
    if (!org) return null;
    const events = this.deps.audit.query({ from: now - 24 * 3600_000 });
    const alerts = this.deps.detector.listAlerts();
    const agentIds = this.deps.identities.list().map((a) => a.agentId);
    const assessment = this.deps.risk.assess(this.deps.audit.all(), alerts, agentIds, now);

    const eventsByCategory: Record<string, number> = {};
    const eventsByVerdict: Record<string, number> = {};
    for (const e of events) {
      eventsByCategory[e.category] = (eventsByCategory[e.category] ?? 0) + 1;
      eventsByVerdict[e.verdict] = (eventsByVerdict[e.verdict] ?? 0) + 1;
    }

    const members = this.deps.orgs.listMembers(orgId);
    const projects = new Set(events.map((e) => e.projectId).filter(Boolean));

    return {
      orgId,
      generatedAt: now,
      organization: {
        name: org.name,
        status: org.status,
        securityScore: assessment.organization.score,
        securityLevel: assessment.organization.level,
        trend: assessment.trend,
      },
      inventories: {
        agents: agentIds.length,
        developers: members.filter((m) => m.status === "active").length,
        teams: this.deps.orgs.listTeams(orgId).length,
        projects: projects.size,
      },
      securityStatus: {
        blockedActions24h: events.filter((e) => e.verdict === "blocked").length,
        criticalAlerts: alerts.filter((a) => a.severity === "critical").length,
        openIncidents: this.deps.incidents.list({ status: "open" }).length,
        pendingApprovals: this.deps.approvals.queue({ orgId, status: "pending" }).length,
        lockdownEngaged: this.deps.incidents.isLockdownEngaged(),
      },
      topRiskAgents: assessment.organization.agentRisks
        .slice()
        .sort((a, b) => b.score - a.score)
        .slice(0, 5)
        .map((a) => ({ agentId: a.agentId, score: a.score, level: a.level })),
      usageAnalytics: {
        eventsByCategory,
        eventsByVerdict,
        events24h: events.length,
        activeSessions: 0, // populated by session registry when wired in the web layer
      },
      recommendations: assessment.organization.recommendations,
    };
  }

  /** Agent inventory rows (identity + risk). */
  public agentInventory(now: number = Date.now()) {
    return this.deps.identities.list().map((a) => ({
      agentId: a.agentId,
      name: a.name,
      ownerId: a.ownerId,
      status: a.status,
      projects: a.projectIds,
      risk: this.deps.risk.scoreAgent(a.agentId, this.deps.audit.all(), this.deps.detector.listAlerts(), now).score,
    }));
  }

  /** Developer inventory rows (members + roles + teams). */
  public developerInventory(orgId: string) {
    return this.deps.orgs.listMembers(orgId).map((m) => ({
      memberId: m.memberId,
      email: m.email,
      roles: m.roles,
      teamIds: m.teamIds,
      status: m.status,
    }));
  }

  /** Threat alerts feed (severity-filtered). */
  public threatFeed(minSeverity?: "low" | "medium" | "high" | "critical") {
    return this.deps.detector.listAlerts(minSeverity ? { minSeverity } : undefined);
  }

  /** Policy management summary: policies + conflicts + enforcement snapshot. */
  public policySummary(orgId: string) {
    return {
      policies: this.deps.policies.listByScope(orgId).map((p) => ({
        policyId: p.policyId,
        name: p.name,
        scope: `${p.scope.kind}:${p.scope.scopeId}`,
        currentVersion: p.currentVersion,
      })),
      conflicts: this.deps.policies.detectConflicts(orgId),
    };
  }

  /** Security report (posture assessment rendered for the dashboard). */
  public securityReport(orgId: string, now: number = Date.now()): string {
    const overview = this.overview(orgId, now);
    if (!overview) return "Organization not found.";
    const lines = [
      `# Security Report — ${overview.organization.name}`,
      `Generated: ${new Date(now).toISOString()}`,
      `Score: ${overview.organization.securityScore}/100 (${overview.organization.securityLevel}), trend: ${overview.organization.trend}`,
      "",
      `Agents: ${overview.inventories.agents}  Developers: ${overview.inventories.developers}  Teams: ${overview.inventories.teams}  Projects: ${overview.inventories.projects}`,
      `Blocked (24h): ${overview.securityStatus.blockedActions24h}  Critical alerts: ${overview.securityStatus.criticalAlerts}  Open incidents: ${overview.securityStatus.openIncidents}  Pending approvals: ${overview.securityStatus.pendingApprovals}`,
      "",
      "Top risk agents:",
      ...overview.topRiskAgents.map((a) => `  - ${a.agentId}: ${a.score} (${a.level})`),
      "",
      "Recommendations:",
      ...overview.recommendations.map((r) => `  - ${r}`),
    ];
    return lines.join("\n");
  }
}

// ---------------------------------------------------------------------------
// Deployment (Feature 23)
// ---------------------------------------------------------------------------

export type DeploymentMode = "self-hosted" | "private-cloud" | "on-premises" | "air-gapped";

export interface DeploymentConfig {
  orgId: string;
  mode: DeploymentMode;
  /** Control plane base URL (private network). */
  controlPlaneUrl: string;
  /** Policy server URL (private network). */
  policyServerUrl: string;
  /** Bind address (default loopback/private interface). */
  bindHost: string;
  port: number;
  /** Replicas for HA (minimum 2 recommended for production). */
  replicas: number;
  /** Quorum size for HA writes (default floor(replicas/2)+1). */
  quorum: number;
  backup: { enabled: boolean; retentionDays: number; target: string };
  health: { endpoint: string; intervalMs: number };
  generatedAt: number;
}

export interface HealthProbeResult {
  component: string;
  status: "healthy" | "degraded" | "down";
  detail: string;
  checkedAt: number;
}

export interface BackupManifest {
  backupId: string;
  orgId: string;
  createdAt: number;
  /** sha256 of the canonical snapshot material. */
  integrityHash: string;
  /** Included stores (for restore planning). */
  stores: string[];
  sizeBytes: number;
}

export class DeploymentManager {
  /** Generate a self-hosted/private deployment configuration. */
  public generateConfig(opts: {
    orgId: string;
    mode: DeploymentMode;
    host?: string;
    port?: number;
    replicas?: number;
    privateNetwork?: boolean;
  }, now: number = Date.now()): DeploymentConfig {
    const host = opts.host ?? "127.0.0.1";
    const port = opts.port ?? 8443;
    const replicas = Math.max(1, opts.replicas ?? 1);
    const privateNetwork = opts.privateNetwork ?? true;
    const scheme = privateNetwork ? "https" : "https";
    return {
      orgId: opts.orgId,
      mode: opts.mode,
      controlPlaneUrl: `${scheme}://${host}:${port}/control-plane`,
      policyServerUrl: `${scheme}://${host}:${port}/policy`,
      bindHost: host,
      port,
      replicas,
      quorum: Math.floor(replicas / 2) + 1,
      backup: { enabled: true, retentionDays: 30, target: `s3://agentshield-backups/${opts.orgId}` },
      health: { endpoint: "/api/v1/health", intervalMs: 30_000 },
      generatedAt: now,
    };
  }

  /** Validate a deployment config for production readiness (fail-closed issues). */
  public validateConfig(config: DeploymentConfig): string[] {
    const issues: string[] = [];
    if (!/^https:\/\//i.test(config.controlPlaneUrl)) issues.push("Control plane URL must use HTTPS.");
    if (!/^https:\/\//i.test(config.policyServerUrl)) issues.push("Policy server URL must use HTTPS.");
    if (config.port < 1 || config.port > 65535) issues.push(`Invalid port ${config.port}.`);
    if (config.replicas < 2) issues.push("HA requires at least 2 replicas for production.");
    if (config.quorum > config.replicas) issues.push("Quorum exceeds replica count.");
    if (!config.backup.enabled) issues.push("Backups are disabled — enable backup/restore for production.");
    if (config.mode === "air-gapped" && /https?:\/\/(?!10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|localhost)/i.test(config.controlPlaneUrl))
      issues.push("Air-gapped mode requires private-network endpoints only.");
    return issues;
  }

  /** Run component health probes (injected checks; deterministic in tests). */
  public async healthCheck(
    checks: Array<{ name: string; check: () => Promise<boolean> }>,
    now: number = Date.now(),
  ): Promise<HealthProbeResult[]> {
    const results: HealthProbeResult[] = [];
    for (const c of checks) {
      try {
        const ok = await c.check();
        results.push({ component: c.name, status: ok ? "healthy" : "degraded", detail: ok ? "ok" : "check returned false", checkedAt: now });
      } catch (err) {
        results.push({ component: c.name, status: "down", detail: err instanceof Error ? err.message : String(err), checkedAt: now });
      }
    }
    return results;
  }

  /** Overall deployment health rollup. */
  public rollupHealth(results: HealthProbeResult[]): "healthy" | "degraded" | "down" {
    if (results.some((r) => r.status === "down")) return "down";
    if (results.some((r) => r.status === "degraded")) return "degraded";
    return "healthy";
  }

  /** Create a backup manifest (integrity-hashed snapshot descriptor). */
  public createBackup(orgId: string, stores: Record<string, string>, now: number = Date.now()): BackupManifest {
    const material = Object.entries(stores)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
    return {
      backupId: `backup-${orgId}-${now}`,
      orgId,
      createdAt: now,
      integrityHash: createHash("sha256").update(material).digest("hex"),
      stores: Object.keys(stores).sort(),
      sizeBytes: Buffer.byteLength(material, "utf8"),
    };
  }

  /** Verify a backup manifest against store contents (restore safety gate). */
  public verifyBackup(manifest: BackupManifest, stores: Record<string, string>): boolean {
    const expected = this.createBackup(manifest.orgId, stores, manifest.createdAt);
    return expected.integrityHash === manifest.integrityHash && expected.stores.join(",") === manifest.stores.join(",");
  }

  public restorePlan(manifest: BackupManifest): string[] {
    return [
      `Stop writers on all ${manifest.stores.length} store(s).`,
      `Verify backup ${manifest.backupId} integrity (sha256 ${manifest.integrityHash.slice(0, 12)}…).`,
      `Restore stores: ${manifest.stores.join(", ")}.`,
      "Verify chain heads (audit ledger) before resuming traffic.",
      "Run health checks; confirm quorum before lifting maintenance mode.",
    ];
  }
}
