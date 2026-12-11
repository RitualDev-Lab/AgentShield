# AgentShield Phase 5 — Enterprise Control Plane

Phase 5 turns AgentShield into an enterprise-ready security management
platform: organizations can manage security across multiple developers,
projects, and AI agents from one control plane. It builds on the existing
substrate — `ControlPlaneServer`, `FleetPolicy`/`RemotePolicyPayload`,
SAML/OIDC verification in `enterprise-sso.ts`, and the Phase 1–3 engines —
rather than duplicating it. Everything here is fail-closed: unknown
orgs/members, expired tokens, and revoked access never authorize anything.

## 18. Enterprise Dashboard — `src/enterprise-dashboard.ts` (`EnterpriseDashboard`)

A deterministic view-model builder the web UI renders (no duplicated
state — every number derives from the Phase 1–4 engines):

- **Organization overview**: name, status, security score/level/trend from
  `RiskEngine.assess()`.
- **Inventories**: agents (`AgentIdentityRegistry`), developers (active org
  members), teams, projects (from audit events).
- **Security status**: blocked actions (24h), critical alerts, open
  incidents, pending approvals, lockdown state.
- **Threat alerts**: severity-filtered feed from `ThreatDetector`.
- **Policy management**: policies with scope + current version, plus live
  conflict detection.
- **Approval management / audit logs / incident management**: the
  centralized queue, `AuditSystem` query, and `IncidentResponder` lists.
- **Security reports**: `securityReport()` renders a Markdown posture
  report (score, inventories, top-risk agents, recommendations).
- **Usage analytics**: events by category/verdict over the last 24h.

## 19. Centralized Policy Management — `src/policy-management.ts` (`PolicyManager`)

- **Four scopes**: organization < team < project < agent; `resolveEffective()`
  merges payloads with tighter scopes winning (agent > project > team > org).
- **Templates**: `strict-egress`, `balanced`, `audit` (audit-only rollout).
- **Versioning**: every `publishVersion()` appends an immutable version
  (deep-merged over the current payload); full history retained.
- **Deployment & sync**: `deploy()` records per-target deployments;
  `enforcementStatus()` reports enforced / stale / never-deployed per target.
- **Rollback**: redeploy any prior version to a target instantly.
- **Conflict detection**: `detectConflicts()` flags can't both be right —
  same-chain policies disagreeing on a setting key or a fleet flag
  (sandbox/egress/quarantine), naming both policies and keys.
- Payloads wrap the existing `FleetPolicy` / `RemotePolicyPayload` shapes
  plus Phase 1 permission rules, so deployed policies map directly onto
  the enforcement engines. `PolicyManager.strictest()` gives deny-wins
  semantics for display.

## 20. Team & Organization Management — `src/enterprise-org.ts` (`EnterpriseOrgManager`)

- **Organizations**: registration, active/suspended lifecycle, org settings.
- **Teams**: creation under an active org, per-team security settings.
- **Invitations**: tokened, expiring (7-day default), single-use;
  `acceptInvitation()` fails closed on expired/revoked/replayed tokens.
- **RBAC**: `admin` / `security_auditor` / `developer` over 11 permissions
  (least-privilege matrix); denials are audit-recorded (`permission-denied`).
- **Project ownership**: assign/reassign owners (member/team); management
  requires ownership, owning-team membership, or org admin.
- **Access revocation**: suspend/revoke members and roles — permissions go
  empty immediately; sessions keyed to the member die downstream.
- **Org audit history**: every management action recorded with actor,
  target, and timestamp; filterable by org/member.

## 21. Enterprise Approval Management — `src/enterprise-approvals.ts` (`EnterpriseApprovalManager`)

Centralized approvals over the Phase 1 `ApprovalManager`:

- **Centralized queue**: requests carry org/team, routed pool, votes, and a
  full per-request audit trail; `queue()` filters by org/team/status/pool.
- **Routing**: security-category requests (`database-operation`,
  `dependency-install` by default) go to the security pool; others to the
  requesting team, org-wide to admins. Admins can decide anything;
  security auditors decide the security pool; team members decide their
  team pool. **No self-approval.**
- **Quorum**: configurable approver count (team/org policy or per-request).
- **Escalation**: unanswered team requests escalate to admins after the
  escalation window (default 15 min).
- **Timeouts**: expired requests fail **closed** (denied) — mirrored from
  the underlying Phase 1 request so both layers agree.
- **Delegation**: bounded-window authority delegation between members of
  the same org, revocable; delegates decide within their window.
- **Notifications**: injected `ApprovalNotifier` hook (email/Slack/webhook
  seams) for requested/escalated/decided/expired events.

## 22. Enterprise Authentication — `src/enterprise-auth.ts` (`EnterpriseAuthManager`)

Layered over the existing SAML/OIDC token verification
(`EnterpriseSsoValidator`); this module owns configuration + policy:

- **Provider config validation**: OIDC requires https issuer + JWKS URI;
  SAML requires https SSO URL and a real `BEGIN CERTIFICATE` PEM.
  Misconfiguration is refused fail-closed at `configureProvider()`.
- **Org auth policies**: allowed providers, MFA requirement, MFA step-up
  for privileged actions, absolute session TTL (8h default), idle timeout
  (30m default), and auto-provisioning (off by default).
- **Sessions**: established from verified SSO claims; unknown users fail
  closed unless auto-provision is explicitly enabled; suspended orgs and
  non-active members rejected.
- **MFA step-up**: privileged actions (`policy:deploy`, `members:revoke`,
  `org:manage`, `lockdown:engage`, `policy:rollback`) require a fresh MFA
  assertion (5-minute freshness window) on a live session with the RBAC
  permission — enforced in `authorizePrivileged()`.
- **Session management**: idle + absolute expiry, instant revocation per
  session or per member (e.g. on membership revocation).

## 23. Enterprise Deployment — `src/enterprise-dashboard.ts` (`DeploymentManager`)

- **Self-hosted / private / on-prem / air-gapped config generation**:
  control-plane + policy-server URLs on the target host/port, replica
  count with `quorum = floor(replicas/2)+1`, backup + health settings.
- **Production validation** (`validateConfig()`): https endpoints, ≥2
  replicas for HA, quorum ≤ replicas, backups enabled, and private-network
  endpoints only in air-gapped mode.
- **Health monitoring**: injected component probes with healthy/degraded/
  down rollup.
- **Backup/restore**: sha256 integrity-hashed snapshot manifests over the
  org's stores; `verifyBackup()` gates restores on tamper, `restorePlan()`
  gives the ordered restore checklist (stop writers → verify → restore →
  verify ledger chain heads → health/quorum).

Covered by `tests/phase5-enterprise.test.ts` (12 tests). Full suite: 381/381.
