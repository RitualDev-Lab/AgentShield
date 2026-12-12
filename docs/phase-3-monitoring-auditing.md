# AgentShield Phase 3 — Monitoring, Auditing and Threat Intelligence

Phase 3 gives developers complete visibility into what their AI agents are
doing, detects threats in real time, scores security posture, and responds
to incidents automatically.

## 10. Audit system — `src/audit-system.ts`

`AuditSystem` is the single searchable record of agent activity:

- **Recording**: commands, filesystem, network, tool invocations, permission
  decisions, blocked actions, approvals, sessions, credentials, identities,
  delegations, detections, and incidents — one event shape.
- **Secret-safe by default**: action/target text is redacted via the core
  redactor before storage (disable with `redactSecrets: false` for forensic
  raw capture).
- **Search**: filter by agent, project, session, category, verdict, time
  range, and free text (`query()`), plus `historyForAgent()` /
  `blockedHistory()` views.
- **Exports**: `exportJson()` and `exportCsv()`.
- **Tamper-evident**: hash-chained entries (each commits to the previous
  hash) with optional HMAC seals; `verifyChain()` detects mutation,
  deletion, and reordering. Optionally mirrors into the file-backed
  `TamperEvidentLedger` (Ed25519-signed).
- **Retention**: `maxAgeMs` / `maxEntries` pruning keeps an anchor hash of
  the last pruned entry, so the retained chain stays verifiable.

**Wiring note**: the threat detector's secret-exposure rule works on the
*live* signal path. Feed the detector the raw event (pre-redaction) so it
can alert, while the audit store keeps only the redacted form.

## 11. Threat detection — `src/threat-detection.ts`

`ThreatDetector` stream-processes events against per-agent baselines
(seen hosts/tools/commands) and raises typed, severity-classified alerts:

| Type | Trigger |
|---|---|
| `suspicious-command` | download-and-exec, reverse shells, destructive commands |
| `unauthorized-file-access` | protected-path access (blocked or recorded) |
| `secret-exposure` | secret patterns in action/target/metadata |
| `unusual-network-activity` | unseen hosts, metadata endpoints, tunnels |
| `repeated-policy-violation` | blocked-action bursts in a window |
| `privilege-escalation-attempt` | denied escalation/delegation abuse |
| `anomalous-tool-usage` | unseen tools/commands for the agent |
| `suspicious-agent-behavior` | activity spikes |

Alerts carry a risk contribution; high-contribution alerts are escalated a
severity level (risk-based routing), with per-rule cooldowns to prevent
alert storms. `processBatch()` backfills after restart.

## 12. Risk engine — `src/risk-engine.ts`

Deterministic scoring over audit history + alerts:

- `scoreAgent()` — 0–100 agent risk with blocked/secret/escalation drivers
  and remediation recommendations.
- `scoreProject()` / `scoreOrganization()` — 0–100 health scores.
- Classifiers: `classifyCommandRisk`, `classifyToolRisk`,
  `classifyFilesystemRisk`, `classifyNetworkRisk` (metadata endpoints = 100).
- `assess()` — full posture assessment with top risk signals and trend
  direction; `trend()` keeps org-score history for monitoring.

## 13. Incident response — `src/incident-response.ts`

`IncidentResponder` turns alerts into managed incidents:

- **Auto-open** at configurable severity (default high+), with per-type
  recovery recommendations.
- **Automatic containment**: session termination (critical), agent suspension
  (critical), credential revocation (high+), emergency lockdown (critical,
  configurable) — fail-closed and audit-recorded.
- **Emergency lockdown**: `engageLockdown()` / `liftLockdown()` plus
  `gateAction()` for enforcement points to deny everything while engaged.
- **Timelines & investigation**: append-only timeline entries, operator
  notes, contained/resolved/closed lifecycle.
- **Forensic export**: `exportEvidence()` bundles the incident, related
  alerts, windowed audit events, and the audit chain head hash for external
  verification; `report()` renders a human-readable summary.

Covered by `tests/phase3-monitoring.test.ts` (10 tests).
