# AgentShield Phase 7 — Advanced AI Security Intelligence

Phase 7 moves AgentShield beyond rule-based protection: it learns how
each agent normally behaves, judges every action in full context
(project/agent/user/environment), classifies data movement by sensitivity
class, and keeps every scanner current through signed threat-intel feeds.
All four engines are deterministic and offline — no ML runtime, no
network calls in the evaluation path — so verdicts are reproducible and
testable, and every engine fails closed on missing signal.

## 28. Intelligent Behavioral Detection — `src/behavioral-intelligence.ts`

`BehavioralIntelligence` learns per-agent baselines from `AuditSystem`
events and flags deviations the Phase 3 rule-based `ThreatDetector`
cannot see:

- **Behavior baselines**: per-agent vocabularies (categories, tools,
  command tokens, hosts, path classes) plus activity-rate statistics
  (mean/stddev per hour) and **command-sequence grams**
  (`tokenA->tokenB` transition counts).
- **Unusual action detection**: unseen commands/tools (severity from the
  Phase 3 `classifyCommandRisk`).
- **Behavioral anomaly detection**: z-score on last-hour activity vs
  baseline (spike ≥ 3σ, drop ≤ −3σ).
- **Unusual command sequences**: order-sensitive transitions that never
  occurred in the baseline window.
- **Unusual file access patterns**: first-ever sensitive-path class
  access, and bulk sensitive reads (≥5 in window = exfiltration shape,
  critical).
- **Suspicious network behavior**: unseen hosts (high-risk ones — e.g.
  cloud-metadata IPs, high-entropy/long hostnames — escalate),
  low-risk unseen hosts stay informational.
- **Agent behavior comparisons**: `compareToPeers` surfaces tools/hosts
  used by <25% of the fleet (peer-divergence anomaly).
- **Adaptive risk assessment**: anomalies are weighted by severity and
  scaled by baseline confidence; the resulting `adaptiveRiskScore`
  feeds Feature 29's context engine.

**Cold-start guardrail**: baselines under 20 samples produce *no*
anomaly verdicts — we don't have signal to call anything unusual, and
the system says so (confidence 0) instead of false-firing. Confidence
grows with sample count (~100 samples = mature).

## 29. Context-Aware Security Engine — `src/context-engine.ts`

`ContextAwareEngine.evaluate()` combines the Phase 1 static verdict
with four context dimensions (multiplicative factors, each reported for
explainability):

- **Project-aware**: sensitivity tiers (`standard` ×1.0, `sensitive`
  ×1.3, `regulated` ×1.6); regulated projects hard-rule secret-path
  access.
- **Agent-aware**: trust tiers (`trusted` ×0.7, `standard` ×1.0,
  `untrusted` ×1.6) plus the Feature 28 adaptive-risk multiplier
  (0→×1.0, 100→×2.0); untrusted agents performing high-risk actions
  hard-rule.
- **User-aware**: role multipliers (unknown ×1.3, admin ×0.9) and a
  non-MFA session penalty for non-admins.
- **Environment-aware**: `development` ×0.8 … `production` ×1.5 …
  `air-gapped` ×1.8; air-gapped egress and unvetted production egress
  are hard rules.
- **Context-sensitive risk**: one combined 0–100 score; **unknown
  dimensions default to the strictest posture** (production env,
  sensitive project) — never the most permissive.
- **Context-based approvals**: combined risk ≥70 (or any hard rule)
  demands human approval *even when the static policy allows*. Context
  can only escalate a static verdict, never downgrade a deny.
- **Dynamic permission recommendations**: `recommendPermissions()`
  mines observed activity — frequently-run benign commands →
  allowlist suggestions; repeatedly-blocked attempts → deny
  tightening; repeated sensitive-path reads → require-approval.

## 30. Advanced Data Loss Prevention — `src/dlp.ts`

Classification-first DLP layered over the Phase 1 core redactor.
Every span is labeled with a data class:

- **Sensitive data classification**: `secret` (core redactor patterns),
  `personal-data`, `source-code`, `database-credential`,
  `private-key`, `customer-data`.
- **Personal data detection**: emails, phones, SSNs, Luhn-validated card
  numbers, IBANs.
- **Database credential protection**: embedded-password connection
  strings (postgres/mysql/mongodb/redis/amqp).
- **Private key protection**: PEM/OpenSSH/PGP private-key blocks.
- **Source code leakage prevention**: proprietary markers
  (CONFIDENTIAL/PROPRIETARY/trade-secret).
- **Customer data protection**: ≥10 PII spans in one payload reclassifies
  as a `customer-data` bulk export (block by default).
- **Configurable redaction policies**: per-class actions
  (`allow`/`redact`/`tokenize`/`block`/`approve-and-redact`) + mask
  style; block-class spans halt output entirely.
- **Outbound data inspection**: `inspectOutbound(text, destination,
  rules)` classifies the payload and decides per span under
  **data movement policies** — first matching `(class, destination)`
  rule wins (destination globs like `external`, `llm-provider`,
  `internal`), else the class default action maps to a movement
  verdict. Span previews are redacted rendering — never the secret.

## 31. Security Intelligence & Threat Updates — `src/threat-intel.ts`

Signed, versioned intel feeds (`ThreatIntelManager`) that keep every
scanner current — rules/signatures apply only after verification:

- **Feed kinds**: `security-rules`, `threat-signatures`,
  `vulnerability-intelligence` (Phase 4 `Advisory` shape),
  `malicious-packages`, `mcp-threats`, `skill-threats`,
  `security-advisories` (structured notifications w/ fixed-in guidance).
- **Signed update verification**: Ed25519 signature over canonical
  (sorted-key) JSON of kind/version/timestamps/payload. Optional pinned
  trusted signer key, max-age staleness, and expiry checks.
- **Fail-closed application**: signature mismatch, untrusted signer,
  expired/stale feed, or version rollback → **rejected, nothing
  mutated**. Re-applying the current version is an idempotent no-op.
  Application is atomic (all checks precede all mutations) and returns
  an added/updated/removed diff; `retracted` entries remove intel.
- **Query surface**: `rules()`, `signatureHit()`, `dependencyAdvisories()`
  (feeds the Phase 4 scanner), `isMaliciousPackage()`,
  `mcpThreatHit()`, `skillThreatHit()`, `securityAdvisories()`,
  `snapshot()` — ready to wire into the scanners/engines above.
- Publisher helpers: `signFeed()` / `generateFeedKeypair()` (used by
  tests; production signing happens publisher-side).

Covered by `tests/phase7-intelligence.test.ts` (15 tests).
Full suite: 415/415.
