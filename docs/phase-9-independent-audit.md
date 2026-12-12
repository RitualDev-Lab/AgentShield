# Phase 9 — Independent Security Audit

Objective: **prove the security claims** — turn AgentShield's security
marketing into adversarially verified, reproducible evidence.

## Modules

- `src/independent-audit.ts` —
  - `SECURITY_CLAIMS`: register of 12 claims (C1–C12), each with the modules
    that implement it and the threat it answers.
  - `IndependentSecurityAudit.run(now)`: executes 15 adversarial probes that
    try to *break* each claim — leaked secrets in redaction output and audit
    storage, default-deny bypasses, audit-chain mutation, expired approvals,
    sandbox-tier honesty, forged threat-intel feeds, DLP exfiltration,
    cold-start behavioral false-fires, API auth/rate-limit failures,
    injection regression scenarios, secret-family coverage, and
    supply-chain typosquat/unpinned flags.
  - Verdicts are honest: `VERIFIED` only when every probe for a claim passes,
    `PARTIAL` when some pass, `FAILED` otherwise. Environment-dependent
    claims (sandbox tier) verify the *reported* tier matches reality — the
    probe never upgrades it.
  - The report carries a `sha256` `integrityHash` over the canonical report
    content; `verifyIntegrityHash(report)` lets an independent auditor
    recompute it and detect any post-hoc editing.
  - `formatReport()` renders human- and machine-readable audit output.

## Honesty note

This is a reproducible self-audit harness exercising the same engines an
attacker would face. It is evidence, not a certification — accredited
external audit and penetration testing remain necessary for compliance-grade
assurance (stated in `AUDIT_DISCLAIMER`).

## Tests

`tests/phase9-10-audit-performance.test.ts` — all 12 claims VERIFIED
(15/15 probes), integrity-hash tamper detection, report rendering, and
run-to-run determinism, plus the Phase 10 suite.
