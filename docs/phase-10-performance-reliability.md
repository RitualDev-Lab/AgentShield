# Phase 10 — Performance & Reliability

Objective: **prove production readiness** — measured latency, throughput,
fault-injection reliability, and explicit SLO gates.

## Modules

- `src/performance-reliability.ts` (`PerformanceReliabilityHarness`):
  - **Latency benchmarks** with percentiles (p50/p95/p99/max) and ops/sec for
    the hot paths: scan+redact, redact-only, permission evaluation, DLP
    classification, audit record, audit chain verify, behavioral analyze.
  - **Payload scaling**: median latency at 1KiB / 4KiB / 16KiB / 64KiB inputs
    to expose quadratic blowups in the redactor.
  - **Reliability probes R1–R7** (fault injection): empty input, 1MiB payload,
    binary garbage bytes, deep command-token shapes, audit retention memory
    bound, interleaved multi-agent workload consistency, and bulk-PII DLP —
    every probe must return a defined verdict without throwing or hanging.
  - **SLO gates SLO-1–SLO-6**: structural/relative thresholds plus generous
    absolute ceilings — scan+redact p99 < 100ms, > 50 ops/s, permission
    p99 < 10ms, chain-verify p99 < 50ms, near-linear payload scaling
    (64KiB < 32× of 1KiB), and all reliability probes passing. Usable as a
    CI gate.
  - `formatReport()` renders the production-readiness summary (latency
    table, scaling, probes, SLO gates).

## Tests

`tests/phase9-10-audit-performance.test.ts` — percentile sanity, all 7
reliability probes passing, all 6 SLO gates passing, and report rendering.
Full suite: 434/434 passing.
