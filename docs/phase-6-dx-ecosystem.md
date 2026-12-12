# AgentShield Phase 6 — Developer Experience & Ecosystem Expansion

Phase 6 makes AgentShield easy to adopt across the AI development
ecosystem: standardized adapters for every major coding agent, a public
API + SDK compatibility layer, a DX toolkit (onboarding, detection,
templates, dry-run, diagnostics, migration), and GitHub/GitLab CI
pipelines generated from the same engine the CLI runs locally.

## 24. AI Agent Integrations — `src/integrations.ts`

Standardized native adapters (`AgentIntegrationAdapter` base +
`IntegrationRegistry`) for Claude Code, Cursor, Windsurf, OpenAI Codex,
GitHub Copilot, Continue, and Aider — each with its real on-disk shape:

| Agent | Detection paths | Native enforcement surface |
|---|---|---|
| Claude Code | `.claude/`, `CLAUDE.md` | `PreToolUse` Bash hooks in `.claude/settings.json` |
| Cursor | `.cursor/rules.json`, `.cursor/mcp.json`, `.cursorrules` | pre-execution command + sensitive-file blocking |
| Windsurf | `.windsurf/`, `.muserules` | rules text routing commands through `agentshield exec` |
| OpenAI Codex | `.codex/config.toml`, `AGENTS.md` | `sandbox_mode` + `approval_policy` + exec wrapper |
| GitHub Copilot | `.github/muse-instructions.md` | instruction block (never emit secrets, exec routing) |
| Continue | `config.yaml`, `.continue/` | rules + security block |
| Aider | `.aider.conf.yml`, `CONVENTIONS.md` | conventions + `autoLint/autoTest` off |

- **Automatic detection**: `detect()` checks each adapter's known paths;
  no evidence → `not-detected` (never guessed).
- **Installation management**: `generateConfig()` emits the native
  protection config; deny/approval command globs come from the Phase 1
  permission policy (`Bash(rm -rf *)`, etc.).
- **Health checks**: `healthCheck()` requires parseable config **and**
  hooks actually wired — present-but-unwired is `degraded`, unparseable
  is `degraded`, absent is `uninstalled`. Fail-closed by construction.
- **Policy synchronization**: `syncPolicy()` / `syncPolicyToAll()` push
  Phase 5 `EffectivePolicy` settings into each native config and record
  the pushed keys + a sync id.
- **Integration-specific security testing**: `securityTest()` runs the
  Phase 4 `AgentConfigSecurityScanner` over each agent's real config
  surface, plus adapter notes (Codex `approval_policy=never` /
  `danger-full-access` warnings, Aider auto-accept, Copilot instruction
  gaps). CLI: `agentshield integrations [list|health|scan]`.

## 25. Developer SDK & API Expansion — `src/public-api.ts`

Transport-independent `PublicApi.handle(method, path, headers, body)`
over the Phase 1–5 engines (the control-plane HTTP server or tests call
it; no sockets here):

- **API authentication**: scoped keys (`scan`, `audit:read`,
  `policies:read`, `approvals:read`, `admin`), sha256-hashed at rest,
  timing-safe comparison, instant revocation. The Python, Go, and Rust
  SDKs in `sdks/` already speak to this surface (Python suite: 9/9).
- **Rate limiting**: per-key token bucket (burst + per-minute refill);
  over-limit → `429` with `X-RateLimit-Limit/Remaining/Reset` headers.
- **Endpoints**: `POST /v1/scan`, `POST /v1/redact`, `GET /v1/audit`,
  `GET /v1/policies`, `GET /v1/approvals/ip`, `GET /v1/health`,
  `GET /v1/version` (public). Missing scope → `403`; bad key → `401`;
  unknown route → `404` (after rate limiting, so probing is throttled).
- **Webhooks**: subscription CRUD scoped by org, delegated to the
  Phase 5 `EnterpriseWebhookStreamer` (HMAC-signed `SiemEvent` delivery).
- **SDK version compatibility**: `SDK_COMPATIBILITY` matrix (TS/Python/
  Go/Rust all on API `v1`, min server `0.2.0`) served at `/v1/version`.

## 26. Developer Experience — `src/dx.ts`

- **Interactive onboarding**: `planOnboarding()` — detect → recommend →
  generate, with every step's writes listed. Pure planning (no hidden
  file writes); `agentshield init [--dry-run] [--debug] [--template X]`
  applies it.
- **Automatic project detection**: `detectProject()` — git, GitHub
  Actions/GitLab CI, stack markers (`package.json`, `pyproject.toml`,
  `go.mod`, `Cargo.toml`, Docker), and existing agent configs.
- **Configuration templates**: `strict`, `balanced`, `ci`, `audit-only`
  (v2 `.agentshield.json` shapes), with stack/CI-aware recommendation.
- **Human-readable reports**: `formatHumanReport()` — severity counts,
  per-finding detail + concrete remedy.
- **Actionable errors**: `ActionableError` always carries cause + next
  step (visible in its `toString()`).
- **Dry-run / debug modes**: dry-run lists would-be writes and writes
  nothing (also in `agentshield migrate --dry-run`); debug adds a trace
  step to onboarding/diagnostics output.
- **Integration diagnostics**: `runDiagnostics()` — project detection,
  agent detection, per-integration health, config validity/migration
  state, SDK compatibility; overall healthy/degraded/failing.
  CLI: `agentshield diagnostics`.
- **Migration utilities**: `migrateConfig()` upgrades v1 → v2
  (flat `mode`/`strict`/`redact`/`retentionDays`/`allowlist` → nested
  `enforcement`/`audit`), is idempotent, and **reports dropped keys**
  instead of silently discarding them. CLI: `agentshield migrate`.

## 27. GitHub & CI/CD Security — `src/cicd.ts`

One pipeline engine (`CicdPipeline`), two CI dialects — the generated
workflows call the same CLI commands, so local and CI cannot drift:

- **Policy validation pipeline**: scoped-policy conflict detection
  (Phase 5) fails the build on contradictory policies.
- **Dependency security checks**: Phase 4 `DependencySecurityScanner`
  over the injected manifest, thresholded by `--fail-on`.
- **Agent configuration checks**: all detected integrations
  (Feature 24) at the same threshold, adapter notes included.
- **Secret-diff gate**: injected seam — the CLI wires the existing
  `CiGateRunner` git-diff scan (SARIF-emitting).
- **Security regression gates**: the Phase 1 scenario suite runs as a
  pipeline stage (skippable explicitly, reported as `skipped`).
- **CI/CD audit reports**: `buildAuditReport()` → Markdown + JSON with
  per-stage status, findings, and timings.
- **GitHub Actions** (`generateGitHubActionsWorkflow`): PR + push
  triggers, `agentshield ci run` + secret gate with SARIF upload to
  Code Scanning — complementing the existing composite Action
  (`action.yml`) and `pr-gate.yml`.
- **GitLab CI** (`generateGitLabCiWorkflow`): MR + main triggers, SAST
  artifact reporting from the same SARIF.
- Pre-commit already shipped (`.pre-commit-hooks.yaml`); the pipeline
  stages are the same checks, so pre-commit, local `ci run`, GitHub,
  and GitLab all give one verdict.

Covered by `tests/phase6-dx-ecosystem.test.ts` (19 tests).
Full suite: 400/400. Python SDK: 9/9.
