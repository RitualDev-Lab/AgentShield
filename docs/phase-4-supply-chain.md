# AgentShield Phase 4 — AI Agent Supply Chain Security

Phase 4 protects the external components agents depend on: MCP servers,
agent skills, packages, and the agents' own configurations. All four
scanners are deterministic static analysis (no network calls) with
0–100 risk scoring and blocking verdicts, designed to complement the
runtime enforcement from Phases 1–3.

## 14. MCP security scanner — `src/mcp-scanner.ts`

`McpSecurityScanner` vets MCP servers before agents trust them:

- **Config scanning**: plaintext-HTTP endpoints, unpinned `@latest`
  launches, shell launchers, pipe-to-shell args, protected-path args.
- **Permission analysis**: secret-bearing env passthrough is flagged.
- **Tool inspection**: descriptions are run through the Phase 1 injection
  guard (hidden instructions, exfiltration prompts) and secret-scanned;
  missing input schemas and protected-path arguments are flagged;
  `readOnlyHint` vs. mutating-name mismatches are caught.
- **Capability identification**: shell execution, filesystem read/write,
  network egress, secret access, database, code execution — derived from
  tool names/descriptions and the launch command.
- **Identity verification**: publisher trust list plus
  `sha256(secret|fingerprint)` signature verification
  (`identityFingerprint()` / `verifyServerIdentity()`), fail-closed.
- **Dependency tracking**: `scanAll()` reports per-server dependencies and
  verdict summaries; `formatReport()` renders human-readable reports.

## 15. Agent skills scanner — `src/skill-scanner.ts`

`SkillSecurityScanner` vets skills/instruction packs:

- Frontmatter parsing and **declared vs. implied permission** analysis
  (content implying shell/write/secrets powers that aren't declared is a
  high finding).
- **Malicious instruction detection** via the injection guard, plus
  hidden instructions (HTML comments, zero-width characters), suspicious
  scripts (download-and-exec, eval), embedded secrets, protected-path
  references, and base64 payloads that decode to suspicious content.
- **External URL detection**, with pastebin/tunnel/shortener URLs rated high.
- **Integrity verification**: sha256 content fingerprint must match the
  manifest pin; **publisher verification** via trust list or signature;
  version tracking in reports.

## 16. Dependency security — `src/dependency-security.ts`

`DependencySecurityScanner` secures packages:

- **Vulnerability scanning** against an injected advisory feed with simple
  semver-range matching (`versionInRange`); an absent feed is reported
  honestly as an info finding rather than silently passing.
- **Version verification**: unpinned ranges (`*`, `latest`) flagged.
- **Integrity checks**: missing hashes on pinned packages (low) and weak
  md5 hashes (high) flagged.
- **Lockfile verification**: missing lockfile (high) and lockfile/manifest
  divergence (critical).
- **Install-script detection**: suspicious (download/eval/reverse-shell)
  scripts are critical; any install script is medium.
- **Typosquatting**: Levenshtein distance 1–2 from popular package names.
- **Risk analysis**: per-package risk index drives prioritization.
- **SBOM generation**: CycloneDX-shaped JSON with purls and hashes.

## 17. Agent configuration security — `src/config-security.ts`

`AgentConfigSecurityScanner` audits agent configs (Claude Code, Cursor,
Windsurf, MCP) — complementing `AgentConfigAuditor`'s file discovery with
structured policy evaluation:

- **Unsafe settings**: blanket allows (`Bash(*)`), yolo/auto-approve modes,
  literal secrets in config env, download-exec hook commands, plaintext
  HTTP MCP endpoints, over-broad filesystem grants.
- **Instruction file scanning**: CLAUDE.md / AGENTS.md / .cursorrules are
  scanned for injection, embedded secrets, download-exec instructions, and
  text that tells the agent to skip security controls.
- **Policy enforcement**: declarative `ConfigPolicyRule[]`;
  `enforce()` returns allow/deny against a risk threshold.
- **Drift detection**: per-key fingerprints (`fingerprint()`) vs. a stored
  baseline; drift in sensitive keys (permissions, hooks, env, URLs) is a
  high finding.

Covered by `tests/phase4-supplychain.test.ts` (11 tests).
