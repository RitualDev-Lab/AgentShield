# Changelog

All notable changes to **AgentShield** (`@ritualdev-lab/agentshield`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.3] - 2026-12-07

### Security
- **Streaming Forced-Cut Boundary Scan (`src/interceptor.ts`)**: Applied secret boundary scanning to the `maxUnbrokenBuffer` forced-cut path so credentials straddling forced splits are kept whole for redaction.
- **Shell Readers, Full-Path Env Dumpers & Kernel Paths (`src/sandbox.ts`, `src/kernel.ts`, `src/protected-paths.ts`)**: Blocked additional text/file filters (`sort`, `cut`, `tr`, `rev`, `jq`, `uniq`, `split`, etc.), input redirections/dot-sourcing, full-path `/usr/bin/env` and `/usr/bin/printenv` invocations, and hardened `verifyTargetPaths` for `.env`, `.npmrc`, `.netrc`, `id_rsa`, `id_ed25519`, and `id_ecdsa`.
- **MCP Method Inspection & `.env` Redaction (`src/mcp-wrapper.ts`, `src/mcp-proxy.ts`, `src/patterns.ts`)**: Extended protected-path and URI inspection to `resources/read`, `resources/subscribe`, and `prompts/get`, exposed `TransparentMcpWrapper.inspectResponse`, and broadened `.env` credential-assignment redaction.

### Changed
- Aligned `README.md`, `SECURITY.md`, `src/cli.ts`, and `src/github-app.ts` on Safe Harbor & Hall of Fame recognition (no monetary bounties) and updated security contact routing to GitHub Private Vulnerability Reporting and `developer@ritualdev.in`.
- Copy-paste `mcpServers` JSON configuration snippet for Claude Desktop, Cursor, and Windsurf in `README.md`.

## [0.2.2] - 2026-11-24

### Added
- Kernel OS isolation (`Seatbelt`, `Bubblewrap`, `Landlock`, Windows `AppContainer`), `--require-isolation` strict enforcement, ReDoS-safe secret detector, zero-trust in-memory surrogate injection, and SARIF/CI security gate.
- Cross-language runtime defense SDKs for Python (`agentshield-defense`), Go, Rust, and stdio sidecar daemon.
