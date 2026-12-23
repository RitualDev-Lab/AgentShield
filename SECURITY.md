# Security Policy & Vulnerability Disclosure

RitualDev Studio takes the security of autonomous AI infrastructure, secret defense runtimes, and developer tooling with utmost seriousness.

---

## 🛡️ Supported Versions

We actively provide security updates, regression patches, and zero-day mitigations for the following versions:

| Version | Supported | Minimum Engine | SLA Coverage |
| :--- | :---: | :---: | :--- |
| **0.2.x** | ✅ **Active** | Node.js >= 20.0.0 | **Critical & High: < 24 Hours** |
| 0.1.x | ⚠️ End-of-Life | Node.js >= 18.0.0 | Upgrade to v0.2.x recommended |

---

## ⏱️ Target Response Timeline

We target the following response timeline for reported vulnerabilities (best-effort on the open-source repository; contractual SLAs require a separate enterprise agreement):
- **Initial Triage & Acknowledgment**: Target `< 24 Hours`.
- **Vulnerability Reproduction & Severity Assessment**: Target `< 48 Hours`.
- **Security Advisory Drafting & Patch Release**: Target `< 72 Hours` for Critical/High CVEs.

---

## 🚨 Reporting a Vulnerability

Please **DO NOT** create public GitHub issues or discussions for undisclosed security vulnerabilities.

### Option 1: GitHub Private Security Advisory (Preferred)
Submit a report privately via GitHub's Coordinated Vulnerability Disclosure:
👉 **[Report a Security Advisory on GitHub](https://github.com/RitualDev-Lab/AgentShield/security/advisories/new)**

### Option 2: Direct Security Team Dispatch
Email our engineering response team:
- **Email**: [`developer@ritualdev.in`](mailto:developer@ritualdev.in)
- **Subject**: `[SECURITY VULNERABILITY] @ritualdev-lab/agentshield`
- **PGP Encryption**: Available upon request.

Please include:
1. Proof-of-Concept (PoC) code or reproduction script.
2. Attack vector taxonomy (e.g. CWE-77, ReDoS, Sandbox Bypass, Proc Environ Exfiltration).
3. Impact assessment on host environment or client agent runtime.

---

## 🏛️ Safe Harbor Commitment

RitualDev Studio will **never** pursue legal action against security researchers, ethical hackers, or academic teams who:
- Act in good faith to identify vulnerabilities.
- Provide us reasonable time to release a patch before public disclosure.
- Avoid accessing, destroying, or exfiltrating user data or production environments.

Researchers reporting verified vulnerabilities under Safe Harbor are credited on our **[Security Hall of Fame](https://ritualdev.in/trust#hall-of-fame)** (note: this project does not pay monetary bounties).

### Hall of Fame Acknowledgments

| Researcher | Handle | Disclosure | Date Found | Target Commit | Links |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Muhamad Maulana Zuhad Aditya** | `secretsupper` | Reported three bypasses of AgentShield's own protections ([PR #104](https://github.com/RitualDev-Lab/AgentShield/pull/104)) | `2026-12-05` | `afa0995` | [GitHub](https://github.com/maulanadityaa) · [Site](https://maulanadityaa.web.id) |

---

## 🛡️ Threat Model & Boundaries

See [`THREAT_MODEL.md`](./THREAT_MODEL.md) for the architecture diagram, threat personas, and formal invariants. Key boundaries:

- **What Inputs Are Inspected**: Pre-flight shell commands and tool invocations (`AgentCommandSandbox`), file/diff/prompt payloads (`scanAndRedact`), and child stdout/stderr/MCP byte streams (`RedactingStream` with a 64 KB fail-closed PEM buffer).
- **What Stays Local vs. Leaves the Machine**: Pattern matching, entropy analysis, command canonicalization, surrogate token rehydration, and OS sandbox wrappers run locally with no default vendor telemetry. Network egress occurs only when you explicitly configure external OTLP/SIEM/S3-WORM/control-plane/KMS endpoints or proxy an upstream LLM API.
- **What Is Retained**: Volatile in-memory surrogate mapping table (`clear()` purges keys; `rehydrate()` resolves locally) and optional tamper-evident local HMAC transparency ledger entries (secrets masked before logging).
- **Out-of-Scope Threats**: Compromised host OS kernels, arbitrary compiled binaries invoking raw `socket()` syscalls when OS container/sandbox isolation is disabled (`--require-isolation` enforces fail-closed behavior), physical memory/DMA extraction, and organizational/administrative compliance audits.

---

## 📜 Technical Control Mapping & Disclosure Links

`agentshield compliance` evaluates technical secret-handling controls only (`NO_FINDINGS_IN_ASSESSED_CONTROLS` vs. `NOT_ASSESSED` governance/physical controls) and does not constitute third-party SOC 2 Type II, ISO 27001, HIPAA, or DPDP certification:
- **Threat Model**: [`THREAT_MODEL.md`](./THREAT_MODEL.md)
- **Trust Portal**: [https://ritualdev.in/trust](https://ritualdev.in/trust)
- **Interactive Playground**: [https://ritualdev.in/playground](https://ritualdev.in/playground)
