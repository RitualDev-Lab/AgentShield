# AgentShield

**Stop Claude Code, Cursor, Windsurf, and autonomous coding agents from leaking `.env` secrets, SSH keys, or running destructive shell commands.**

[![CI](https://img.shields.io/github/actions/workflow/status/RitualDev-Lab/AgentShield/test.yml?branch=main&style=flat-square&label=CI)](https://github.com/RitualDev-Lab/AgentShield/actions/workflows/test.yml)
[![npm](https://img.shields.io/npm/v/@ritualdev-lab/agentshield?style=flat-square&color=cb3837)](https://www.npmjs.com/package/@ritualdev-lab/agentshield)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square)](LICENSE)
[![Node](https://img.shields.io/badge/Node-%3E%3D20-emerald.svg?style=flat-square)](https://nodejs.org)

Zero runtime dependencies. Local-first with no built-in outbound telemetry by default. Sub-20 µs P99 redaction measured in the local 10,000-call harness (`npm run benchmark`); see [`THREAT_MODEL.md`](THREAT_MODEL.md) for exact isolation bounds.

### Try it in 10 seconds (no install, no account)

```bash
# 1. Zero-install CLI (npx -y)
npx -y @ritualdev-lab/agentshield demo
npx -y @ritualdev-lab/agentshield scan .
npx -y @ritualdev-lab/agentshield report --markdown

# 2. Global CLI install (npm install -g)
npm install -g @ritualdev-lab/agentshield
agentshield doctor

# 3. Library / SDK import (Node.js / TypeScript)
npm install @ritualdev-lab/agentshield
# import { AgentShieldEngine } from "@ritualdev-lab/agentshield";
```

<p align="center">
  <img src="assets/demo.gif" alt="AgentShield Live Terminal & Cursor Demo" width="820" />
</p>

> Recorded directly from `npx @ritualdev-lab/agentshield demo` (see [`assets/demo.tape`](assets/demo.tape)): simulated Cursor `.env` exfiltration blocked, Stripe `sk_live_` secret redacted live, and technical secret-control assessment printed (`agentshield compliance`). Run `npm run benchmark` locally to measure redaction throughput on your machine.

### Hard Enforcement: Deny Wall, Fake-Token Proxy & Blocked ROI (`stats`)

Don't just warn after a scan — physically block AI tools from stealing secrets, exfiltrating files, or burning API credits in runaway loops:

```bash
# 1. Install Hard Deny Wall (.gitignore, .claudeignore, .cursorignore + PreToolUse hooks)
npx -y @ritualdev-lab/agentshield protect

# 2. Store real API keys encrypted locally & launch AI with shld_proxy_... fake tokens
npx -y @ritualdev-lab/agentshield vault set STRIPE_SECRET_KEY "$STRIPE_SECRET_KEY" --domains api.stripe.com
npx -y @ritualdev-lab/agentshield proxy-run -- your-agent-command

# 3. View real Blocked & Saved ROI (plus optional cloud sync to ritualdev.in/cloud)
npx -y @ritualdev-lab/agentshield stats [--sync]
```

### Hard Benchmarks: Before vs After

| Adversarial / Runtime Scenario | Unprotected Coding Agent | With `AgentShield` | Security Impact |
| :--- | :---: | :---: | :---: |
| **`cat .env` / `cat .e""nv` / `/proc/self/environ`** | Leaks raw secrets to prompt | **Blocked (`[AgentShield] BLOCKED`)** | **Blocked before child process spawn** |
| **Split secrets across 1-byte stdio/TCP chunks** | Evades naive line regexes | **Boundary-safe streaming redactor (`0` deps)** | **64 KB PEM window + UTF-8 state machine** |
| **OS execution boundary & egress** | Full host shell & IMDS access | **Seatbelt / `bwrap` / AppContainer profiles + IMDS rules** | **Append-only HMAC ledger (`--require-isolation` fails closed)** |


---

### 🏢 Need Team Rollout or Technical Secret-Control Setup? ($299–$999/team)

Solo developers use AgentShield CLI free under Apache-2.0. If your engineering team runs **Cursor, Claude Code, Copilot, or MCP servers in production** and wants help configuring organization-wide technical controls:

- **Turnkey Team Rollout ($299–$999 one-time + optional $19/seat/mo Team or $49/seat/mo Enterprise license):** Org-wide Cursor/Claude hooks, GitHub PR Secret Gate, Datadog/Splunk SIEM streaming, and technical control evidence mapped to **SOC 2 / HIPAA / PCI-DSS v4.0 / GDPR / EU AI Act** (supporting engineering controls; not an accredited audit certification).
- 👉 [**Book Team Rollout / SOC 2 Audit Setup (`security@ritualdev.in`)**](mailto:security@ritualdev.in?subject=AgentShield%20Team%20Rollout%20%26%20SOC%202%20Audit%20Setup) &nbsp;·&nbsp; [**View Team & Enterprise Plans**](https://ritualdev.in/pricing/#pricing) &nbsp;·&nbsp; [**Team Plan Checkout ($19/seat)**](https://checkout.dodopayments.com/buy/pdt_0NpjONLXnMYR9e2SUlYJt)
- **Enterprise Edition:** the core CLI stays free under Apache-2.0; control plane, SSO/RBAC, fleet policy and Public API are gated by offline-verifiable Ed25519 license keys (`AGENTSHIELD_LICENSE_KEY`, `agentshield license status`). See [ENTERPRISE.md](ENTERPRISE.md).

---

### Why this exists

Autonomous coding agents have direct access to your shell, filesystem, and git repo. Even well-behaved agents routinely run `cat .env`, `printenv`, `node -e 'console.log(process.env)'`, or commit live test keys into PRs—leaking raw credentials into third-party model APIs and git history.

AgentShield intercepts commands and stdout/stderr **before** credentials leave your machine:

- **Obfuscation-resistant command firewall**: Catches `cat .e""nv`, `cat .e?v`, `/proc/self/environ`, `base64`/`xxd`, `tar`/`cp`, and inline `node`/`python` env dumps.
- **Boundary-safe streaming redactor**: Catches secrets split across arbitrary 1-byte TCP/stdio chunks and multiline PEM blocks (0 runtime dependencies, linear-time regex + Shannon entropy).
- **OS sandbox preflight & profiles**: Generates and verifies macOS Seatbelt (`sandbox-exec`), Linux `bwrap`/Landlock, and Windows AppContainer isolation via `agentshield doctor`.
- **Unified 3-layer stack**: Boot AgentShield + [DBShield](https://github.com/RitualDev-Lab/DBShield) + [SkillPrism](https://github.com/RitualDev-Lab/SkillPrism) from a single declarative [`ritual.policy.yaml`](examples/ritual.policy.yaml) via `agentshield up`.

### Try to break it (Contributors Wanted)

Think you can bypass our `.env` / `/proc/self/environ` blocker or split a secret across stream chunks without triggering redaction?

```bash
npx @ritualdev-lab/agentshield bounty-verify "your-payload-here"
```

If you find a bypass, open an issue with your repro—every confirmed bypass gets a regression test and credit in the repo. Check [`THREAT_MODEL.md`](THREAT_MODEL.md) for exact scope and honest OS isolation limits.

[Quick Start](#-instant-30-second-setup) · [Full Guide](GUIDE.md) · [Threat Model](THREAT_MODEL.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Examples (Claude Code, LangGraph, Aider, OpenHands, E2B/Daytona)](examples/) · [GitHub Action](#-3-cicd-security-gate--github-action)

---

## ⚡ Instant 30-Second Setup

```bash
# 1. Diagnose your OS sandbox (Seatbelt / bwrap / Landlock / AppContainer)
npx @ritualdev-lab/agentshield doctor

# 2. Install a git pre-commit secret leak gate
npx @ritualdev-lab/agentshield hook install

# 3. Generate Claude Code PreToolUse or Cursor hooks
npx @ritualdev-lab/agentshield init-claude
npx @ritualdev-lab/agentshield init-cursor

# 4. Wrap any agent shell command safely
npx @ritualdev-lab/agentshield exec "cat .env"
```

### Copy-Paste MCP Server Config (Claude Desktop, Cursor & Windsurf)

Drop this into `claude_desktop_config.json`, `.cursor/mcp.json`, or `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "agentshield": {
      "command": "npx",
      "args": ["-y", "@ritualdev-lab/agentshield", "mcp"]
    }
  }
}
```

---

## 🚀 Key Defense Layers

### 🛡️ 1. Autonomous Agent Shell Sandbox & OS Isolation Boundary
Intercept and sandbox agent terminal execution. If an agent tries to read `.env`, dump shell variables (`printenv`), or send keys to outbound endpoints, AgentShield blocks it on the fly:

```bash
npx @ritualdev-lab/agentshield exec "cat .env"
# 🚨 [AgentShield Sandbox Block] Blocked attempt to read raw .env or private credential file.
# Protected credentials from entering agent LLM context window!
```

#### OS Isolation Mechanics & Defense-in-Depth Boundary
> [!IMPORTANT]
> **Defense-in-Depth vs OS Security Boundary**:
> Userland command inspection (AST parsing and regex heuristics) is **defense-in-depth** designed to prevent accidental exfiltration and common script bypasses. It is **not** an OS kernel security boundary. Arbitrary compiled binaries or direct kernel syscalls require true OS-level containerization.

| Platform | Primary Isolation Mechanism | Security Boundary Level | Scope & Limitations |
| :--- | :--- | :---: | :--- |
| **macOS** | `macos_sandbox_exec` | **Kernel-Enforced** | System call mediation via Apple Seatbelt; restricts file read/write and networking outside workspace. |
| **Linux** | `linux_landlock` / `bwrap` | **Defense-in-Depth** *(unless containerized)* | Generates Landlock LSM & bubblewrap profiles. Without a container runtime, Node child processes inherit caller privileges. |
| **Windows** | `windows_appcontainer` | **Defense-in-Depth** | Generates AppContainer / Low-Integrity profile templates. Win32 child processes run with normal caller token integrity. |
| **Fallback** | `process_level_firewall` | **Defense-in-Depth** | AST pattern firewall and real-time streaming redaction. |

#### Strict Isolation Enforcement (`--require-isolation`)
By default, requesting kernel sandboxing on non-macOS hosts logs an isolation warning and runs under the defense-in-depth AST firewall. To **fail-closed** and refuse execution whenever OS-level kernel isolation cannot be guaranteed:

```bash
# Refuse execution if the host cannot enforce true OS kernel isolation
npx @ritualdev-lab/agentshield exec "npm test" --require-isolation
# 🛑 [AgentShield Isolation Refusal] Execution refused: requireIsolation is enabled, but OS-level kernel isolation is unavailable on host (win32). Refusing to silently downgrade to process-level firewall.
```

In the TypeScript SDK:
```typescript
const result = await interceptor.execute(command, {
  enableKernelSandbox: true,
  requireIsolation: true, // Fails closed instead of silently downgrading
});
```

### 🚦 2. Git Pre-Commit Leak Shield
Catch leaked credentials before they enter git history. Audits staged diffs automatically:

```bash
# Install once in your repo (native git hook)
npx @ritualdev-lab/agentshield hook git-install

# Or manually audit staged files
npx @ritualdev-lab/agentshield hook check
```

Or using the standard [pre-commit](https://pre-commit.com/) framework (`.pre-commit-config.yaml`):

```yaml
repos:
  - repo: https://github.com/RitualDev-Lab/AgentShield
    rev: v0.1.1
    hooks:
      - id: agentshield
      - id: agentshield-audit
```

### 🐙 3. CI/CD Security Gate & GitHub Action
Block pull requests that introduce exposed credentials into your codebase:

```yaml
name: AgentShield Security Gate
on: [pull_request, push]

jobs:
  secret-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: RitualDev-Lab/AgentShield@v1
        with:
          fail_on_leak: "true"
```

Or run via CLI in any CI container:
```bash
npx @ritualdev-lab/agentshield ci --base origin/main --report security-report.md
```

### 📋 4. Scope-Honest Secret-Control Assessment
Assess files and workspace streams against technical secret-handling controls in standard frameworks (SOC 2, PCI-DSS, HIPAA, ISO 27001):

```bash
npx @ritualdev-lab/agentshield compliance .env
```
```text
📋 [SECRET-CONTROL ASSESSMENT] Status: NO_FINDINGS_IN_ASSESSED_CONTROLS (Assessed Controls Score: 100%)
ℹ️  Scope: Technical secret detection, real-time streaming token redaction, and CLI command firewall.
⚠️  Disclaimer: Notice: This report reflects only the results of automated secret detection across assessed technical controls ('NO_FINDINGS_IN_ASSESSED_CONTROLS'). It does NOT establish overall organizational SOC 2, HIPAA, PCI-DSS, or ISO 27001 compliance. Overall compliance requires an accredited third-party audit firm, administrative governance, physical safeguards, and operational policies.

  Assessed Controls:
    ✅ [SOC2] CC6.1: Logical Access Controls & Credential Integrity
    ✅ [SOC2] CC6.6: Boundary Protection & Unauthorized Egress Controls
    ✅ [PCI_DSS] Req-3.4: Protection of Authentication & Payment Gateway Secrets
    ✅ [PCI_DSS] Req-8.3: Strong Authentication Credential Management
    ✅ [HIPAA] §164.312(a)(1): Technical Safeguards - Access Control & Authentication
    ✅ [ISO27001] A.8.28: Secure Coding & Secret Management
    ✅ [ISO27001] A.8.24: Use of Cryptography & Key Protection

  Broader Controls (Not Assessed by Secret Scanning):
    ⏸️  [SOC2] CC1.1: Integrity & Ethical Values (Governance) (NOT ASSESSED)
    ⏸️  [SOC2] CC5.2: Risk Assessment & Vendor Management (NOT ASSESSED)
    ⏸️  [PCI_DSS] Req-9.1: Physical Access Restrictions (NOT ASSESSED)
    ⏸️  [HIPAA] §164.308(a)(1): Administrative Safeguards (NOT ASSESSED)
    ⏸️  [ISO27001] A.5.1: Policies for Information Security (NOT ASSESSED)
```

### 🔐 5. Zero-Trust In-Memory Surrogate Injection
Instead of cleartext `.env` keys, AgentShield provides deterministic, collision-resistant surrogate tokens (`[AGENT_SHIELD:ID:hexHash]`). Agents can safely manipulate configurations and inspect outputs without ever seeing the plaintext secret in prompt history, rehydrating values locally when required.


---

---

## 🤖 AI Agent Ecosystem Integrations

AgentShield provides 1-command generators for leading AI coding agent environments:

### Claude Code (`PreToolUse` Hook)
Automatically intercept agent terminal executions before commands touch your environment:
```bash
npx @ritualdev-lab/agentshield init-claude
```
Generates `.claude/settings.json` configured with:
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Terminal",
        "command": "npx @ritualdev-lab/agentshield exec --claude-hook"
      }
    ]
  }
}
```
*Note: Claude Code delivers tool call payloads via stdin JSON. AgentShield inspects the payload in real-time and cleanly returns exit code `2` to halt unauthorized commands before execution.*

### Cursor & Windsurf Rules
```bash
npx @ritualdev-lab/agentshield init-cursor
```
Generates `.cursor/rules.json` with sensitive path boundaries (`.env*`, `*.pem`, `id_rsa*`) and pre-execution command sandboxing.

### Antigravity & Copilot
Plug [`SKILL.md`](SKILL.md) into workspace agent instructions to enforce pre-egress secret redaction rules natively.

---

## ⚡ Comparative Benchmark: AgentShield vs Traditional Scanners

Traditional scanners (`gitleaks`, `trufflehog`) were designed for **post-facto static git repository scanning** (scanning files and commit histories at rest). 

**AgentShield** is designed specifically for **Autonomous Agent Runtime Protection** — intercepting shell commands, scrubbing streaming stdio chunk-by-chunk in sub-milliseconds, and sanitizing LLM prompt inputs before transmission.

| Feature / Metric | AgentShield | GitLeaks | TruffleHog |
| :--- | :---: | :---: | :---: |
| **Primary Domain** | **Agent Runtime & Stdio Interception** | Git History Scanner | Git & Filesystem Scanner |
| **Average Scan Latency** | **< 0.04 ms / scan** | ~ 2 - 5 ms | ~ 10 - 50 ms |
| **Throughput** | **28,000+ operations/sec** | ~ 5,000 ops/sec | ~ 1,200 ops/sec |
| **Streaming Stdio Interception** | ✅ **Native (`createRedactingStream`)** | ❌ (Disk / Git diff only) | ❌ (Disk / Git diff only) |
| **Agent AST Command Sandbox** | ✅ **Native (`exec` / `run`)** | ❌ None | ❌ None |
| **Deterministic Vault Rehydration** | ✅ **Native (`[AGENT_SHIELD:...]`)** | ❌ None | ❌ None |
| **MCP Protocol Filter (JSON-RPC)** | ✅ **Native (`mcp-proxy`)** | ❌ None | ❌ None |
| **Zero Runtime Dependencies** | ✅ **0 deps (Pure Node.js)** | Go binary | Go binary / Python |
| **Git Pre-Commit & CI Gates** | ✅ Built-in | ✅ Built-in | ✅ Built-in |

---

## 🔍 Built-in Secret Detections

AgentShield combines high-performance regular expressions with **Shannon Entropy** to catch both structured keys and arbitrary high-entropy passwords:

- 🤖 **AI Providers**: OpenAI (`sk-proj-*`), Anthropic Claude (`sk-ant-*`), Google Gemini (`AIzaSy*`), Hugging Face (`hf_*`)
- ☁️ **Cloud Infrastructure**: AWS Access Key ID (`AKIA*`), AWS Secret Access Keys
- 💳 **Payments & SaaS**: Stripe Live (`sk_live_*`), Slack Incoming Webhooks
- 🐙 **Version Control**: GitHub Personal Access Tokens (`ghp_*`, `github_pat_*`)
- 🔐 **Cryptography**: PEM / OpenSSH private key blocks, JSON Web Tokens (JWT)
- 📊 **Mathematical Entropy**: High-entropy password detection with false-positive filtering

---

## 🌐 Multi-Language Ecosystem Support (Python, Go, Rust, Agnostic)

AgentShield provides first-class, idiomatic SDKs across multiple languages:

| Language / Platform | Package / Location | Supported Runtimes & Frameworks | Integration Pattern |
| :--- | :--- | :--- | :--- |
| **Node.js / TypeScript** | `@ritualdev-lab/agentshield` | Node 20+, Cursor, Claude Code, MCP | In-process native TypeScript |
| **Python** | `agentshield` (`sdks/python`) | Python 3.9+, LangChain, LangGraph, CrewAI, AutoGen | In-process standalone + Sidecar |
| **Go** | `sdks/go` | Go 1.21+, `net/http` middleware, Gin, Chi | JSON-RPC 2.0 Stdio Sidecar |
| **Rust** | `sdks/rust` | Rust 2021 edition | JSON-RPC 2.0 Stdio Sidecar |
| **Any Language / Shell** | `agentshield sidecar` | Ruby, Elixir, PHP, C++, Bash | Stdio Line-Delimited JSON-RPC 2.0 |

### 🐍 Python SDK (`sdks/python`)

Works in pure-Python without requiring Node.js, with built-in LangChain/LangGraph callbacks:

```python
from agentshield import AgentShieldEngine, AgentShieldCallbackHandler
from langchain_openai import ChatOpenAI

shield = AgentShieldEngine()
redacted = shield.scan_and_redact("Query database with sk-proj-placeholder-token")
print(redacted["sanitizedText"])
# "Query database with [AGENT_SHIELD:AI:7b3a4f1c]"

# Attach to LangChain to protect prompt inputs automatically:
llm = ChatOpenAI(callbacks=[AgentShieldCallbackHandler()])
```

### 🦫 Go SDK (`sdks/go`)

```go
import "github.com/RitualDev-Lab/agentshield/sdks/go"

client, _ := agentshield.NewClient(ctx)
defer client.Close()

res, _ := client.ScanAndRedact(ctx, "Stripe secret sk_live_placeholder_token")
fmt.Println(res.SanitizedText)
```

### 🦀 Rust SDK (`sdks/rust`)

```rust
use agentshield::AgentShieldClient;

let client = AgentShieldClient::new()?;
let res = client.scan_and_redact("My token is ghp_placeholder_token")?;
println!("Sanitized: {}", res.sanitized_text);
```

### ⚡ Language-Agnostic Stdio Sidecar Daemon
Any language can interact with AgentShield via line-delimited JSON-RPC 2.0:
```bash
npx @ritualdev-lab/agentshield sidecar
```
```json
{"jsonrpc": "2.0", "id": 1, "method": "shield.scanAndRedact", "params": {"text": "My API key is sk-proj-placeholder"}}
```
Response:
```json
{"jsonrpc":"2.0","id":1,"result":{"hasSecrets":true,"sanitizedText":"My API key is [AGENT_SHIELD:AI:...]","findings":[...]}}
```

---

## 🧩 Programmatic TypeScript SDK

Integrate AgentShield directly into your AI workflows, proxy servers, or custom agent frameworks:

```typescript
import { AgentShieldEngine, AgentCommandSandbox, AgentStdioInterceptor } from "@ritualdev-lab/agentshield";

const shield = new AgentShieldEngine();

// Scan and redact unmasked credentials from LLM prompt inputs
const rawPrompt = `Run tests with OPENAI_API_KEY=${mySecretToken}`;
const result = shield.scanAndRedact(rawPrompt);

console.log(result.hasSecrets); // true
console.log(result.sanitizedText);
// "Run tests with OPENAI_API_KEY=[AGENT_SHIELD:OPENAI_API_KEY:c2stcH]"

// Deterministically rehydrate when receiving LLM response back locally
const original = shield.rehydrate(result.sanitizedText);
```

---

- **Live Documentation**: [https://ritualdev.in/pricing/](https://ritualdev.in/pricing/)
- **Security Policy & Hall of Fame**: Read [SECURITY.md](SECURITY.md) for Coordinated Vulnerability Disclosure (GitHub Advisories / `developer@ritualdev.in`), Safe Harbor, and Hall of Fame recognition.
- **Open Governance Charter**: Read our [GOVERNANCE.md](GOVERNANCE.md) for project stewardship.
- **Grant Applications**: Review our [GRANTS.md](GRANTS.md) dossier for NLnet, OpenSSF & Mozilla.
- **Contributing**: Check out [CONTRIBUTING.md](CONTRIBUTING.md) to add new secret patterns.

---

## ❓ Frequently Asked Questions (FAQ)

### What is AgentShield?
**AgentShield** (`@ritualdev-lab/agentshield`) is a zero-dependency runtime firewall, OS kernel sandbox (`Seatbelt`, `Bubblewrap`, `Landlock`, Windows `AppContainer`), and MCP proxy that intercepts secrets, PII, and dangerous shell commands before coding agents transmit or execute them.

### How do I stop an MCP server from leaking `.env` secrets?
Wrap any MCP server command with `npx @ritualdev-lab/agentshield mcp-proxy -- <server-cmd>` or enable the Claude Code `PreToolUse` hook (`npx @ritualdev-lab/agentshield init`). AgentShield blocks direct `.env`, `~/.ssh`, and `printenv` reads while masking structured API keys and high-entropy tokens in `<20 µs` P99 before JSON-RPC payloads reach the LLM context.

### How does AgentShield differ from GitLeaks or TruffleHog?
GitLeaks and TruffleHog scan commits and files on disk after a write has already occurred. AgentShield sits inline at runtime across streaming stdio, shell commands, and MCP tool calls (`28,000+ ops/sec`), stopping credential exfiltration before secrets leave the local workstation.

### Does AgentShield require cloud API keys or telemetry?
No. AgentShield defaults to local execution (`stdio`/in-process) with zero external telemetry and no outbound network calls in the default configuration.

---

## 👥 Team & Contributors

AgentShield is initiated and maintained by the team at [RitualDev Lab](https://github.com/RitualDev-Lab) and protected by the global AI security research community.

### 🛡️ Core Team & Direct Access Admins

<table align="center">
  <tr>
    <td align="center" width="180">
      <a href="https://github.com/divyanshujethi">
        <img src="https://github.com/divyanshujethi.png" width="80" style="border-radius: 50%;" alt="Divyanshu Jethi"/><br />
        <sub><b>Divyanshu Jethi</b></sub>
      </a><br />
      <sub>🚀 Founder &amp; Lead</sub><br />
      <sub>🔑 <b>Direct Access Admin</b></sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/Sakshisharma1616">
        <img src="https://github.com/Sakshisharma1616.png" width="80" style="border-radius: 50%;" alt="Sakshi Sharma"/><br />
        <sub><b>Sakshi Sharma</b></sub>
      </a><br />
      <sub>🎨 Core Maintainer &amp; Product</sub><br />
      <sub>🔑 <b>Direct Access Admin</b></sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/Ritual-Dev-Git">
        <img src="https://github.com/Ritual-Dev-Git.png" width="80" style="border-radius: 50%;" alt="RitualDev"/><br />
        <sub><b>RitualDev</b></sub>
      </a><br />
      <sub>⚙️ Core Maintainer &amp; Infra</sub><br />
      <sub>🔑 <b>Direct Access Admin</b></sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/Divyanshu-hub-dotcom">
        <img src="https://github.com/Divyanshu-hub-dotcom.png" width="80" style="border-radius: 50%;" alt="Divyanshu-hub-dotcom"/><br />
        <sub><b>Divyanshu-hub-dotcom</b></sub>
      </a><br />
      <sub>🛠️ Core Member</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/ayushxx01">
        <img src="https://github.com/ayushxx01.png" width="80" style="border-radius: 50%;" alt="Ayush"/><br />
        <sub><b>Ayush</b></sub>
      </a><br />
      <sub>🛡️ Core Maintainer &amp; Triage</sub>
    </td>
  </tr>
</table>

---

## 💖 Sponsor & Support via Dodo Payments

AgentShield is open-source under the Apache-2.0 License. Your sponsorship directly funds multi-platform OS sandbox testing rigs (Linux Landlock, macOS Seatbelt, Windows AppContainer), automated security regression suites, and cloud runner hours.

<div align="center">

[![Sponsor on Dodo Payments](https://img.shields.io/badge/Sponsor_via_Dodo-Payments-8b5cf6?style=for-the-badge&logo=shield&logoColor=white)](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva)
[![Interactive Donation Portal](https://img.shields.io/badge/Donation_Portal-Cards%20%7C%20UPI%20%7C%20Apple%20Pay-ff5964?style=for-the-badge&logo=heart&logoColor=white)](https://ritualdev.in/donate)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)

<br/>

[**⚡ 1-Click Dodo Payments Checkout**](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva) &nbsp;•&nbsp; [**🎁 Interactive Donation Form (USD & INR UPI)**](https://ritualdev.in/donate) &nbsp;•&nbsp; [**❤️ GitHub Sponsors**](https://github.com/sponsors/RitualDev-Lab)

<sub>🔒 *Zero physical shipping required. Powered by Dodo Payments (Merchant of Record) with instant tax invoice and global payment methods (Cards, UPI, Apple Pay).*</sub>

</div>

### 🌟 Community Contributors & Security Researchers

**Special thanks to every contributor who has helped build, secure, and ship AgentShield:**

<table align="center">
  <tr>
    <td align="center" width="180">
      <a href="https://github.com/divyanshujethi">
        <img src="https://github.com/divyanshujethi.png" width="70" style="border-radius: 50%;" alt="Divyanshu Jethi"/><br />
        <sub><b>divyanshujethi</b></sub>
      </a><br />
      <sub>🚀 Founder & Lead — core engine, kernel primitives, daemon, MCP server, releases & governance (191 commits, PRs #23–#122)</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/Sakshisharma1616">
        <img src="https://github.com/Sakshisharma1616.png" width="70" style="border-radius: 50%;" alt="Sakshi Sharma"/><br />
        <sub><b>Sakshisharma1616</b></sub>
      </a><br />
      <sub>🛡️ Core Maintainer — Phases 1–10 roadmap, Scorecard CI fix (PRs #123–#134)</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/Ritual-Dev-Git">
        <img src="https://github.com/Ritual-Dev-Git.png" width="70" style="border-radius: 50%;" alt="RitualDev"/><br />
        <sub><b>Ritual-Dev-Git</b></sub>
      </a><br />
      <sub>⚙️ Core Maintainer & Infra — Python/Rust/Go SDKs, CI & Dependabot (PRs #86, #90–#93)</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/flaviomartil">
        <img src="https://github.com/flaviomartil.png" width="70" style="border-radius: 50%;" alt="Flávio Martil"/><br />
        <sub><b>flaviomartil</b></sub>
      </a><br />
      <sub>🔐 First-time contributor — Cloudflare/Vercel/Supabase detectors (PR #135), sandbox credential-store read tests (PR #136), Aider/OpenHands examples (PR #137)</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="180">
      <a href="https://github.com/ciperx">
        <img src="https://github.com/ciperx.png" width="70" style="border-radius: 50%;" alt="Andy Setiawan (ciperx)"/><br />
        <sub><b>ciperx</b></sub>
      </a><br />
      <sub>📜 OWASP LLM02 / MITRE ATLAS mapping & AEO docs (PR #8)</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/adamshatzkamer">
        <img src="https://github.com/adamshatzkamer.png" width="70" style="border-radius: 50%;" alt="adamshatzkamer"/><br />
        <sub><b>adamshatzkamer</b></sub>
      </a><br />
      <sub>🎨 OG banner artwork — 1200×630 raster banner (PR #7)</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/Voyagerroc-Lab">
        <img src="https://github.com/Voyagerroc-Lab.png" width="70" style="border-radius: 50%;" alt="Voyagerroc-Lab"/><br />
        <sub><b>Voyagerroc-Lab</b></sub>
      </a><br />
      <sub>🔒 Security & Rules Contributor</sub>
    </td>
    <td align="center" width="180">
      <a href="https://github.com/apps/dependabot">
        <img src="https://github.com/dependabot.png" width="70" style="border-radius: 50%;" alt="Dependabot"/><br />
        <sub><b>dependabot[bot]</b></sub>
      </a><br />
      <sub>🤖 Automated dependency & CI action updates (35 commits)</sub>
    </td>
  </tr>
</table>

<p align="center">
  <a href="https://github.com/RitualDev-Lab/AgentShield/graphs/contributors">
    <img src="https://contrib.rocks/image?repo=RitualDev-Lab/AgentShield" alt="AgentShield Contributors" />
  </a>
</p>

<p align="center">
  🙏 <b>Special thanks</b> to every contributor above — and to everyone who has opened an issue, reported a bypass, reviewed a PR, or spread the word. Huge thanks to all our open-source <a href="https://github.com/RitualDev-Lab/AgentShield/graphs/contributors">Contributors</a>!
</p>

<div align="center">
  <sub>Maintained with 💜 by <a href="https://github.com/RitualDev-Lab">RitualDev Lab</a> • Licensed under Apache 2.0</sub>
</div>

---

## 🛡️ Threat Boundaries, Platform Scope & Registry Parity

- **What Is Inspected & Retained**: AgentShield inspects pre-flight shell commands, stdio byte streams, and payloads passed to `scanAndRedact()`/`rehydrate()` locally in memory. Surrogate token maps remain volatile in memory until `clear()`. Audit ledger entries mask recognized secrets before writing locally or to optional user-configured OTLP/SIEM/S3-WORM/KMS endpoints.
- **Out-of-Scope**: Compromised host OS kernels, arbitrary compiled binaries executing raw network syscalls without kernel/container confinement (pass `--require-isolation` or run inside Docker/Firecracker to fail closed), and organizational compliance certification. See [`THREAT_MODEL.md`](THREAT_MODEL.md) and [`SECURITY.md`](SECURITY.md).
- **Install Modes & Supported Runtimes**:
  - One-shot CLI / MCP (`Node.js >= 20.0.0`): `npx @ritualdev-lab/agentshield <command>`
  - Global CLI (`agentshield` / `ashield` / `agentshield-mcp`): `npm install -g @ritualdev-lab/agentshield`
  - Node.js / TS Library (`Apache-2.0`): `npm install @ritualdev-lab/agentshield`
  - Python SDK (`MIT`, Python `>= 3.9`, `sdks/python/`): `pip install agentshield-defense`
- **OS Isolation Differences**: macOS uses `sandbox-exec` profiles, Linux uses `bwrap`/Landlock namespaces, and Windows enforces pre-flight command policies plus AppContainer profile helpers (`agentshield doctor` reports active OS backend capabilities).

---

## 🛡️ Community & Governance
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Threat Model & Boundaries](THREAT_MODEL.md)
- [Changelog](CHANGELOG.md)
- [Accessibility Statement](ACCESSIBILITY.md)
- [License](LICENSE)
