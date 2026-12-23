# agentshield-defense — Official Rust SDK for AgentShield

[![Crates.io](https://img.shields.io/crates/v/agentshield-defense.svg)](https://crates.io/crates/agentshield-defense)
[![Docs.rs](https://img.shields.io/docsrs/agentshield-defense)](https://docs.rs/agentshield-defense)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

Official Rust SDK for **[AgentShield](https://github.com/RitualDev-Lab/AgentShield)** ([ritualdev.in/agentshield](https://ritualdev.in/agentshield/)) — **Zero-Leak AI Agent Security, Secret Redaction, Surrogate Token Rehydration & Shell Command Sandboxing**.

Keep API keys, cloud credentials, JWTs, and `.env` secrets out of LLM context windows while allowing Rust-based AI coding agents, MCP servers, and tool runners to execute safely.

---

## Key Capabilities

| Method | Purpose |
|---|---|
| `AgentShieldClient::new()` | Launches the AgentShield sidecar over stdio JSON-RPC (`npx @ritualdev-lab/agentshield sidecar`). |
| `client.scan(text)` | Scans prompts, files, tool outputs, or logs for exposed credentials and returns structured `ScanResult` (`has_secrets`, `findings`). |
| `client.scan_and_redact(text)` | Replaces sensitive secrets with deterministic surrogate tokens (`[AGENT_SHIELD:...]`) and returns `RedactResult`. |
| `client.rehydrate(text)` | Restores surrogate tokens in-memory locally inside trusted host processes before downstream API execution. |
| `client.inspect_command(cmd)` | Evaluates shell commands before execution and flags `.env` reads, quote-splitting evasions, obfuscation, or exfiltration vectors (`CommandInspection`). |

---

## Prerequisites

`AgentShieldClient::new()` spawns the local AgentShield JSON-RPC sidecar via `npx @ritualdev-lab/agentshield sidecar`. Ensure Node.js (`>=20`) and `npx` are available on `PATH` (or install `@ritualdev-lab/agentshield` globally for instant offline startup).

---

## Installation

```bash
cargo add agentshield-defense
```

Or add to your `Cargo.toml`:

```toml
[dependencies]
agentshield-defense = "0.2.3"
```

---

## Quickstart

```rust
use agentshield_defense::AgentShieldClient;

fn main() -> Result<(), String> {
    let client = AgentShieldClient::new()?;

    // 1. Scan untrusted prompt or tool output for exposed credentials
    let raw_prompt = "Deploy using key sk-proj-example-secret-token";
    let scan = client.scan(raw_prompt)?;
    if scan.has_secrets {
        println!("Detected {} secret finding(s)", scan.findings.len());
    }

    // 2. Redact secrets into volatile surrogate tokens before sending to an LLM
    let redacted = client.scan_and_redact(raw_prompt)?;
    println!("Safe for LLM: {}", redacted.sanitized_text);

    // 3. Rehydrate surrogate tokens locally inside trusted host execution
    let restored = client.rehydrate(&redacted.sanitized_text)?;
    assert_eq!(restored, raw_prompt);

    // 4. Inspect shell commands before running agent-proposed bash commands
    let inspection = client.inspect_command("cat .env")?;
    if inspection.is_blocked {
        eprintln!(
            "Blocked command ({:?}): {:?}",
            inspection.category, inspection.reason
        );
    }

    Ok(())
}
```

---

## Security & Hardening Architecture

- **Thread-Safe Sidecar Client:** `AgentShieldClient` wraps the child process stdin/stdout handles in `Mutex` locks and automatically terminates the sidecar on `Drop`.
- **Zero-Trust Command Inspection:** Protects against quote-splitting (`cat .e""nv`), glob evasion (`cat .e?v`), environment dumps (`printenv` / `node -p process.env`), and outbound secret exfiltration.
- **Enterprise & Fleet Policies:** Pair with `npx @ritualdev-lab/agentshield protect` (hard PreToolUse deny wall), `proxy-run` (TLS placeholder proxy), and central fleet control via [ritualdev.in/cloud](https://ritualdev.in/cloud).

See [`SECURITY.md`](https://github.com/RitualDev-Lab/AgentShield/blob/main/SECURITY.md), [`THREAT_MODEL.md`](https://github.com/RitualDev-Lab/AgentShield/blob/main/THREAT_MODEL.md), and the [Trust Center](https://ritualdev.in/trust/).

---

## Multi-Language AgentShield Ecosystem

- **CLI, MCP Server & TypeScript SDK (`npm`):** `npx -y @ritualdev-lab/agentshield`
- **Python SDK (`PyPI`):** `pip install agentshield-defense`
- **Docs & Enterprise Fleet Management:** [ritualdev.in/agentshield](https://ritualdev.in/agentshield/) · [github.com/RitualDev-Lab/AgentShield](https://github.com/RitualDev-Lab/AgentShield)

---

## License

MIT © [RitualDev Lab](https://github.com/RitualDev-Lab/AgentShield)
