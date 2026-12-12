# OpenHands + AgentShield Starter Example

Minimal [OpenHands](https://docs.openhands.dev) sandbox configuration that installs AgentShield inside the runtime and boots the unified 3-layer defense stack from `ritual.policy.yaml`.

## Files

- `config.toml` - OpenHands Docker sandbox config with AgentShield installed and strict air-gapped environment defaults.
- `.agentshield.json` - Strict, air-gapped zero-leak policy for the local AgentShield CLI.
- `ritual.policy.yaml` - Unified AgentShield + DBShield + SkillPrism policy shared with the other examples.

## Quick Start

Run the example from this directory:

```bash
cd examples/openhands-starter

# 1. Validate the unified policy without starting any services
npx @ritualdev-lab/agentshield up --dry-run --config ritual.policy.yaml

# 2. Start OpenHands with the hardened sandbox config
openhands --config-file config.toml
```

Inside the sandbox, wrap any command that might touch credentials with AgentShield:

```bash
agentshield exec "git status --short"
```

The `config.toml` disables host networking, keeps the runtime in Docker, and exports `RITUAL_AIR_GAPPED=1` plus strict AgentShield mode so the agent cannot read `.env`, `/proc/self/environ`, or SSH keys without being blocked and logged. Use the unified policy when you want the full sandbox, DB proxy, and MCP guard stack:

```bash
npx @ritualdev-lab/agentshield up --config ritual.policy.yaml
```
