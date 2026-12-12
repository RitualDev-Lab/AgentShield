# Aider + AgentShield Starter Example

Minimal [Aider](https://aider.chat) integration that routes Aider's automatic lint and test commands through AgentShield and boots the unified 3-layer defense stack from `ritual.policy.yaml`.

## Files

- `.aider.conf.yml` - Aider config that wraps `lint-cmd` and `test-cmd` in `agentshield exec`.
- `.aiderignore` - Credential paths to exclude when you copy this starter into a project root.
- `.agentshield.json` - Strict, air-gapped zero-leak policy for the local AgentShield CLI.
- `ritual.policy.yaml` - Unified AgentShield + DBShield + SkillPrism policy shared with the other examples.

## Quick Start

Run the example from this directory:

```bash
cd examples/aider-starter

# 1. Validate the unified policy without starting any services
npx @ritualdev-lab/agentshield up --dry-run --config ritual.policy.yaml

# 2. Launch Aider with the guarded lint/test commands
aider --config .aider.conf.yml
```

AgentShield intercepts the lint and test commands Aider runs after edits, so a leaked `.env`, `/proc/self/environ` dump, or destructive shell command is blocked before it reaches the host. Aider itself still runs locally; use the unified policy when you want the full sandbox, DB proxy, and MCP guard stack:

```bash
npx @ritualdev-lab/agentshield up --config ritual.policy.yaml
```
