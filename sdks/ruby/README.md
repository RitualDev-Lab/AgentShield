# agentshield-defense (Ruby SDK)

Official Ruby SDK for **[AgentShield](https://github.com/RitualDev-Lab/AgentShield)** — zero-leak secret scanning, surrogate token redaction & in-memory rehydration, and shell command sandboxing for Ruby AI agents and Rails apps.

## Installation

```bash
gem install agentshield-defense
```

Or add to your `Gemfile`:

```ruby
gem "agentshield-defense", "~> 0.3"
```

## Quickstart

```ruby
require "agentshield_defense"

client = AgentShieldDefense::Client.new

# 1. Scan & redact secrets before sending prompts to an LLM
redacted = client.scan_and_redact("OPENAI_API_KEY=#{ENV['OPENAI_API_KEY']}")
puts redacted.sanitized_text
# => OPENAI_API_KEY=[AGENT_SHIELD:AI:...]

# 2. Rehydrate surrogate tokens locally in memory
puts client.rehydrate(redacted.sanitized_text)

# 3. Inspect shell commands before AI tool execution
check = client.inspect_command("cat .env.production")
raise check.reason if check.blocked?
```

## Sidecar JSON-RPC Mode

When `agentshield` (`@ritualdev-lab/agentshield`) is installed on `PATH` (or passed via `sidecar_command:`), `AgentShieldDefense::Client` communicates over stdio JSON-RPC (`shield.scan`, `shield.scanAndRedact`, `shield.rehydrate`, `shield.inspectCommand`) and automatically falls back to the zero-dependency in-process Ruby engine otherwise.
