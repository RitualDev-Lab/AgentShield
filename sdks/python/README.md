# 🐍 AgentShield Python SDK

> **Pattern & entropy secret scanner, surrogate token redactor & command sandbox SDK for Python AI agents (`LangChain`, `LangGraph`, `CrewAI`, `AutoGen`).**

[![PyPI version](https://img.shields.io/pypi/v/agentshield-defense.svg?style=flat-square&color=3775A9)](https://pypi.org/project/agentshield-defense/)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg?style=flat-square)](https://www.python.org/downloads/)
[![Typed](https://img.shields.io/badge/Typing-py.typed-blue?style=flat-square)](https://typing.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)

<p align="center">
  <img src="https://raw.githubusercontent.com/RitualDev-Lab/AgentShield/main/assets/demo.gif" alt="AgentShield Secret Redaction & OS Sandbox Demo" width="820" />
</p>

## ⚡ Features

- **Surrogate Secret Redaction & Local Rehydration**: Intercepts recognized AWS, Stripe, GitHub, Slack, and private key patterns plus high-entropy strings before prompts leave your host.
- **Framework Middleware**: Drop-in wrappers for `LangChain`, `LangGraph`, `CrewAI`, `LlamaIndex`, `LiteLLM`, `OpenAI`, `Anthropic`, and `Gemini`.
- **Dual Mode (`Pure Python` / `Sidecar Daemon`)**: Standard-library in-process scanning or JSON-RPC sidecar with OS sandboxing (`py.typed`).

---

## 📦 Installation

```bash
# Project library install:
pip install agentshield-defense
# Or zero-install CLI/sidecar scan via uvx/npx:
npx -y @ritualdev-lab/agentshield scan .
```

- **Supported Python Versions**: Python `>= 3.9` (`py.typed` PEP 561 typed package).
- **Canonical Source, Security & Changelog**: [`RitualDev-Lab/AgentShield` (`sdks/python/`)](https://github.com/RitualDev-Lab/AgentShield/tree/main/sdks/python) · [Security Policy](https://github.com/RitualDev-Lab/AgentShield/blob/main/SECURITY.md) · [Threat Model](https://github.com/RitualDev-Lab/AgentShield/blob/main/THREAT_MODEL.md) · [Changelog](https://github.com/RitualDev-Lab/AgentShield/blob/main/CHANGELOG.md)
- **Sidecar OS Isolation Note**: Standalone in-process mode inspects prompts and command strings in Python (`Linux`, `macOS`, `Windows`); OS-level kernel confinement (`bwrap`/Landlock on Linux, `sandbox-exec` on macOS) requires running the Node.js `agentshield` sidecar CLI (`Node.js >= 20.0.0`).

AgentShield operates in two high-performance modes:
1. **Pure Python In-Process Engine**: Zero external dependencies, pure standard library.
2. **Subprocess Sidecar Engine**: Communicates with the AgentShield Node.js daemon over JSON-RPC 2.0 stdio pipes for sub-millisecond multi-engine scanning and full ecosystem parity.

---

## 🚀 Quick Start

### 1. In-Process Prompt Redaction & Rehydration

```python
from agentshield import AgentShieldEngine

shield = AgentShieldEngine()

# Scan and redact secrets before dispatching to LLM
user_prompt = "Connect to database with sk-proj-placeholder-token-here"
result = shield.scan_and_redact(user_prompt)

print(result["hasSecrets"])      # True
print(result["sanitizedText"])   # "Connect to database with [AGENT_SHIELD:AI:7b3a4f1c]"

# When the LLM responds, rehydrate tokens back locally
llm_reply = "I used [AGENT_SHIELD:AI:7b3a4f1c] to query your database."
original = shield.rehydrate(llm_reply)
print(original)  # Restored with original credential!
```

### 2. Pre-Flight Command Sandbox Firewall

```python
from agentshield import AgentCommandSandbox

sandbox = AgentCommandSandbox()

# Intercept adversarial agent actions
check = sandbox.inspect_command("cat .env")
if check["isBlocked"]:
    print(f"🚨 Blocked: {check['reason']}")
    # 🚨 Blocked: Blocked attempt to read raw .env file
```

### 3. Framework Integrations

#### LangChain & LangGraph
```python
from langchain_openai import ChatOpenAI
from agentshield import AgentShieldCallbackHandler

llm = ChatOpenAI(callbacks=[AgentShieldCallbackHandler()])
# Prompts are automatically scrubbed before dispatch to OpenAI!
```

#### LlamaIndex
```python
from agentshield import AgentShieldLlamaIndexCallbackHandler

handler = AgentShieldLlamaIndexCallbackHandler()
# Intercepts query pipelines, retrieved context nodes, and tool calls
```

#### LiteLLM
```python
import litellm
from agentshield import AgentShieldLiteLLMHandler

handler = AgentShieldLiteLLMHandler()
litellm.input_callback = [handler.pre_call_hook]
litellm.output_callback = [handler.post_call_hook]
```

#### CrewAI
```python
from crewai import Agent
from agentshield import AgentShieldCrewAIHook

hook = AgentShieldCrewAIHook()
# Sanitizes task descriptions, agent outputs, and blocks malicious sandbox commands
```

#### Direct Interceptors (Gemini, OpenAI, Anthropic)
```python
from agentshield import GeminiInterceptor, OpenAIInterceptor, AnthropicInterceptor

# Google Gemini SDK
gemini_shield = GeminiInterceptor()
safe_contents = gemini_shield.sanitize_contents(["My prompt with sk-proj-123456789..."])

# OpenAI SDK
openai_shield = OpenAIInterceptor()
safe_messages = openai_shield.sanitize_messages([{"role": "user", "content": "..."}])

# Anthropic SDK
claude_shield = AnthropicInterceptor()
safe_claude_msg = claude_shield.sanitize_messages([{"role": "user", "content": "..."}])
```

### 4. Sidecar Daemon Client

```python
from agentshield import AgentShieldClient

with AgentShieldClient() as client:
    res = client.scan_and_redact("My key is sk-proj-placeholder-token")
    print(res["sanitizedText"])
```

---

## ⚙️ Configuration

Enable strict air-gapped local enforcement or configure the Node sidecar daemon via environment variables:

```bash
export AGENTSHIELD_AIR_GAPPED=1
export AGENTSHIELD_STRICT=true
```

## ⚖️ Comparison with Alternatives

| Capability | `agentshield-defense` | Regex-Only Scrubbers | Prompt Guard Models |
| :--- | :---: | :---: | :---: |
| **Deterministic secret surrogate rehydration** | ✅ Round-trip reversible | ❌ Lossy masking | ❌ None |
| **Command sandbox + `.env` file isolation** | ✅ Built-in sidecar | ❌ None | ❌ None |
| **Local latency (no external inference calls)** | ✅ In-process stdlib (`python -B -m unittest`) | ✅ Fast regex | ❌ `200ms+` inference |

---

## 🛡️ Threat Model & Boundaries

- **Inspected Inputs**: Prompt strings, message lists, and shell commands passed to `AgentShieldEngine` / `AgentCommandSandbox` / provider interceptors.
- **Local vs. Egress**: In-process redaction and command checks run locally on the host with zero built-in outbound telemetry; `AgentShieldClient` talks only over local stdio/IPC to the Node sidecar unless your application forwards sanitized prompts to LLM APIs.
- **Retention**: Surrogate mappings live only in the process memory map (`clear()` clears them).
- **Out of Scope**: Out-of-band network sockets or binaries spawned outside `AgentCommandSandbox` / OS sandbox wrappers, compromised host kernels, and organizational SOC 2/HIPAA certification. See [`SECURITY.md`](https://github.com/RitualDev-Lab/AgentShield/blob/main/SECURITY.md) and [`THREAT_MODEL.md`](https://github.com/RitualDev-Lab/AgentShield/blob/main/THREAT_MODEL.md).

## 🛡️ License

MIT © [RitualDev Lab](https://github.com/RitualDev-Lab)
