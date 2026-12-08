# 🐍 AgentShield Python SDK

> **Zero-leak secret scanner, surrogate token redactor & OS sandbox SDK for Python AI agents (`LangChain`, `LangGraph`, `CrewAI`, `AutoGen`).**

[![PyPI version](https://img.shields.io/pypi/v/agentshield-defense.svg?style=flat-square&color=3775A9)](https://pypi.org/project/agentshield-defense/)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg?style=flat-square)](https://www.python.org/downloads/)
[![Typed](https://img.shields.io/badge/Typing-py.typed-blue?style=flat-square)](https://typing.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)

<p align="center">
  <img src="https://raw.githubusercontent.com/RitualDev-Lab/AgentShield/main/assets/demo.gif" alt="AgentShield Secret Redaction & OS Sandbox Demo" width="820" />
</p>

## ⚡ Features

- **Zero-Leak Secret Redaction & Rehydration**: Intercepts AWS, Stripe, GitHub, Slack, and private keys before prompts leave your host.
- **Framework Middleware**: Drop-in wrappers for `LangChain`, `LangGraph`, `CrewAI`, `LlamaIndex`, `LiteLLM`, `OpenAI`, `Anthropic`, and `Gemini`.
- **Dual Mode (`Pure Python` / `Sidecar Daemon`)**: Standard-library in-process scanning or JSON-RPC sidecar with OS sandboxing (`py.typed`).

---

## 📦 Installation

```bash
pip install agentshield-defense
```

> Canonical standalone Python SDK repository: [`RitualDev-Lab/agentshield-python`](https://github.com/RitualDev-Lab/agentshield-python).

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
| **Offline latency (`0` external calls)** | ✅ `<0.1ms` in-process | ✅ Fast regex | ❌ `200ms+` inference |

---

## 🛡️ License

MIT © [RitualDev Lab](https://github.com/RitualDev-Lab)
