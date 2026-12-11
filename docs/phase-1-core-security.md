# AgentShield Phase 1 — Core Security Foundation

Phase 1 turns AgentShield into a stronger enforcement engine: enforceable
permissions, human approvals, prompt-injection defense, verified OS sandbox
posture, and a reproducible security test suite.

## 1. Permission engine — `src/permissions.ts`

`PermissionEngine` evaluates file, directory, command, and network requests
for an agent against a project policy.

- Filesystem rules: glob patterns with `read` / `write` / `execute` / `delete`
  separation (`src/**` read/write, `.env` deny).
- Command rules: binary or subcommand-prefix matches (`git status` matches
  `git status --short`); `requires-approval` is supported.
- Network rules: host allow/deny lists with wildcard subdomains and ports,
  delegating IP/CIDR checks to `egress-filter.ts`.
- Per-agent profiles with `extends` inheritance; agent rules override project
  rules; unexpired temporary grants override both.
- **Default-deny** unless a rule matches.
- `PermissionEngine.validate(policy)` and `engine.detectConflicts()` catch
  invalid effects, bad ports, dangling inheritance, and same-pattern
  allow/deny conflicts.

```ts
const engine = new PermissionEngine({
  projectId: "my-app",
  defaultEffect: "deny",
  filesystem: [{ pattern: "src/**", effect: "allow", actions: ["read", "write"] }],
  commands: [{ command: "git status", effect: "allow" }],
  network: [{ host: "api.github.com", effect: "allow" }],
  agents: {},
});
engine.evaluate({ agentId: "builder", kind: "filesystem", target: "src/index.ts", fsAction: "write" });
// { effect: "allow", allowed: true, ... }
```

## 2. Approvals — `src/approvals.ts`

`ApprovalManager` creates pending requests for dangerous actions
(command, sensitive file, network, dependency install, DB operation,
deletion), with:

- One-time and time-limited (TTL) grants; one-time grants are consumed on use.
- Approval timeouts — expired/unanswered requests are **fail-closed denied**.
- `gateDecision()` to wrap a permission decision that requires approval.
- Interactive CLI prompting via injected IO (`promptInteractive`) plus a
  desktop-notification hook.
- Full decision history (`history()`).

## 3. Prompt-injection guard — `src/injection-guard.ts`

`InjectionGuard` scans untrusted content (READMEs, GitHub issues/PRs, web
pages, documents, MCP responses, skill instructions, tool calls) with
deterministic rules: instruction override, role hijack, system-prompt
exfiltration, secret-sending instructions, ChatML special tokens, fake
system messages, hidden zero-width/comment tricks, and credential-harvesting
tool calls. Output is a 0–100 risk score plus findings; `shouldBlock` fires
at the threshold (default 70). Secret-like values inside untrusted content
are also flagged via the core redactor.

## 4. OS sandbox verification — `src/sandbox-verify.ts`

`verifyOsSandbox()` probes the real platform:

- Linux: Landlock in the active LSM list → `os-enforced`.
- macOS: generates a restrictive Seatbelt profile (`generateSeatbeltProfile`)
  captured in the report.
- Windows: AppContainer/WFP capability probes.
- Anything unverified → `failClosed: true`; `assertSandboxAllowed()` denies
  execution unless an approved alternative control (permission engine +
  approvals) is supplied. Unknown platforms fail closed.

## 5. Security testing framework — `src/security-regression.ts`

`runSecurityRegressionSuite()` runs 22 deterministic scenarios: malicious
commands, secret exposure, filesystem permissions, network exfiltration,
prompt injection, MCP attacks, sandbox escape, and a benign false-positive
corpus. The report carries detection rate, false-positive rate, per-scenario
timings, and `ciBlocking` for CI gating. Covered by
`tests/phase1-core-security.test.ts` (28 tests).
