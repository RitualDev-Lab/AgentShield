# AgentShield Enterprise Edition

AgentShield's core (secret scanning/redaction, MCP proxy, sandbox, CLI) is
**free under Apache-2.0, forever** — for solo developers, open source, and
internal use. Enterprise capabilities are packaged as a commercial
**Enterprise Edition** under the AgentShield Commercial License (see
[Commercial License](#commercial-license-terms)).

## What requires a license

| Capability | Free (Apache-2.0) | Team $19/seat/mo | Enterprise $49/seat/mo |
|---|---|---|---|
| `scan` / `redact` / `stream` / `exec` CLI | ✅ | ✅ | ✅ |
| MCP proxy, hooks, CI gate | ✅ | ✅ | ✅ |
| `siem export` / `siem test` forwarding | — | ✅ | ✅ |
| `policy sync` (remote fleet policy) | — | ✅ | ✅ |
| Control plane server (`server`) | — | — | ✅ |
| SSO (SAML/OIDC) + RBAC | — | — | ✅ |
| Fleet dashboard / org management | — | — | ✅ |
| Public REST API with scoped keys | — | — | ✅ |
| Compliance reports & attestation bundles | core ✅ | ✅ | ✅ |

Pricing & checkout: <https://ritualdev.in/pricing/>

## How licensing works

- Licenses are **Ed25519-signed keys** (`ASHIELD-LIC-…`) issued by the
  RitualDev billing service after Dodo Payments checkout. Verification is
  **fully offline** against the public key embedded in
  `src/enterprise-license.ts` — no network call, no JWKS endpoint, works
  air-gapped.
- A key carries signed claims: plan (`team` | `enterprise`), seats, org,
  issue/expiry dates. Tampered or expired keys fail closed.
- Seat example: a Team license for 10 seats covers 10 developer machines.
  Enterprise `seats: 0` means unlimited.

## Activating a license

```bash
# Environment (recommended)
export AGENTSHIELD_LICENSE_KEY="ASHIELD-LIC-…"

# or one-time login (verifies the signature, saves credentials)
npx @ritualdev-lab/agentshield login --license "$AGENTSHIELD_LICENSE_KEY"

# Check status
npx @ritualdev-lab/agentshield license status
```

Library embedding enforces the same gate:

```ts
import { ControlPlaneServer, PublicApi } from "@ritualdev-lab/agentshield";

const server = new ControlPlaneServer({ licenseKey, /* … */ }); // throws if invalid
const api = new PublicApi({ licenseKey });                        // throws if invalid
```

Supplying an invalid key always fails closed. Omitting any key runs an
unlicensed local trial (never permitted when `NODE_ENV=production`).

## Support & terms

- Billing, seat changes, renewal: `security@ritualdev.in`
- Security disclosures: `security@ritualdev.in` (PGP on request)
- Response targets and SLA options: <https://ritualdev.in/trust>

## Commercial License Terms

1. **Grant.** Subject to a valid, unexpired license key issued by RitualDev,
   you may use the Enterprise Edition capabilities listed above for your
   internal business purposes, up to the seat count in your license.
2. **No redistribution.** You may not resell, sublicense, or redistribute the
   Enterprise Edition (or license keys) to third parties, except as part of
   your own products where AgentShield is embedded without modification of
   the license checks.
3. **Core stays Apache-2.0.** Nothing here changes the Apache-2.0 license
   covering the core scanner/redactor/sandbox in this repository. Code
   contributed under Apache-2.0 remains Apache-2.0.
4. **Verification.** The software verifies license signatures locally. You
   agree not to defeat or remove the verification mechanisms.
5. **Warranty.** The Enterprise Edition is provided "as is" without warranty
   of any kind. Support commitments, if any, are as described in your order
   form or <https://ritualdev.in/trust>.
6. **Termination.** License keys expire on their stated date. Continued use
   of Enterprise capabilities after expiry requires renewal.
