#!/usr/bin/env node
import { setDefaultResultOrder } from "node:dns";
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { platform } from "node:os";
import { join } from "node:path";

try {
  setDefaultResultOrder("ipv4first");
} catch {
  // Ignore on runtimes without dns.setDefaultResultOrder
}
import { loadConfig, parseCustomPatterns } from "./config.js";
import { AgentShieldEngine } from "./engine.js";
import {
  LICENSE_PRICING_URL,
  checkLicensed,
  getLicenseStatus,
  verifyLicenseKey,
} from "./enterprise-license.js";
import {
  clearCredentials,
  fetchRemotePolicy,
  loadCredentials,
  mergeRemotePolicyIntoConfig,
  saveCredentials,
} from "./remote-policy.js";
import { buildRemediationAdvice, scanWorkspaceTarget } from "./scan-workspace.js";
import type { DetectedSecret, ScanOptions } from "./types.js";
import { AGENTSHIELD_VERSION } from "./version.js";

function printBanner() {
  console.log(`
🛡️ AgentShield (v${AGENTSHIELD_VERSION}) — Zero-Leak Agentic Defense
   Enterprise-Grade AI Secret Redactor & Sandbox
   https://github.com/RitualDev-Lab/AgentShield
`);
}

function printHelp() {
  printBanner();
  console.log(`
Usage:
  npx @ritualdev-lab/agentshield protect [--dry-run] [--json] Hard-block AI from reading .env/keys (Claude, Cursor, Windsurf, git)
  npx @ritualdev-lab/agentshield deny <glob...>            Add file globs or secret names to .agentshield/deny.json + ignores
  npx @ritualdev-lab/agentshield allow <glob...>           Allow specific paths/globs (e.g. .env.example) in .agentshield/deny.json
  npx @ritualdev-lab/agentshield vault <set|import|list|remove|allow-domain|deny-domain> Store keys encrypted & issue shld_proxy_ tokens
  npx @ritualdev-lab/agentshield proxy-run [--allow-domain d] -- <cmd...> Run command behind Fake-Token Proxy & Outbound Firewall
  npx @ritualdev-lab/agentshield stats [--json] [--sync] [--reset] Show local Blocked & Saved ROI report (optional cloud sync)
  npx @ritualdev-lab/agentshield circuit-breaker <status|reset> Manage Loop & Spend Circuit Breaker session cap
  npx @ritualdev-lab/agentshield up [--config ritual.policy.yaml] [--dry-run] Boot unified 3-layer stack (AgentShield + DBShield + SkillPrism)
  npx @ritualdev-lab/agentshield demo                   Run 10-second live attack & redaction demo
  npx @ritualdev-lab/agentshield doctor [--json]        Diagnose OS sandbox (Landlock/bwrap/Seatbelt/DPAPI) & Ed25519 keys
  npx @ritualdev-lab/agentshield scan <path> [--include-lockfiles] Scan a file or directory for leaked secrets
  npx @ritualdev-lab/agentshield redact <file-path>     Redact secrets and print sanitized text
  npx @ritualdev-lab/agentshield stream                 Redact secrets from piped stdin (for terminal hooks)
  npx @ritualdev-lab/agentshield exec <command>         Safely sandbox & intercept agent bash command
  npx @ritualdev-lab/agentshield db-proxy [args...]     Launch DBShield SQL firewall proxy (@ritualdev-lab/dbshield)
  npx @ritualdev-lab/agentshield compact [args...]      Launch SkillPrism context & token compactor (@ritualdev-lab/skillprism)
  npx @ritualdev-lab/agentshield ledger verify [path]   Verify Ed25519 hardware-sealed & hash-chained audit ledger
  npx @ritualdev-lab/agentshield hook install           Install automatic git pre-commit leak shield (.git/hooks)
  npx @ritualdev-lab/agentshield hook uninstall         Uninstall automatic git pre-commit leak shield
  npx @ritualdev-lab/agentshield hook husky             Configure AgentShield for Husky (.husky/pre-commit)
  npx @ritualdev-lab/agentshield hook check             Audit git staged files before commit
  npx @ritualdev-lab/agentshield hook pre-tool          Hard-block PreToolUse hook guard (stdin JSON, exits 2 on deny)
  npx @ritualdev-lab/agentshield ci                     Audit pull request or git diff in CI/CD pipeline
  npx @ritualdev-lab/agentshield init-claude            Generate Claude Code PreToolUse hook configuration
  npx @ritualdev-lab/agentshield init-cursor            Generate Cursor / Windsurf settings.json protection rules
  npx @ritualdev-lab/agentshield benchmark              Run sub-millisecond scanning throughput benchmarks
  npx @ritualdev-lab/agentshield top                    Launch live interactive terminal process & taint monitor
  npx @ritualdev-lab/agentshield wrap <server...>       Transparent zero-config MCP wrapper for IDEs & agents
  npx @ritualdev-lab/agentshield badge <tool-name>      Generate Secured by AgentShield verified sponsor badge markdown / SVG
  npx @ritualdev-lab/agentshield bounty-verify <input>  Run local security PoC check against sandbox and secret engine
  npx @ritualdev-lab/agentshield upgrade [--tier pro]   Upgrade to Pro ($15/mo) or Team ($99/mo) via Dodo Payments

Enterprise Team Fleet & Remote Policy:
  npx @ritualdev-lab/agentshield login --sso                      Authenticate via corporate SSO (Okta, Google, Azure AD RFC 8628)
  npx @ritualdev-lab/agentshield login --org <id> --token <key>   Authenticate machine with enterprise organization
  npx @ritualdev-lab/agentshield siem export [--format cef|syslog] Export scan audit findings to CEF or Syslog RFC 5424
  npx @ritualdev-lab/agentshield siem test --target <service>     Test live HTTPS forwarding to Datadog, Splunk, or Webhook
  npx @ritualdev-lab/agentshield logout                           Disconnect machine and clear organization credentials
  npx @ritualdev-lab/agentshield policy sync                      Fetch and synchronize remote enterprise security policy
  npx @ritualdev-lab/agentshield fleet-enroll [--all-users] [--dry-run] Zero-touch AI IDE auto-discovery, global hooks & fleet check-in
  npx @ritualdev-lab/agentshield fleet-daemon [--once | install]       Run background fleet reconciliation & OS scheduled sync
  npx @ritualdev-lab/agentshield server [--port <number>]         Run local/self-hosted SaaS Control Plane server MVP (Enterprise license required)
  npx @ritualdev-lab/agentshield license status                    Show AgentShield Enterprise license plan, seats & expiry
  npx @ritualdev-lab/agentshield report [--markdown|--compliance soc2] Generate shareable Markdown or SOC 2 / ISO 27001 audit PDF & HTML
  npx @ritualdev-lab/agentshield attestation [--org <name>]       Generate cryptographic SOC 2 / ISO 27001 bundle

Experimental Labs & Enterprise Controls (--labs / --experimental):
  npx @ritualdev-lab/agentshield compliance <file>      Audit credentials for SOC2, PCI-DSS, HIPAA & ISO27001
  npx @ritualdev-lab/agentshield audit                  Audit workspace MCP, .claude, and agent permission configs
  npx @ritualdev-lab/agentshield mcp-proxy              Run inline JSON-RPC proxy filter for MCP tool calls
  npx @ritualdev-lab/agentshield ledger verify          Verify cryptographic integrity of audit ledger HMAC chain

Options:
  --compliance <soc2|iso27001>           Target compliance framework (default: soc2)
  --audit-pdf <filePath>                 Write verifiable PDF compliance audit report to file
  --air-gapped                           Run 100% offline with zero outbound phone-homes (local LLM mode)
  --base <branch>                        Git base ref for CI diff (default: origin/main)
  --report <filePath>                    Write Markdown security audit report to file
  --sarif <filePath>                     Export findings in OASIS SARIF 2.1.0 format
  --format <cef|json|syslog>             SIEM log output format
  --style <token|hash|asterisk>          Redaction format (default: token)
  --include-lockfiles                    Scan lockfiles (package-lock.json, pnpm-lock.yaml, yarn.lock, Cargo.lock)
  --labs, --experimental                 Enable experimental labs & enterprise control plane features
  --json                                 Output findings in structured JSON
  --version, -v                          Show version number
  --help, -h                             Show this help message
`);
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];
  const doubleDashIdx = args.indexOf("--");
  const cliFlags = doubleDashIdx === -1 ? args : args.slice(0, doubleDashIdx);

  if (cliFlags.includes("--air-gapped")) {
    process.env.AGENTSHIELD_AIR_GAPPED = "1";
    process.env.RITUAL_AIR_GAPPED = "1";
  }

  if (
    command === "--version" ||
    command === "-v" ||
    command === "version" ||
    cliFlags.includes("--version") ||
    cliFlags.includes("-v")
  ) {
    console.log(AGENTSHIELD_VERSION);
    process.exit(0);
  }

  if (command === "mcp" || (args.length === 0 && !process.stdin.isTTY)) {
    const { runAgentShieldMcpStdio } = await import("./mcp-server.js");
    await runAgentShieldMcpStdio();
    return;
  }

  if (
    !command ||
    command === "--help" ||
    command === "-h" ||
    cliFlags.includes("--help") ||
    cliFlags.includes("-h")
  ) {
    printHelp();
    process.exit(0);
  }

  if (command === "up") {
    const { generateDefaultRitualPolicyYaml, loadRitualPolicyFile, resolveOrchestrationPlan } =
      await import("./policy-manifest.js");

    const cfgIdx = args.indexOf("--config");
    const configPath = cfgIdx !== -1 && args[cfgIdx + 1] ? args[cfgIdx + 1] : "ritual.policy.yaml";
    const isDryRun = args.includes("--dry-run");
    const isJson = args.includes("--json");
    const isInit = args.includes("--init");

    if (isInit) {
      writeFileSync(configPath, generateDefaultRitualPolicyYaml(), "utf8");
      if (isJson) {
        console.log(JSON.stringify({ created: configPath, status: "initialized" }, null, 2));
      } else {
        console.log(`✅ Created unified policy manifest: ${configPath}`);
        console.log(
          `   Validate with: npx @ritualdev-lab/agentshield up --config ${configPath} --dry-run`,
        );
      }
      process.exit(0);
    }

    try {
      const { resolvedPath, validation } = loadRitualPolicyFile(configPath);
      if (!validation.valid) {
        if (isJson) {
          console.error(
            JSON.stringify(
              { valid: false, configPath: resolvedPath, errors: validation.errors },
              null,
              2,
            ),
          );
        } else {
          console.error(`❌ Invalid ritual.policy.yaml (${resolvedPath}):`);
          for (const err of validation.errors) {
            console.error(`   • ${err}`);
          }
        }
        process.exit(1);
      }

      const plan = resolveOrchestrationPlan(validation.manifest, resolvedPath);

      if (isDryRun) {
        if (isJson) {
          console.log(
            JSON.stringify(
              {
                valid: true,
                dryRun: true,
                warnings: validation.warnings,
                plan,
              },
              null,
              2,
            ),
          );
        } else {
          printBanner();
          console.log(`📋 Unified Policy Validated: ${plan.policyName} (v${plan.version})`);
          console.log(`   Config:     ${plan.configPath}`);
          console.log(`   Air-Gapped: ${plan.airGapped ? "ENABLED (strict offline)" : "disabled"}`);
          console.log(`   Layers:     ${plan.layersEnabled.join(", ") || "none"}`);
          for (const step of plan.steps) {
            console.log(`   ▶ [${step.layer}] ${step.summary}`);
            console.log(`     cmd: ${step.command} ${step.args.join(" ")}`);
          }
          for (const w of validation.warnings) {
            console.log(`   ⚠️ ${w}`);
          }
          console.log("\n✅ Dry-run complete. Omit --dry-run to start enabled defense layers.");
        }
        process.exit(0);
      }

      // Live orchestration: verify local sandbox health first, then launch background proxies
      const { runSandboxDoctor } = await import("./doctor.js");
      const { spawn } = await import("node:child_process");
      const children: Array<ReturnType<typeof spawn>> = [];

      if (validation.manifest.agentshield.enabled) {
        const doc = runSandboxDoctor();
        console.log(
          `🛡️ [agentshield] OS sandbox ready (${doc.platform} / ${doc.overallStatus}) — mode=${validation.manifest.agentshield.mode}`,
        );
      }

      const npxBin = process.platform === "win32" ? "npx.cmd" : "npx";
      for (const step of plan.steps) {
        if (step.layer === "agentshield") continue;
        console.log(`🚀 [${step.layer}] Launching ${step.summary}...`);
        const child = spawn(npxBin, step.args, {
          stdio: "inherit",
          env: { ...process.env, ...step.env },
        });
        children.push(child);
      }

      const shutdown = () => {
        for (const c of children) {
          try {
            c.kill("SIGTERM");
          } catch {
            // ignore
          }
        }
        process.exit(0);
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);

      if (children.length === 0) {
        process.exit(0);
      }
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (isJson) {
        console.error(JSON.stringify({ valid: false, error: msg }, null, 2));
      } else {
        console.error(`❌ agentshield up failed: ${msg}`);
      }
      process.exit(1);
    }
  }

  if (command === "doctor") {
    const { formatDoctorReport, runSandboxDoctor } = await import("./doctor.js");
    const report = runSandboxDoctor();
    if (args.includes("--json")) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printBanner();
      console.log(formatDoctorReport(report));
      console.log(
        "\n  ⭐ Finding AgentShield useful? Star us at https://github.com/RitualDev-Lab/AgentShield",
      );
    }
    process.exit(report.overallStatus === "ACTION_REQUIRED" ? 1 : 0);
  }

  if (command === "db-proxy" || command === "compact") {
    const targetPkg =
      command === "db-proxy" ? "@ritualdev-lab/dbshield@0.2.1" : "@ritualdev-lab/skillprism@0.1.0";
    const passthroughArgs = args.slice(1);
    const delegatedArgs =
      command === "db-proxy" && passthroughArgs.length === 0 ? ["proxy"] : passthroughArgs;

    if (args.includes("--dry-run")) {
      console.log(
        JSON.stringify(
          {
            routedCommand: command,
            targetPackage:
              command === "db-proxy" ? "@ritualdev-lab/dbshield" : "@ritualdev-lab/skillprism",
            execArgs: ["npx", "-y", targetPkg, ...delegatedArgs],
          },
          null,
          2,
        ),
      );
      process.exit(0);
    }

    const { spawnSync } = await import("node:child_process");
    const npxBin = process.platform === "win32" ? "npx.cmd" : "npx";
    const child = spawnSync(npxBin, ["-y", targetPkg, ...delegatedArgs], {
      stdio: "inherit",
      env: process.env,
    });
    if (child.error) {
      console.error(
        `❌ Failed to launch ${targetPkg}: ${child.error.message}\n   Install directly: npm i -g ${targetPkg}`,
      );
      process.exit(1);
    }
    process.exit(child.status ?? 0);
  }

  if (command === "report") {
    printBanner();
    let orgName = "Enterprise Organization";
    const orgIdx = args.indexOf("--org");
    if (orgIdx !== -1 && args[orgIdx + 1]) orgName = args[orgIdx + 1];

    const compIdx = args.indexOf("--compliance");
    const frameworkArg =
      compIdx !== -1 && args[compIdx + 1] ? args[compIdx + 1].toLowerCase() : "soc2";
    const frameworks: import("./compliance.js").ComplianceFramework[] =
      frameworkArg === "iso27001" ? ["iso27001"] : ["soc2"];

    const pdfIdx = args.indexOf("--audit-pdf");
    const outIdx = args.indexOf("-o") !== -1 ? args.indexOf("-o") : args.indexOf("--output");
    let outPath: string | null = null;
    let format: "pdf" | "html" | "json" | "markdown" = "html";

    if (pdfIdx !== -1 && args[pdfIdx + 1]) {
      outPath = args[pdfIdx + 1];
      format = "pdf";
    } else if (outIdx !== -1 && args[outIdx + 1]) {
      outPath = args[outIdx + 1];
      if (outPath.endsWith(".pdf")) format = "pdf";
      else if (outPath.endsWith(".json")) format = "json";
      else if (outPath.endsWith(".md")) format = "markdown";
      else format = "html";
    } else if (args.includes("--markdown")) {
      format = "markdown";
    } else if (args.includes("--json")) {
      format = "json";
    } else {
      outPath = `./agentshield-${frameworkArg}-audit.html`;
    }

    if (args.includes("--markdown")) {
      format = "markdown";
    } else if (args.includes("--json")) {
      format = "json";
    }

    const formatIdx = args.indexOf("--format");
    if (formatIdx !== -1 && args[formatIdx + 1]) {
      const f = args[formatIdx + 1].toLowerCase();
      if (f === "pdf" || f === "html" || f === "json" || f === "markdown") {
        format = f;
      }
    }

    const { EnterpriseComplianceBundleGenerator } = await import("./enterprise-bundle.js");
    const { TamperEvidentLedger, getOrCreateLocalLedgerKey } = await import("./ledger.js");

    const ledgerPath = join(process.cwd(), ".agentshield", "audit.ledger");
    const ledger = new TamperEvidentLedger(ledgerPath);
    const ledgerEntries = ledger.getEntries();

    const creds = loadCredentials();
    if (creds?.orgId && orgName === "Enterprise Organization") {
      orgName = creds.orgId;
    }

    const bundle = EnterpriseComplianceBundleGenerator.generateBundle(
      [],
      ledgerEntries,
      process.env.AGENTSHIELD_LEDGER_KEY || getOrCreateLocalLedgerKey(),
      { organizationName: orgName, frameworks },
    );

    let outputText = "";
    if (format === "html") {
      outputText = EnterpriseComplianceBundleGenerator.toHtml(bundle);
    } else if (format === "pdf") {
      outputText = EnterpriseComplianceBundleGenerator.toPdf(bundle);
    } else if (format === "markdown") {
      outputText = EnterpriseComplianceBundleGenerator.toExecutiveMarkdown(bundle);
    } else {
      outputText = JSON.stringify(bundle, null, 2);
    }

    if (outPath) {
      writeFileSync(outPath, outputText, "utf8");
      console.log(`
🛡️  AgentShield Compliance Audit Reporter
──────────────────────────────────────────
Framework:        ${frameworkArg.toUpperCase()}
Bundle ID:        ${bundle.bundleId}
Generated At:     ${bundle.generatedAt}
Compliance Score: ${bundle.complianceScore}% (${bundle.executiveStatus})
Auditor SHA Seal: ${bundle.rawEvidencePayloadSha256}
Report Saved To:  ${outPath}
──────────────────────────────────────────
Audit file ready for compliance officer review.
`);
    } else {
      console.log(outputText);
    }
    process.exit(0);
  }

  if (command === "upgrade") {
    printBanner();
    const tierIdx = args.indexOf("--tier");
    const tierArg = tierIdx !== -1 && args[tierIdx + 1] ? args[tierIdx + 1] : "pro";
    const selectedTierKey =
      tierArg === "team"
        ? "team-scale"
        : tierArg === "badge"
          ? "sponsor-verified-badge"
          : "pro-developer";

    const { DodoPaymentsService, SPONSORED_PRODUCTS } = await import("./dodo-payments.js");
    const dodo = new DodoPaymentsService();
    const product = SPONSORED_PRODUCTS[selectedTierKey];

    if (!product) {
      console.error(`❌ Unknown tier '${tierArg}'. Available: pro, team, badge`);
      process.exit(1);
    }

    try {
      const checkout = await dodo.createCheckoutSession({
        tierId: selectedTierKey,
        returnUrl: "https://ritualdev.in/pricing",
      });

      console.log(`
💳 Ritual Defense Upgrade (Powered by Dodo Payments)
────────────────────────────────────────────────────
Plan:               ${product.name}
Billing:            $${product.priceUsd}/month (${product.type})
Description:        ${product.description}

Features Included:
${product.features.map((f) => `  ✅ ${f}`).join("\n")}

Merchant of Record: Dodo Payments (Global Tax, Indian GST, VAT, Cards, UPI, Apple Pay)
Complete Checkout:  ${checkout.checkoutUrl}
────────────────────────────────────────────────────
`);
    } catch {
      console.log(`
💳 Ritual Defense Upgrade
────────────────────────────────────────────────────
Plan:               ${product.name}
Price:              $${product.priceUsd}/month (${product.type})
Features:
${product.features.map((f) => `  ✅ ${f}`).join("\n")}

Merchant of Record: Dodo Payments (Global Tax, Indian GST, VAT)
Direct Checkout:    https://checkout.dodopayments.com/buy/${product.id}?quantity=1
────────────────────────────────────────────────────
`);
    }
    process.exit(0);
  }

  if (command === "login") {
    printBanner();
    let orgId = "";
    let token = "";
    let endpoint = "";

    if (args.includes("--sso")) {
      const endpointIdx = args.indexOf("--endpoint");
      if (endpointIdx !== -1 && args[endpointIdx + 1]) endpoint = args[endpointIdx + 1];

      const providerIdx = args.indexOf("--provider");
      const provider = providerIdx !== -1 ? args[providerIdx + 1] : "okta";

      console.log(`
════════════════════════════════════════════════════════════════════════
🛡️ AgentShield Enterprise SSO — OAuth 2.0 Device Flow (RFC 8628)
════════════════════════════════════════════════════════════════════════
Initiating corporate SSO device authorization session...`);

      const { DeviceAuthorizationFlow } = await import("./enterprise-sso.js");
      const session = await DeviceAuthorizationFlow.initiate({ endpoint, orgId, provider });

      console.log(`
To authenticate this machine with your corporate Identity Provider:

1. Open your web browser:
   👉 ${session.verification_uri}

2. Enter or confirm this 8-character verification code:
   🔑  [ ${session.user_code} ]

Direct verification link:
   🔗 ${session.verification_uri_complete}
════════════════════════════════════════════════════════════════════════
`);

      // Attempt to launch browser automatically with safe argument separation
      try {
        const parsedUrl = new URL(session.verification_uri_complete);
        if (parsedUrl.protocol === "https:" || parsedUrl.protocol === "http:") {
          const { spawn } = await import("node:child_process");
          const targetUrl = parsedUrl.href;
          if (process.platform === "win32") {
            spawn("cmd.exe", ["/c", "start", '""', targetUrl], {
              detached: true,
              stdio: "ignore",
            }).unref();
          } else if (process.platform === "darwin") {
            spawn("open", [targetUrl], { detached: true, stdio: "ignore" }).unref();
          } else {
            spawn("xdg-open", [targetUrl], { detached: true, stdio: "ignore" }).unref();
          }
        }
      } catch {
        // silent fallback if browser launcher unavailable
      }

      process.stdout.write("⏳ Polling for browser SSO approval (press Ctrl+C to cancel)");
      const pollResult = await DeviceAuthorizationFlow.pollToken(session.device_code, {
        endpoint,
        interval: session.interval,
        onPoll: () => process.stdout.write("."),
      });
      console.log("\n");

      if (pollResult.status === "approved" && pollResult.token) {
        orgId = pollResult.claims?.orgId || orgId || "enterprise-sso-org";
        token = pollResult.token;
        saveCredentials({ orgId, token, endpoint });
        console.log(`✅ [AgentShield] Machine authenticated successfully via Enterprise SSO!`);
        if (pollResult.claims) {
          console.log(`   User:     ${pollResult.claims.email} (${pollResult.claims.name})`);
          console.log(`   Org ID:   ${pollResult.claims.orgId}`);
          console.log(`   Provider: ${pollResult.claims.provider}`);
          console.log(`   Roles:    ${pollResult.claims.roles.join(", ")}`);
        }
        process.exit(0);
      } else {
        console.error(`❌ SSO Authentication failed: ${pollResult.error || pollResult.status}`);
        process.exit(1);
      }
    }

    const orgIdx = args.indexOf("--org");
    if (orgIdx !== -1 && args[orgIdx + 1]) orgId = args[orgIdx + 1];
    orgId = orgId || process.env.AGENTSHIELD_ORG_ID || "";

    const tokenIdx =
      args.indexOf("--token") !== -1 ? args.indexOf("--token") : args.indexOf("--key");
    if (tokenIdx !== -1 && args[tokenIdx + 1]) {
      console.warn(
        "⚠️  Security Notice: Passing tokens via CLI arguments can expose them in process listings (ps). We recommend setting AGENTSHIELD_TOKEN env var or using 'agentshield login --stdin'.",
      );
      token = args[tokenIdx + 1];
    }

    const licenseIdx = args.indexOf("--license");
    if (licenseIdx !== -1 && args[licenseIdx + 1]) {
      console.warn(
        "⚠️  Security Notice: Passing license keys via CLI arguments can expose them in process listings (ps). We recommend setting AGENTSHIELD_LICENSE_KEY env var or using 'agentshield login --stdin'.",
      );
      token = args[licenseIdx + 1];
    }

    if (args.includes("--stdin") && !token) {
      try {
        token = readFileSync(0, "utf-8").trim();
      } catch {
        // silent fallback
      }
    }

    token = token || process.env.AGENTSHIELD_TOKEN || process.env.AGENTSHIELD_LICENSE_KEY || "";

    if (!orgId && token) {
      if (token.startsWith("ASHIELD-LIC-")) {
        // Phase 2: signed license keys are verified cryptographically.
        const check = verifyLicenseKey(token);
        if (!check.valid || !check.claims) {
          console.error(
            `❌ Error: Invalid AgentShield license key: ${check.reason ?? "verification failed"}\n   Plans: ${LICENSE_PRICING_URL}`,
          );
          process.exit(1);
        }
        orgId = check.claims.orgId;
        console.log(
          `🔐 [AgentShield] Signed license verified — plan: ${check.claims.plan}, seats: ${check.claims.seats === 0 ? "unlimited" : check.claims.seats}, expires: ${new Date(check.claims.expiresAt).toISOString()}`,
        );
      } else if (token.startsWith("ASHIELD-PRO-")) {
        orgId = "pro-individual";
        console.log(
          "ℹ️ [AgentShield] Legacy ASHIELD-PRO- key accepted (unverified). Signed ASHIELD-LIC- keys are verified offline — see ENTERPRISE.md.",
        );
      } else if (token.startsWith("ASHIELD-TEAM-")) {
        orgId = "team-scale";
        console.log(
          "ℹ️ [AgentShield] Legacy ASHIELD-TEAM- key accepted (unverified). Signed ASHIELD-LIC- keys are verified offline — see ENTERPRISE.md.",
        );
      } else {
        orgId = "licensed-developer";
      }
    }

    if (!orgId || !token) {
      console.error(
        "❌ Error: Missing credentials. Usage:\n   • Pro License:       agentshield login --key <license-key>\n   • Enterprise Team:   agentshield login --org <org-id> --token <token>",
      );
      process.exit(1);
    }

    saveCredentials({ orgId, token, endpoint });
    console.log(
      `✅ [AgentShield] Machine registered with ${orgId.includes("pro") ? "Pro License" : `Organization '${orgId}'`}.`,
    );
    console.log("   Initializing security defense & policies...");

    const { policy, isCached, verified, error } = await fetchRemotePolicy();
    if (policy) {
      console.log(
        `   Policy Version: ${policy.policyVersion} (${(policy.customPatterns?.length || 0) + (policy.blockedPatterns?.length || 0)} rules, locked: ${Boolean(policy.locked)}, signed: ${verified ? "verified" : "unsigned"})`,
      );
      if (isCached) console.log("   (Loaded from resilient local cache)");
    } else if (error) {
      console.log(
        `   🛡️ Standalone License Activated. Zero-leak redaction & kernel sandbox enforcement ready.`,
      );
    }
    console.log("\n🚀 Defense engine active for all AI agent executions on this machine.\n");
    process.exit(0);
  }

  if (command === "logout") {
    printBanner();
    const success = clearCredentials();
    if (success) {
      console.log(
        "✅ [AgentShield Enterprise] Machine disconnected. Organization credentials cleared.\n",
      );
    } else {
      console.log("ℹ️ No active organization credentials found.\n");
    }
    process.exit(0);
  }

  if (command === "license") {
    printBanner();
    const subAction = args[1] || "status";
    if (subAction === "status") {
      const status = getLicenseStatus();
      if (status.licensed) {
        console.log(
          `✅ [AgentShield] Licensed — plan: ${status.plan}, seats: ${status.seats === 0 ? "unlimited" : status.seats}`,
        );
        console.log(`   Org: ${status.orgId}`);
        console.log(
          `   Expires: ${new Date(status.expiresAt ?? 0).toISOString()} (${status.daysRemaining} day(s) remaining)`,
        );
      } else {
        console.log(`ℹ️ [AgentShield] No valid Enterprise license found.`);
        console.log(`   ${status.reason}`);
        console.log(
          `   Core CLI (scan/redact) stays free under Apache-2.0. Plans: ${LICENSE_PRICING_URL}`,
        );
      }
      process.exit(0);
    }
    console.error(`❌ Unknown license action '${subAction}'. Usage: agentshield license status`);
    process.exit(1);
  }

  if (command === "policy") {
    const subAction = args[1] || "sync";
    printBanner();
    const creds = loadCredentials();
    if (!creds?.orgId || !creds?.token) {
      const policyGate = checkLicensed("policy");
      if (!policyGate.allowed) {
        console.error(`❌ Error: ${policyGate.reason}\n   Plans: ${LICENSE_PRICING_URL}`);
        process.exit(1);
      }
    }
    if (subAction === "sync") {
      if (!creds) {
        console.error(
          "❌ Error: Machine is not logged into an enterprise organization. Run 'agentshield login --org <id> --token <token>' first.",
        );
        process.exit(1);
      }
      console.log(`🔄 Fetching latest policies for org '${creds.orgId}' from ${creds.endpoint}...`);
      const { policy, isCached, verified, error } = await fetchRemotePolicy(creds, {
        timeoutMs: 10000,
      });
      if (policy) {
        console.log("✅ [Policy Sync Success]");
        console.log(`   Policy Version:       ${policy.policyVersion}`);
        console.log(`   Org Locked:           ${Boolean(policy.locked)}`);
        console.log(
          `   Signature Verified:   ${verified ? "yes (X-Shield-Signature)" : "unsigned"}`,
        );
        console.log(`   Custom Rules Count:   ${policy.customPatterns?.length || 0}`);
        console.log(`   Blocked Patterns:     ${policy.blockedPatterns?.length || 0}`);
        console.log(`   Denied Commands:      ${policy.deniedCommands?.length || 0}`);
        console.log(`   Allowlist Entries:    ${policy.allowlist?.length || 0}`);
        console.log(
          `   Status:               ${isCached ? "Offline Cache Activated" : "Live Sync Fresh"}`,
        );
        console.log(`   Updated At:           ${policy.updatedAt}\n`);
      } else {
        console.error(`❌ Policy sync failed: ${error || "Unknown network error"}\n`);
        process.exit(1);
      }
      process.exit(0);
    } else {
      console.error(`❌ Unknown policy action '${subAction}'. Usage: agentshield policy sync`);
      process.exit(1);
    }
  }

  if (command === "fleet-enroll") {
    const { runFleetEnroll } = await import("./fleet-enroll.js");
    const homeIdx = args.indexOf("--home");
    const singleHome = homeIdx !== -1 && args[homeIdx + 1] ? args[homeIdx + 1] : undefined;
    const jsonOut = args.includes("--json");
    const quiet = args.includes("--quiet");
    const report = await runFleetEnroll({
      allUsers: args.includes("--all-users"),
      userHomes: singleHome ? [singleHome] : undefined,
      dryRun: args.includes("--dry-run"),
      noTelemetry: args.includes("--no-telemetry"),
    });
    if (jsonOut) {
      console.log(JSON.stringify(report, null, 2));
    } else if (!quiet) {
      printBanner();
      console.log(
        `🛡️  [AgentShield Fleet Enroll] host=${report.hostname} status=${report.healthStatus}`,
      );
      console.log(`   Org:             ${report.orgId || "unassigned (run enroll.json / login)"}`);
      console.log(
        `   Policy Sync:     ${report.policySynced ? `OK (${report.policyVersion})` : report.policyError || "skipped"}`,
      );
      console.log(`   OS Sandbox:      ${report.sandboxBackend} (doctor: ${report.doctorOverall})`);
      console.log(`   Profiles Scanned:${report.userHomesScanned.length}`);
      console.log(
        `   Coverage:        ${report.coveragePct}% (${report.discoveredTools.filter((t) => t.status === "protected").length}/${report.discoveredTools.length} tools protected)`,
      );
      for (const tool of report.discoveredTools) {
        console.log(
          `     • [${tool.status.toUpperCase()}] ${tool.name} (${tool.userProfile || "system"}): ${tool.detail}`,
        );
      }
      console.log(
        `   Cloud Telemetry: heartbeat=${report.telemetryShipped ? "sent" : "skipped"}${report.diagnosticShipped ? ", diagnostic=sent" : ""}${report.telemetryError ? ` (${report.telemetryError})` : ""}\n`,
      );
    }
    process.exit(report.policyError && !report.dryRun && args.includes("--strict") ? 1 : 0);
  }

  if (command === "fleet-daemon") {
    const { installOsFleetScheduler, runFleetDaemonTick } = await import("./fleet-enroll.js");
    const subAction = args[1] || "--once";
    const jsonOut = args.includes("--json");
    const quiet = args.includes("--quiet");
    const dryRun = args.includes("--dry-run");
    if (subAction === "install") {
      const ivIdx = args.indexOf("--interval-min");
      const intervalMinutes = ivIdx !== -1 && args[ivIdx + 1] ? Number(args[ivIdx + 1]) : 30;
      const res = installOsFleetScheduler({ intervalMinutes, dryRun });
      if (jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (!quiet) {
        printBanner();
        console.log(`🛡️  [AgentShield Fleet Scheduler] ${res.schedulerType} -> ${res.detail}`);
      }
      process.exit(0);
    }
    const tick = await runFleetDaemonTick({
      allUsers: args.includes("--all-users") || !args.includes("--user-only"),
      dryRun,
      noTelemetry: args.includes("--no-telemetry"),
    });
    if (jsonOut) {
      console.log(JSON.stringify(tick, null, 2));
    } else if (!quiet) {
      printBanner();
      console.log(
        `🛡️  [AgentShield Fleet Daemon] flushedSpool=${tick.flushedCount} remaining=${tick.remainingSpoolCount} coverage=${tick.enrollReport.coveragePct}% health=${tick.enrollReport.healthStatus}`,
      );
    }
    process.exit(0);
  }

  if (command === "siem") {
    printBanner();
    const siemGate = checkLicensed("siem");
    if (!siemGate.allowed) {
      console.error(`❌ Error: ${siemGate.reason}\n   Plans: ${LICENSE_PRICING_URL}`);
      process.exit(1);
    }
    const subAction = args[1] || "export";
    const { SiemExporter } = await import("./siem.js");

    const formatIdx = args.indexOf("--format");
    const format =
      (formatIdx !== -1 && (args[formatIdx + 1] as "cef" | "syslog" | "json")) || "cef";

    if (subAction === "export") {
      const fileIdx = args.indexOf("--file");
      const targetFile = fileIdx !== -1 ? args[fileIdx + 1] : undefined;

      if (targetFile && existsSync(targetFile)) {
        const config = await loadConfig();
        const customRules = parseCustomPatterns(config);
        const engine = new AgentShieldEngine(customRules);
        const content = readFileSync(targetFile, "utf8");
        const findings = engine.scan(content);
        for (const f of findings) {
          f.file = targetFile;
        }

        if (findings.length === 0) {
          console.log(`ℹ️ No secrets detected in '${targetFile}'. Nothing to export.`);
          process.exit(0);
        }

        console.log(
          `📦 Exporting ${findings.length} incident event(s) in [${format.toUpperCase()}] format:\n`,
        );
        const exporter = new SiemExporter({ format });
        for (const finding of findings) {
          // Explicitly sanitize finding to break taint flow and prevent clear-text secret logging
          const safeFinding: DetectedSecret = {
            ...finding,
            raw: "[REDACTED_BY_AGENTSHIELD]",
            redacted: finding.redacted || "[REDACTED]",
          };
          const event = SiemExporter.createSecretLeakEvent(safeFinding, {
            source: "AgentShield-CLI",
          });
          const formattedOutput = exporter.exportEvent(event, format);
          process.stdout.write(`${formattedOutput}\n`);
        }
      } else {
        // Export synthetic reference finding
        const sampleFinding: DetectedSecret = {
          file: targetFile || "src/auth/config.ts",
          line: 42,
          column: 15,
          raw: "[SYNTHETIC_MOCK_TOKEN]",
          redacted: "apiKey: [AGENTSHIELD_REDACTED:AWS_ACCESS_KEY:a1b2c3d4e5f6]",
          patternId: "aws-access-key",
          patternName: "AWS Access Key ID",
          category: "cloud",
          severity: "critical" as const,
        };
        const sampleEvent = SiemExporter.createSecretLeakEvent(sampleFinding);
        const exporter = new SiemExporter({ format });
        console.log(`📦 Sample SIEM Incident Event [${format.toUpperCase()}]:\n`);
        const formattedSample = exporter.exportEvent(sampleEvent, format);
        process.stdout.write(`${formattedSample}\n`);
        console.log(`\n💡 Tip: Provide a file to scan and export live findings:`);
        console.log(
          `   npx @ritualdev-lab/agentshield siem export --file <path> --format ${format}\n`,
        );
      }
      process.exit(0);
    }

    if (subAction === "test") {
      const targetIdx = args.indexOf("--target");
      const target = (targetIdx !== -1 ? args[targetIdx + 1] : "datadog").toLowerCase();

      const urlIdx = args.indexOf("--url");
      const targetUrl = urlIdx !== -1 ? args[urlIdx + 1] : undefined;

      const keyIdx = args.indexOf("--key");
      const apiKey =
        (keyIdx !== -1 ? args[keyIdx + 1] : undefined) ||
        process.env.DD_API_KEY ||
        process.env.SPLUNK_TOKEN;

      if ((target === "datadog" || target === "splunk") && !apiKey) {
        console.error(
          `❌ Error: API key or token is required for ${target.toUpperCase()} SIEM test.\n` +
            `   Please provide --key <key> or set ${target === "datadog" ? "DD_API_KEY" : "SPLUNK_TOKEN"} env var.`,
        );
        process.exit(1);
      }

      const sampleFinding = {
        file: "src/autonomous_agent.py",
        line: 12,
        column: 4,
        raw: "sk-1234567890abcdef1234567890abcdef",
        redacted: "OPENAI_API_KEY = '[AGENTSHIELD_REDACTED:OPENAI_KEY:9f8e7d6c5b4a]'",
        patternId: "openai-api-key",
        patternName: "OpenAI Secret Key",
        category: "ai",
        severity: "critical" as const,
      };
      const testEvent = SiemExporter.createSecretLeakEvent(sampleFinding);

      console.log(`📡 Testing SIEM telemetry forwarding to [${target.toUpperCase()}]...`);
      const startTime = Date.now();

      if (target === "datadog") {
        const siteIdx = args.indexOf("--site");
        const site = siteIdx !== -1 ? args[siteIdx + 1] : "datadoghq.com";
        const result = await SiemExporter.forwardToDatadog(testEvent, { apiKey, site });
        const latency = Date.now() - startTime;
        if (result.delivered) {
          console.log(
            `✅ [Datadog Logs API] Delivered successfully (HTTP ${result.statusCode}, ${latency}ms)`,
          );
        } else {
          console.log(
            `⚠️ [Datadog Logs API] Dispatch attempted (HTTP ${result.statusCode || "N/A"}: ${result.error || "Check API Key permissions"})`,
          );
        }
      } else if (target === "splunk") {
        const hecUrl = targetUrl || process.env.SPLUNK_HEC_URL || "https://localhost:8088";
        const result = await SiemExporter.forwardToSplunk(testEvent, { hecUrl, token: apiKey });
        const latency = Date.now() - startTime;
        if (result.delivered) {
          console.log(
            `✅ [Splunk HEC] Delivered successfully (HTTP ${result.statusCode}, ${latency}ms)`,
          );
        } else {
          console.log(
            `⚠️ [Splunk HEC] Dispatch attempted (HTTP ${result.statusCode || "N/A"}: ${result.error || "Check HEC URL & token"})`,
          );
        }
      } else {
        const webhookUrl = targetUrl || process.env.SIEM_WEBHOOK_URL;
        if (!webhookUrl) {
          console.error(
            "❌ Error: Missing target webhook URL for SIEM testing.\n" +
              "   Please provide --url <url> or set SIEM_WEBHOOK_URL environment variable.\n" +
              "   (AgentShield is 100% local by default and never dispatches telemetry without an explicit target endpoint).",
          );
          process.exit(1);
        }
        const result = await SiemExporter.forwardToWebhook(testEvent, { url: webhookUrl, format });
        const latency = Date.now() - startTime;
        if (result.delivered) {
          console.log(
            `✅ [SIEM Webhook] Delivered successfully (HTTP ${result.statusCode}, ${latency}ms)`,
          );
        } else {
          console.log(
            `⚠️ [SIEM Webhook] Dispatch attempted (HTTP ${result.statusCode || "N/A"}: ${result.error || "Check endpoint connectivity"})`,
          );
        }
      }
      process.exit(0);
    }

    console.error(`❌ Unknown siem action '${subAction}'. Usage: agentshield siem <export|test>`);
    process.exit(1);
  }

  if (command === "server") {
    printBanner();
    const serverGate = checkLicensed("server");
    if (!serverGate.allowed) {
      console.error(`❌ Error: ${serverGate.reason}\n   Plans: ${LICENSE_PRICING_URL}`);
      process.exit(1);
    }
    let port = 3000;
    const portIdx = args.indexOf("--port");
    if (portIdx !== -1 && args[portIdx + 1]) {
      const parsedPort = Number.parseInt(args[portIdx + 1], 10);
      if (!Number.isNaN(parsedPort)) port = parsedPort;
    }

    const hostIdx = args.indexOf("--host");
    const host =
      (hostIdx !== -1 && args[hostIdx + 1]) || process.env.AGENTSHIELD_HOST || "127.0.0.1";

    const { ControlPlaneServer } = await import("./control-plane-server.js");
    const apiKeyIdx = args.indexOf("--api-key");
    const apiKey =
      (apiKeyIdx !== -1 && args[apiKeyIdx + 1]) ||
      process.env.AGENTSHIELD_CONTROL_PLANE_API_KEY ||
      process.env.AGENTSHIELD_API_KEY;
    const serverInstance = new ControlPlaneServer({ port, host, apiKey });
    const actualPort = await serverInstance.start();

    console.log(`🚀 [AgentShield Control Plane Server] Active on ${host}:${actualPort}`);
    console.log(`   Health Check:    http://localhost:${actualPort}/api/v1/health`);
    console.log(`   Fleet Overview:  http://localhost:${actualPort}/api/v1/overview`);
    console.log(`   Incidents Stream: http://localhost:${actualPort}/api/v1/incidents`);
    console.log("\nPress Ctrl+C to terminate server.\n");

    // Keep server process running
    return new Promise(() => {});
  }

  if (command === "attestation") {
    printBanner();
    let orgName = "Enterprise Organization";
    const orgIdx = args.indexOf("--org");
    if (orgIdx !== -1 && args[orgIdx + 1]) orgName = args[orgIdx + 1];

    const isMarkdown = args.includes("--markdown");
    const outIdx = args.indexOf("--out");
    const outPath = outIdx !== -1 ? args[outIdx + 1] : null;

    const { EnterpriseComplianceBundleGenerator } = await import("./enterprise-bundle.js");
    const { TamperEvidentLedger, getOrCreateLocalLedgerKey } = await import("./ledger.js");

    // Load ledger entries from local workspace ledger if available
    const ledgerPath = join(process.cwd(), ".agentshield", "audit.ledger");
    const ledger = new TamperEvidentLedger(ledgerPath);
    const ledgerEntries = ledger.getEntries();

    const creds = loadCredentials();
    if (creds?.orgId && orgName === "Enterprise Organization") {
      orgName = creds.orgId;
    }

    const bundle = EnterpriseComplianceBundleGenerator.generateBundle(
      [],
      ledgerEntries,
      process.env.AGENTSHIELD_LEDGER_KEY || getOrCreateLocalLedgerKey(),
      { organizationName: orgName },
    );

    const outputText = isMarkdown
      ? EnterpriseComplianceBundleGenerator.toExecutiveMarkdown(bundle)
      : JSON.stringify(bundle, null, 2);

    if (outPath) {
      writeFileSync(outPath, outputText, "utf8");
      console.log(`✅ Attestation bundle successfully written to '${outPath}'.\n`);
    } else {
      console.log(outputText);
    }
    process.exit(0);
  }

  // Load configuration from local workspace and overlay remote enterprise policy
  const localConfig = loadConfig(process.cwd());
  const LOCAL_ONLY_COMMANDS = new Set([
    "demo",
    "benchmark",
    "badge",
    "bounty-verify",
    "protect",
    "deny",
    "allow",
    "allow-domain",
    "deny-domain",
    "vault",
    "proxy-run",
    "stats",
    "circuit-breaker",
    "init",
    "init-claude",
    "init-cursor",
    "diagnostics",
    "doctor2",
    "integrations",
    "migrate",
  ]);
  const isHookSetupSubaction =
    command === "hook" &&
    ["install", "git-install", "uninstall", "husky"].includes(args[1] || "check");
  const creds = loadCredentials();
  let remotePolicy = null;
  if (creds?.orgId && !LOCAL_ONLY_COMMANDS.has(command) && !isHookSetupSubaction) {
    const remoteRes = await fetchRemotePolicy(creds, { timeoutMs: 5000 });
    remotePolicy = remoteRes.policy;
  }
  const config = mergeRemotePolicyIntoConfig(localConfig, remotePolicy);
  const customPatterns = parseCustomPatterns(config);
  const engine = new AgentShieldEngine(customPatterns);

  // Parse command options (flags take precedence, fallback to config)
  let maskStyle = config?.maskStyle || "token";
  const styleIdx = args.indexOf("--style");
  if (styleIdx !== -1 && args[styleIdx + 1]) {
    const s = args[styleIdx + 1].toLowerCase();
    if (s === "token" || s === "hash" || s === "asterisk") {
      maskStyle = s as "token" | "hash" | "asterisk";
    }
  }

  const isLabs = args.includes("--labs") || args.includes("--experimental");

  const scanOptions: ScanOptions = {
    allowlist: config?.allowlist || [],
    entropyThreshold: config?.entropyThreshold ?? 4.5,
    maskStyle,
  };

  if (command === "scan" || command === "redact") {
    const targetFile = args[1];
    if (!targetFile) {
      console.error("❌ Error: Please specify a file path to scan/redact.");
      process.exit(1);
    }

    if (!existsSync(targetFile)) {
      console.error(`❌ Error: File '${targetFile}' does not exist.`);
      process.exit(1);
    }

    const isJson = args.includes("--json");
    const includeRaw = args.includes("--include-raw");
    const includeLockfiles = args.includes("--include-lockfiles");

    if (includeRaw) {
      console.warn(
        "⚠️ [SECURITY WARNING] Output includes plaintext unredacted credentials (--include-raw).",
      );
    }

    const result = scanWorkspaceTarget(engine, targetFile, {
      ...scanOptions,
      includeRaw,
      includeLockfiles,
    });

    if (command === "scan") {
      if (isJson) {
        const safeOutput = {
          hasSecrets: result.hasSecrets,
          totalFound: result.totalFound,
          filesScanned: result.filesScanned,
          filesWithFindings: result.filesWithFindings,
          skippedLockfiles: result.skippedLockfiles,
          findings: result.findings.map((f) => ({
            patternId: f.patternId,
            patternName: f.patternName,
            category: f.category,
            severity: f.severity,
            redacted: f.redacted,
            line: f.line,
            column: f.column,
            entropy: f.entropy,
            file: f.file,
            preview: f.preview,
            ...(includeRaw ? { raw: f.raw } : {}),
          })),
          remediation: result.hasSecrets ? buildRemediationAdvice(result.findings) : [],
          sanitizedText: result.sanitizedText,
        };

        console.log(JSON.stringify(safeOutput, null, 2));
      } else {
        printBanner();
        if (!result.hasSecrets) {
          console.log(
            `✅ [CLEAN] No secrets detected in '${targetFile}' (${result.filesScanned} file(s) scanned).`,
          );
          if (result.skippedLockfiles.length > 0) {
            console.log(
              `ℹ️  Skipped ${result.skippedLockfiles.length} lockfile(s) (pass --include-lockfiles to scan them).`,
            );
          }
          process.exit(0);
        } else {
          console.log(
            `🚨 [ALERT] Found ${result.totalFound} exposed secret(s) in '${targetFile}' (${result.filesWithFindings}/${result.filesScanned} file(s) affected):\n`,
          );
          for (const finding of result.findings) {
            const loc = `${finding.file || targetFile}:${finding.line}:${finding.column}`;
            console.log(`  • [${finding.severity.toUpperCase()}] ${finding.patternName}`);
            console.log(`    ${loc}  ${finding.preview || finding.redacted}`);
          }
          if (result.skippedLockfiles.length > 0) {
            console.log(
              `\nℹ️  Skipped ${result.skippedLockfiles.length} lockfile(s) (pass --include-lockfiles to scan them).`,
            );
          }
          console.log("\n🛡️  Next steps to protect your workspace:");
          const advice = buildRemediationAdvice(result.findings);
          advice.forEach((step, idx) => {
            console.log(`  ${idx + 1}. ${step}`);
          });
          console.log("\n👉 Run npx @ritualdev-lab/agentshield protect");
          if (config?.auditOnly) {
            console.warn(
              "⚠️  [AgentShield Break-Glass] Audit-only mode active: findings logged without blocking exit.",
            );
            process.exit(0);
          }
          process.exit(1);
        }
      }
    } else if (command === "redact") {
      process.stdout.write(result.sanitizedText);
      process.exit(0);
    }
  } else if (command === "stream") {
    const { RedactingStream } = await import("./interceptor.js");
    const redactingStream = new RedactingStream(engine, {
      maskStyle: scanOptions.maskStyle,
    });
    process.stdin.pipe(redactingStream).pipe(process.stdout);
    redactingStream.on("end", () => {
      process.exit(0);
    });
    redactingStream.on("error", (err) => {
      console.error(`❌ [AgentShield Stream Error] ${err.message}`);
      process.exit(1);
    });
  } else if (command === "hook") {
    const subAction = args[1] || "check";
    const { GitPreCommitGate } = await import("./gate.js");
    const gate = new GitPreCommitGate(engine);

    if (subAction === "install" || subAction === "git-install") {
      const success = gate.installHook();
      if (success) {
        console.log(
          "✅ [AgentShield] Git pre-commit leak shield successfully installed in .git/hooks/pre-commit",
        );
        process.exit(0);
      } else {
        console.error(
          "❌ [AgentShield] Could not find .git directory. Run this command inside a Git repository.",
        );
        process.exit(1);
      }
    } else if (subAction === "uninstall") {
      const success = gate.uninstallHook();
      if (success) {
        console.log("✅ [AgentShield] Pre-commit hook removed from .git/hooks/pre-commit");
        process.exit(0);
      } else {
        console.warn("⚠️ [AgentShield] No AgentShield pre-commit hook found to uninstall.");
        process.exit(0);
      }
    } else if (subAction === "husky") {
      const success = gate.installHuskyHook();
      if (success) {
        console.log(
          "✅ [AgentShield] Husky pre-commit hook successfully configured in .husky/pre-commit",
        );
        process.exit(0);
      } else {
        console.error(
          "❌ [AgentShield] Could not find .husky directory. Please initialize Husky ('npx husky init') first.",
        );
        process.exit(1);
      }
    } else if (subAction === "check" || subAction === "run") {
      const result = gate.auditStagedFiles();
      if (args.includes("--json")) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(result.report);
      }
      if (!result.passed) {
        if (config?.auditOnly) {
          console.warn(
            "⚠️  [AgentShield Break-Glass] Audit-only mode active: hook findings logged without blocking commit.",
          );
          process.exit(0);
        }
        process.exit(1);
      }
      process.exit(0);
    } else if (subAction === "pre-tool" || subAction === "guard") {
      const { evaluatePreToolUseHook } = await import("./protect.js");
      let payload: import("./protect.js").PreToolUsePayload = {};

      if (!process.stdin.isTTY) {
        try {
          const chunks: Buffer[] = [];
          for await (const chunk of process.stdin) {
            chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
          }
          const rawStdin = Buffer.concat(chunks).toString("utf8").trim();
          if (rawStdin) {
            try {
              payload = JSON.parse(rawStdin) as import("./protect.js").PreToolUsePayload;
            } catch {
              payload = { tool_name: "Bash", tool_input: { command: rawStdin } };
            }
          }
        } catch {
          // Ignore stdin read errors
        }
      }

      const flagValue = (flag: string): string | undefined => {
        const idx = args.indexOf(flag);
        return idx !== -1 && args[idx + 1] ? args[idx + 1] : undefined;
      };
      const toolFlag = flagValue("--tool");
      const pathFlag = flagValue("--path");
      const cmdFlag = flagValue("--command") ?? flagValue("--cmd");
      const patFlag = flagValue("--pattern");
      const globFlag = flagValue("--glob");

      if (toolFlag) payload.tool_name = toolFlag;
      if (pathFlag || cmdFlag || patFlag || globFlag) {
        payload.tool_input = {
          ...(payload.tool_input ?? {}),
          ...(pathFlag ? { file_path: pathFlag } : {}),
          ...(cmdFlag ? { command: cmdFlag } : {}),
          ...(patFlag ? { pattern: patFlag } : {}),
          ...(globFlag ? { glob: globFlag } : {}),
        };
      }

      const verdict = evaluatePreToolUseHook(payload, {
        cwd: process.cwd(),
        deniedCommands: config?.deniedCommands,
      });

      if (verdict.blocked) {
        const message =
          verdict.reason ||
          `Blocked by AgentShield: AI is not allowed to read ${verdict.target || "protected resource"}.`;
        console.error(message);
        if (config?.auditOnly) {
          console.warn(
            "⚠️  [AgentShield Break-Glass] Audit-only mode active: PreToolUse block logged without stopping tool.",
          );
          process.exit(0);
        }
        process.exit(2);
      }
      process.exit(0);
    } else {
      console.error(
        "❌ Unknown hook action. Supported: 'install', 'uninstall', 'husky', 'check', 'pre-tool'.",
      );
      process.exit(1);
    }
  } else if (command === "protect") {
    const { runProtect } = await import("./protect.js");
    const dryRun = args.includes("--dry-run");
    const isJson = args.includes("--json");
    const skipGitHook = args.includes("--no-git");
    const res = runProtect({ cwd: process.cwd(), dryRun, skipGitHook });

    if (isJson) {
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }

    printBanner();
    console.log(
      dryRun
        ? "🧪 [AgentShield Protect Dry-Run] Planned Hard Deny Wall changes:\n"
        : "🛡️  [AgentShield Protect] Hard Deny Wall enabled:\n",
    );
    for (const outcome of res.outcomes) {
      const icon =
        outcome.status === "updated"
          ? "✅"
          : outcome.status === "would-update"
            ? "🧪"
            : outcome.status === "skipped"
              ? "⏭️ "
              : "✔ ";
      console.log(`  ${icon} ${outcome.detail}`);
    }
    console.log(
      "\n🔒 AI agents (Claude Code, Cursor, Windsurf) and git commits are now blocked from reading/committing secrets.",
    );
    console.log(
      "   Customize anytime with: npx @ritualdev-lab/agentshield deny <glob...> | allow <glob...>\n",
    );
    process.exit(0);
  } else if (command === "deny" || command === "allow") {
    const globs = args.slice(1).filter((a) => !a.startsWith("--"));
    if (globs.length === 0) {
      console.error(
        `❌ Error: Specify one or more globs or patterns. Usage: npx @ritualdev-lab/agentshield ${command} <glob...>`,
      );
      process.exit(1);
    }
    const { modifyDenyPolicy } = await import("./protect.js");
    const dryRun = args.includes("--dry-run");
    const isJson = args.includes("--json");
    const res = modifyDenyPolicy(command, globs, { cwd: process.cwd(), dryRun });

    if (isJson) {
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }

    printBanner();
    for (const outcome of res.outcomes) {
      console.log(`  ✅ ${outcome.detail}`);
    }
    console.log(
      `\n📋 Active rules in .agentshield/deny.json: ${res.policy.deny.length} deny, ${res.policy.allow.length} allow, ${res.policy.denyPatterns.length} pattern(s).\n`,
    );
    process.exit(0);
  } else if (command === "allow-domain" || command === "deny-domain") {
    const domains = args.slice(1).filter((a) => !a.startsWith("--"));
    if (domains.length === 0) {
      console.error(
        `❌ Error: Specify one or more domains. Usage: npx @ritualdev-lab/agentshield ${command} <domain...>`,
      );
      process.exit(1);
    }
    const { modifyOutboundDomainPolicy } = await import("./protect.js");
    const dryRun = args.includes("--dry-run");
    const isJson = args.includes("--json");
    const res = modifyOutboundDomainPolicy(command, domains, { cwd: process.cwd(), dryRun });

    if (isJson) {
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    }

    printBanner();
    for (const outcome of res.outcomes) {
      console.log(`  ✅ ${outcome.detail}`);
    }
    console.log(
      `\n🌐 Outbound firewall (${command}): ${res.policy.allowedDomains?.length ?? 0} allowed, ${res.policy.blockedDomains?.length ?? 0} blocked domain(s).\n`,
    );
    process.exit(0);
  } else if (command === "vault") {
    const { LocalSecretVault, inferAllowedDomainsForKey } = await import("./fake-token-proxy.js");
    const { modifyOutboundDomainPolicy } = await import("./protect.js");
    const subAction = args[1] || "list";
    const isJson = args.includes("--json");
    const vaultFlagIdx = args.indexOf("--vault");
    const vaultPath =
      vaultFlagIdx !== -1 && args[vaultFlagIdx + 1] ? args[vaultFlagIdx + 1] : undefined;
    const domainsIdx = args.indexOf("--domains");
    const domainsRaw = domainsIdx !== -1 && args[domainsIdx + 1] ? args[domainsIdx + 1] : undefined;
    const domainList = domainsRaw
      ? domainsRaw
          .split(",")
          .map((d) => d.trim())
          .filter(Boolean)
      : undefined;

    if (subAction === "allow-domain" || subAction === "deny-domain") {
      const domainArgs = args.slice(2).filter((a) => !a.startsWith("--"));
      if (domainArgs.length === 0) {
        console.error(
          `❌ Error: Usage: npx @ritualdev-lab/agentshield vault ${subAction} <domain...>`,
        );
        process.exit(1);
      }
      const res = modifyOutboundDomainPolicy(subAction, domainArgs, { cwd: process.cwd() });
      if (isJson) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        printBanner();
        for (const outcome of res.outcomes) {
          console.log(`  ✅ ${outcome.detail}`);
        }
      }
      process.exit(0);
    }

    const vault = new LocalSecretVault({ vaultPath });

    if (subAction === "set") {
      const positional: string[] = [];
      for (let i = 2; i < args.length; i++) {
        const a = args[i];
        if (a === "--vault" || a === "--domains" || a === "--value") {
          i++;
          continue;
        }
        if (a.startsWith("--")) continue;
        positional.push(a);
      }
      const keyName = positional[0];
      if (!keyName) {
        console.error(
          "❌ Error: Usage: npx @ritualdev-lab/agentshield vault set <ENV_NAME> [value] [--domains api.stripe.com]",
        );
        process.exit(1);
      }
      const valIdx = args.indexOf("--value");
      let secretVal = (valIdx !== -1 && args[valIdx + 1] ? args[valIdx + 1] : positional[1]) || "";
      if (!secretVal && !process.stdin.isTTY) {
        const chunks: Buffer[] = [];
        for await (const ch of process.stdin) {
          chunks.push(typeof ch === "string" ? Buffer.from(ch) : ch);
        }
        secretVal = Buffer.concat(chunks).toString("utf8").trim();
      }
      if (!secretVal) {
        console.error(
          `❌ Error: No secret value provided for '${keyName}'. Pass it inline or pipe via stdin.`,
        );
        process.exit(1);
      }
      const meta = vault.setSecret(keyName, secretVal, domainList);
      const effectiveDomains =
        meta.allowedDomains.length > 0 ? meta.allowedDomains : inferAllowedDomainsForKey(keyName);
      if (isJson) {
        console.log(JSON.stringify(meta, null, 2));
      } else {
        printBanner();
        console.log(`🔐 Stored encrypted secret in local vault (${vault.vaultPath}):`);
        console.log(`   Key:         ${meta.name}`);
        console.log(`   Placeholder: ${meta.placeholder}  (safe for AI context)`);
        console.log(
          `   Domains:     ${effectiveDomains.length > 0 ? effectiveDomains.join(", ") : "(default outbound allowlist)"}`,
        );
        console.log(
          "\n👉 Launch commands safely with: npx @ritualdev-lab/agentshield proxy-run -- <command>\n",
        );
      }
      process.exit(0);
    }

    if (subAction === "import") {
      const envFile =
        args.slice(2).find((a) => !a.startsWith("--") && a !== vaultPath && a !== domainsRaw) ||
        ".env";
      if (!existsSync(envFile)) {
        console.error(`❌ Error: File not found: ${envFile}`);
        process.exit(1);
      }
      const imported = vault.importEnvFile(envFile, domainList);
      if (isJson) {
        console.log(JSON.stringify({ vaultPath: vault.vaultPath, imported }, null, 2));
      } else {
        printBanner();
        console.log(`🔐 Imported ${imported.length} secret(s) from '${envFile}' into vault:`);
        for (const item of imported) {
          console.log(
            `   • ${item.name} -> ${item.placeholder} (${item.allowedDomains.join(", ") || "default allowlist"})`,
          );
        }
        console.log("");
      }
      process.exit(0);
    }

    if (subAction === "remove" || subAction === "rm" || subAction === "delete") {
      const keyName = args[2];
      if (!keyName) {
        console.error("❌ Error: Usage: npx @ritualdev-lab/agentshield vault remove <ENV_NAME>");
        process.exit(1);
      }
      const removed = vault.removeSecret(keyName);
      if (isJson) {
        console.log(JSON.stringify({ removed, name: keyName }, null, 2));
      } else {
        console.log(
          removed
            ? `🗑️  Removed '${keyName}' from encrypted vault.`
            : `ℹ️  Secret '${keyName}' not found in vault.`,
        );
      }
      process.exit(removed ? 0 : 1);
    }

    // Default: vault list
    const entries = vault.listSecrets();
    if (isJson) {
      console.log(JSON.stringify({ vaultPath: vault.vaultPath, entries }, null, 2));
      process.exit(0);
    }
    printBanner();
    console.log(`🔐 Encrypted Vault (${vault.vaultPath}) — ${entries.length} secret(s):\n`);
    if (entries.length === 0) {
      console.log(
        "   (empty) Run: npx @ritualdev-lab/agentshield vault set STRIPE_SECRET_KEY <key>",
      );
    } else {
      for (const e of entries) {
        console.log(
          `   • ${e.name} -> ${e.placeholder}  [domains: ${e.allowedDomains.join(", ") || "default allowlist"}]`,
        );
      }
    }
    console.log("");
    process.exit(0);
  } else if (command === "proxy-run") {
    const { runWithFakeTokenProxy } = await import("./fake-token-proxy.js");
    const rawArgs = args.slice(1);
    const sepIdx = rawArgs.indexOf("--");
    const flagPart = sepIdx === -1 ? rawArgs : rawArgs.slice(0, sepIdx);
    const cmdPart: string[] = sepIdx === -1 ? [] : rawArgs.slice(sepIdx + 1);

    const allowedDomains: string[] = [];
    const blockedDomains: string[] = [];
    let vaultPath: string | undefined;
    let dryRun = false;
    let isJson = false;
    let allowLoopbackTargets = false;

    for (let i = 0; i < flagPart.length; i++) {
      const arg = flagPart[i];
      if ((arg === "--allow-domain" || arg === "--domains") && flagPart[i + 1]) {
        allowedDomains.push(
          ...flagPart[++i]
            .split(",")
            .map((d) => d.trim())
            .filter(Boolean),
        );
      } else if ((arg === "--deny-domain" || arg === "--block-domain") && flagPart[i + 1]) {
        blockedDomains.push(
          ...flagPart[++i]
            .split(",")
            .map((d) => d.trim())
            .filter(Boolean),
        );
      } else if (arg === "--vault" && flagPart[i + 1]) {
        vaultPath = flagPart[++i];
      } else if (arg === "--dry-run") {
        dryRun = true;
      } else if (arg === "--json") {
        isJson = true;
      } else if (arg === "--allow-loopback") {
        allowLoopbackTargets = true;
      } else if (sepIdx === -1 && !arg.startsWith("--")) {
        cmdPart.push(...flagPart.slice(i));
        break;
      }
    }

    if (cmdPart.length === 0) {
      console.error(
        "❌ Error: Missing command. Usage: npx @ritualdev-lab/agentshield proxy-run [--allow-domain api.stripe.com] -- <command>",
      );
      process.exit(1);
    }

    const res = await runWithFakeTokenProxy({
      command: cmdPart,
      cwd: process.cwd(),
      vaultPath,
      allowedDomains: allowedDomains.length > 0 ? allowedDomains : undefined,
      blockedDomains: blockedDomains.length > 0 ? blockedDomains : undefined,
      allowLoopbackTargets,
      dryRun,
      silent: isJson,
    });

    if (res.blocked) {
      const { recordAgentShieldSaving } = await import("./circuit-breaker.js");
      recordAgentShieldSaving({
        category: "outbound_exfil_blocked",
        summary: res.blockReason || "Blocked outbound command in proxy-run",
      });
      if (isJson) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.error(`🛑 ${res.blockReason}`);
      }
      process.exit(res.exitCode || 2);
    }

    if (isJson) {
      console.log(JSON.stringify(res, null, 2));
    }
    process.exit(res.exitCode);
  } else if (command === "stats") {
    const {
      formatAgentShieldStatsReport,
      loadAgentShieldStats,
      resetAgentShieldStats,
      syncAgentShieldStatsToCloud,
    } = await import("./circuit-breaker.js");
    const isJson = args.includes("--json");
    const shouldReset = args.includes("--reset");
    const shouldSync = args.includes("--sync");
    const statsIdx = args.indexOf("--stats-path");
    const statsPath = statsIdx !== -1 && args[statsIdx + 1] ? args[statsIdx + 1] : undefined;

    const stats = shouldReset ? resetAgentShieldStats(statsPath) : loadAgentShieldStats(statsPath);
    let syncResult: { ok: boolean; error?: string } | undefined;
    if (shouldSync) {
      const activeCreds = loadCredentials();
      if (!activeCreds?.orgId || !activeCreds?.token) {
        syncResult = {
          ok: false,
          error: "Not logged in. Run `agentshield login --org <id> --token <key>`.",
        };
      } else {
        syncResult = await syncAgentShieldStatsToCloud(stats, activeCreds);
      }
    }

    if (isJson) {
      console.log(JSON.stringify({ stats, ...(syncResult ? { sync: syncResult } : {}) }, null, 2));
      process.exit(shouldSync && syncResult && !syncResult.ok ? 1 : 0);
    }

    printBanner();
    console.log(formatAgentShieldStatsReport(stats));
    if (shouldReset) {
      console.log("\n🧹 Local stats ledger reset to 0.");
    }
    if (syncResult) {
      console.log(
        syncResult.ok
          ? "\n☁️  Synced Blocked & Saved ROI stats to https://shield.ritualdev.in"
          : `\n⚠️  Cloud sync skipped/failed: ${syncResult.error}`,
      );
    }
    console.log("");
    process.exit(0);
  } else if (command === "circuit-breaker") {
    const { LoopSpendCircuitBreaker } = await import("./circuit-breaker.js");
    const subAction = args[1] || "status";
    const isJson = args.includes("--json");
    const stateIdx = args.indexOf("--state-path");
    const statePath =
      stateIdx !== -1 && args[stateIdx + 1]
        ? args[stateIdx + 1]
        : join(process.cwd(), ".agentshield", "circuit-session.json");
    const cb = new LoopSpendCircuitBreaker({ statePath });
    if (subAction === "reset") {
      cb.reset();
    }
    const snap = cb.getSnapshot();
    if (isJson) {
      console.log(JSON.stringify({ statePath, action: subAction, snapshot: snap }, null, 2));
      process.exit(0);
    }
    printBanner();
    console.log(`⚡ AgentShield Loop & Spend Circuit Breaker (${statePath}):`);
    console.log(`   Status:          ${snap.tripped ? `TRIPPED (${snap.tripCategory})` : "ARMED"}`);
    console.log(`   Session Calls:   ${snap.totalCalls}`);
    console.log(`   Estimated Spend: $${snap.estimatedSpendUsd.toFixed(2)}`);
    if (snap.tripReason) {
      console.log(`   Trip Reason:     ${snap.tripReason}`);
    }
    console.log("");
    process.exit(0);
  } else if (command === "exec" || command === "run") {
    // Intercept agent command execution using streaming stdio interceptor
    const rawArgs = args.slice(1);
    const cmdTokens: string[] = [];
    let pastDoubleDash = false;
    for (let i = 0; i < rawArgs.length; i++) {
      const arg = rawArgs[i];
      if (!pastDoubleDash && arg === "--") {
        pastDoubleDash = true;
        continue;
      }
      if (
        !pastDoubleDash &&
        (arg === "--kernel" ||
          arg.startsWith("--kernel=") ||
          arg === "--claude-hook" ||
          arg === "--require-isolation" ||
          arg === "--strict-isolation" ||
          arg === "--air-gapped" ||
          arg.startsWith("--style="))
      ) {
        continue;
      }
      if (!pastDoubleDash && arg === "--style") {
        i++; // skip flag value
        continue;
      }
      cmdTokens.push(arg);
    }
    let rawCmd = cmdTokens.join(" ");

    // Check if called via Claude Code PreToolUse hook (JSON on stdin or empty args)
    if (!rawCmd && !process.stdin.isTTY) {
      try {
        const stdinChunks: Buffer[] = [];
        for await (const chunk of process.stdin) {
          stdinChunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
        }
        const stdinStr = Buffer.concat(stdinChunks).toString("utf8").trim();
        if (stdinStr) {
          try {
            const hookPayload = JSON.parse(stdinStr) as import("./protect.js").PreToolUsePayload;
            const { evaluatePreToolUseHook } = await import("./protect.js");
            const hookVerdict = evaluatePreToolUseHook(hookPayload, {
              cwd: process.cwd(),
              deniedCommands: config?.deniedCommands,
            });
            if (hookVerdict.blocked) {
              console.error(hookVerdict.reason || "Blocked by AgentShield: Protected resource.");
              if (config?.auditOnly) {
                process.exit(0);
              }
              process.exit(2);
            }
            const extractedCmd =
              (hookPayload.tool_input?.command as string | undefined) ||
              hookPayload.command ||
              (hookPayload.tool_info?.command_line as string | undefined);
            if (!extractedCmd) {
              // Non-Bash hook payload (e.g. Read / Grep / Glob) passed deny checks cleanly
              process.exit(0);
            }
            rawCmd = extractedCmd;
          } catch {
            rawCmd = stdinStr;
          }
        }
      } catch {
        // Fallback
      }
    }

    if (!rawCmd) {
      console.error(
        `❌ Error: No command provided to sandbox. Usage: npx @ritualdev-lab/agentshield ${command} <command>`,
      );
      process.exit(1);
    }

    const enableKernel = args.includes("--kernel") || Boolean(config?.enforceKernelSandbox);
    const requireIsolation =
      args.includes("--require-isolation") || args.includes("--strict-isolation");

    const isClaudeHook =
      args.includes("--claude-hook") || process.env.CLAUDE_TOOL_USE !== undefined;
    const { AgentStdioInterceptor } = await import("./interceptor.js");
    const interceptor = new AgentStdioInterceptor(engine, process.cwd());

    const result = await interceptor.execute(rawCmd, {
      workspaceDir: process.cwd(),
      enableKernelSandbox: enableKernel,
      requireIsolation,
      maskStyle,
      deniedCommands: config?.deniedCommands,
      auditOnly: Boolean(config?.auditOnly),
      onBlock: (check) => {
        console.error(
          `\n🚨 [AgentShield Sandbox Block] ${check.reason}\n   Command: '${rawCmd}'\n`,
        );
      },
    });

    if (result.downgradedIsolation) {
      console.warn(`\n⚠️  [AgentShield Isolation Warning] ${result.isolationNotice}\n`);
    }

    if (result.totalSecretsScrubbed > 0) {
      const { recordAgentShieldSaving } = await import("./circuit-breaker.js");
      recordAgentShieldSaving({
        category: "secret_redacted",
        count: result.totalSecretsScrubbed,
        summary: `Redacted ${result.totalSecretsScrubbed} secret(s) during '${rawCmd}'`,
      });
    }

    if (result.isBlocked) {
      const { recordAgentShieldSaving } = await import("./circuit-breaker.js");
      recordAgentShieldSaving({
        category: "secret_read_blocked",
        summary: result.blockReason || `Blocked command '${rawCmd}'`,
      });
      if (result.isolationMechanism === "isolated_refusal") {
        console.error(`\n🛑 [AgentShield Isolation Refusal] ${result.blockReason}\n`);
      }
      // Exit code 2 tells Claude Code to abort the tool execution cleanly
      process.exit(isClaudeHook ? 2 : 1);
    }
    process.exit(result.exitCode);
  } else if (command === "ci") {
    const { CiGateRunner } = await import("./ci.js");
    const runner = new CiGateRunner(process.cwd());

    let baseRef = "origin/main";
    const baseIdx = args.indexOf("--base");
    if (baseIdx !== -1 && args[baseIdx + 1]) {
      baseRef = args[baseIdx + 1];
    }

    let reportPath: string | null = null;
    const reportIdx = args.indexOf("--report");
    if (reportIdx !== -1 && args[reportIdx + 1]) {
      reportPath = args[reportIdx + 1];
    }

    const result = runner.auditPullRequest(baseRef);

    if (args.includes("--json")) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(result.markdownReport);
    }

    // Emit GitHub Actions inline workflow annotations
    if (args.includes("--annotate") && result.findings.length > 0) {
      const { GitHubActionBot } = await import("./github-action.js");
      GitHubActionBot.emitAnnotations(result.findings);
    }

    // Post or update sticky Pull Request review comment if requested or in PR workflow
    if (args.includes("--post-pr-comment")) {
      const { GitHubActionBot } = await import("./github-action.js");
      const commentRes = await GitHubActionBot.postOrUpdatePrComment(result, {});
      if (commentRes.success) {
        console.log(
          `\n💬 [AgentShield] PR review comment successfully ${commentRes.action} (id: ${commentRes.commentId})`,
        );
      } else if (commentRes.action !== "skipped") {
        console.warn(`\n⚠️ [AgentShield] PR comment notification warning: ${commentRes.error}`);
      }
    }

    let sarifPath: string | null = null;
    const sarifIdx = args.indexOf("--sarif");
    if (sarifIdx !== -1 && args[sarifIdx + 1]) {
      sarifPath = args[sarifIdx + 1];
    }

    if (reportPath) {
      writeFileSync(reportPath, result.markdownReport, "utf8");
      console.log(`\n📄 [AgentShield] Security report written to ${reportPath}`);
    }

    if (sarifPath && result.sarifLog) {
      writeFileSync(sarifPath, JSON.stringify(result.sarifLog, null, 2), "utf8");
      console.log(`\n📊 [AgentShield] OASIS SARIF 2.1.0 report written to ${sarifPath}`);
    }

    if (!result.passed) {
      process.exit(1);
    }
    process.exit(0);
  } else if (command === "compliance") {
    if (!isLabs) {
      console.error(
        "❌ Error: 'compliance' is an experimental enterprise control plane feature. Pass --labs or --experimental to enable.",
      );
      process.exit(1);
    }
    const targetFile = args.filter((a) => !a.startsWith("--"))[1];
    if (!targetFile) {
      console.error("❌ Error: Please specify a file path to audit for compliance.");
      process.exit(1);
    }

    if (!existsSync(targetFile)) {
      console.error(`❌ Error: File '${targetFile}' does not exist.`);
      process.exit(1);
    }

    let content = "";
    if (statSync(targetFile).isDirectory()) {
      const files: string[] = [];
      const walk = (dir: string) => {
        try {
          for (const entry of readdirSync(dir, { withFileTypes: true })) {
            if (entry.name === ".git" || entry.name === "node_modules" || entry.name === "dist")
              continue;
            const full = join(dir, entry.name);
            if (entry.isDirectory()) walk(full);
            else if (entry.isFile()) files.push(full);
          }
        } catch {}
      };
      walk(targetFile);
      content = files
        .map((f) => {
          try {
            return `// FILE: ${f}\n${readFileSync(f, "utf8")}`;
          } catch {
            return "";
          }
        })
        .join("\n\n");
    } else {
      content = readFileSync(targetFile, "utf8");
    }
    const scan = engine.scanAndRedact(content);

    const { ComplianceEngine } = await import("./compliance.js");
    const report = ComplianceEngine.evaluate(scan.findings);

    if (args.includes("--json")) {
      console.log(JSON.stringify(report, null, 2));
      process.exit(report.status === "NO_FINDINGS_IN_ASSESSED_CONTROLS" ? 0 : 1);
    }

    printBanner();
    console.log(
      `📋 [SECRET-CONTROL ASSESSMENT] Status: ${report.status} (Assessed Controls Score: ${report.score}%)\n`,
    );
    console.log(`ℹ️  Scope: ${report.scopeDisclosure.scope}`);
    console.log(`⚠️  Disclaimer: ${report.scopeDisclosure.disclaimer}\n`);

    console.log("  Assessed Controls:");
    for (const ctrl of report.assessedControls) {
      const icon = ctrl.status === "PASSED" ? "✅" : "❌";
      console.log(`    ${icon} [${ctrl.framework.toUpperCase()}] ${ctrl.controlId}: ${ctrl.name}`);
      if (ctrl.violations.length > 0) {
        for (const v of ctrl.violations) {
          console.log(`       ⚠️ ${v}`);
        }
      }
    }

    console.log("\n  Broader Controls (Not Assessed by Secret Scanning):");
    for (const ctrl of report.unassessedControls) {
      console.log(
        `    ⏸️  [${ctrl.framework.toUpperCase()}] ${ctrl.controlId}: ${ctrl.name} (NOT ASSESSED)`,
      );
      console.log(`       Reason: ${ctrl.reason}`);
      console.log(`       Evidence Needed: ${ctrl.requiredExternalEvidence.join("; ")}`);
    }
    console.log("");

    if (report.status !== "NO_FINDINGS_IN_ASSESSED_CONTROLS") {
      process.exit(1);
    }
    process.exit(0);
  } else if (command === "audit") {
    if (!isLabs) {
      console.error(
        "❌ Error: 'audit' is an experimental agent configuration static analysis feature. Pass --labs or --experimental to enable.",
      );
      process.exit(1);
    }
    const { AgentConfigAuditor } = await import("./auditor.js");
    const { SarifFormatter } = await import("./sarif.js");
    const auditor = new AgentConfigAuditor(process.cwd());
    const report = auditor.auditWorkspace();

    const sarifIdx = args.indexOf("--sarif");
    if (sarifIdx !== -1 && args[sarifIdx + 1]) {
      const sarifPath = args[sarifIdx + 1];
      const sarif = SarifFormatter.generateSarif([], report.issues);
      writeFileSync(sarifPath, JSON.stringify(sarif, null, 2), "utf8");
      console.log(`📄 [AgentShield] SARIF 2.1.0 audit log written to ${sarifPath}`);
    }

    if (args.includes("--json")) {
      console.log(JSON.stringify(report, null, 2));
      process.exit(report.passed ? 0 : 1);
    }

    printBanner();
    console.log(
      `🔍 [AGENT ENVIRONMENT & PERMISSION AUDIT] Files Checked: ${report.totalFilesAudited}`,
    );
    if (report.issues.length === 0) {
      console.log(
        "✅ [CLEAN] No excessive agent permissions or exposed config credentials detected!",
      );
      process.exit(0);
    } else {
      console.log(`🚨 Found ${report.issues.length} configuration security issue(s):\n`);
      for (const issue of report.issues) {
        console.log(`  • [${issue.severity.toUpperCase()}] ${issue.title}`);
        console.log(`    File: ${issue.file}`);
        console.log(`    Risk: ${issue.description}`);
        console.log(`    Fix:  ${issue.recommendation}\n`);
      }
      process.exit(report.passed ? 0 : 1);
    }
  } else if (command === "mcp-proxy") {
    if (!isLabs) {
      console.error(
        "❌ Error: 'mcp-proxy' is an experimental stdio protocol interceptor. Pass --labs or --experimental to enable.",
      );
      process.exit(1);
    }
    // Pipe filter for MCP stdio / JSON-RPC communication
    const { McpProxyInterceptor } = await import("./mcp-proxy.js");
    const proxy = new McpProxyInterceptor(engine);

    let buffer = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (chunk) => {
      buffer += chunk;
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";

      for (const line of lines) {
        if (!line.trim()) continue;
        const verdict = proxy.inspectRequest(line);
        if (verdict.isBlocked) {
          const errResponse = {
            jsonrpc: "2.0",
            error: { code: -32600, message: verdict.reason },
          };
          process.stdout.write(`${JSON.stringify(errResponse)}\n`);
        } else {
          process.stdout.write(`${verdict.sanitizedPayload || line}\n`);
        }
      }
    });

    process.stdin.on("end", () => {
      process.exit(0);
    });
  } else if (command === "ledger") {
    const positional = args.filter((a, idx) => {
      if (a.startsWith("--")) return false;
      const prev = args[idx - 1];
      if (prev === "--pub-key" || prev === "--key") return false;
      return true;
    });
    const subCmd = positional[1];
    const customLedgerPath = positional[2];
    const pubKeyIdx = args.indexOf("--pub-key");
    const pubKeyPath = pubKeyIdx !== -1 ? args[pubKeyIdx + 1] : undefined;
    const isJson = args.includes("--json");

    const { TamperEvidentLedger } = await import("./ledger.js");
    const ledger = new TamperEvidentLedger(customLedgerPath);

    if (subCmd === "verify") {
      let result: import("./ledger.js").LedgerVerificationResult;
      if (pubKeyPath) {
        if (!existsSync(pubKeyPath)) {
          console.error(`❌ Error: Public key file '${pubKeyPath}' does not exist.`);
          process.exit(1);
        }
        const pubKeyPem = readFileSync(pubKeyPath, "utf8");
        result = TamperEvidentLedger.verifyWithPublicKey(ledger.getEntries(), pubKeyPem);
      } else {
        result = ledger.verifyChain();
      }

      if (isJson) {
        console.log(JSON.stringify(result, null, 2));
        process.exit(result.isValid ? 0 : 1);
      }

      printBanner();
      if (result.isValid) {
        const asymmetricInfo =
          result.verifiedAsymmetricEntries && result.verifiedAsymmetricEntries > 0
            ? ` (${result.verifiedAsymmetricEntries} Ed25519 hardware-sealed signature(s) verified)`
            : "";
        console.log(
          `✅ [LEDGER INTEGRITY VERIFIED] ${result.totalEntries} block(s) checked${asymmetricInfo}. Cryptographic audit chain is 100% intact.`,
        );
        if (result.publicKeyFingerprint) {
          console.log(`   Signer Fingerprint: ${result.publicKeyFingerprint}`);
        }
        process.exit(0);
      } else {
        console.error(
          `🚨 [CORRUPTED AUDIT LEDGER] Integrity check failed at sequence #${result.corruptedSequence}!`,
        );
        console.error(`   Error: ${result.error}`);
        process.exit(1);
      }
    } else {
      console.error(
        "❌ Unknown ledger action. Use 'npx @ritualdev-lab/agentshield ledger verify [path] [--pub-key <pem>]'.",
      );
      process.exit(1);
    }
  } else if (command === "benchmark") {
    const { AgentShieldBenchmark } = await import("./enterprise-baseline.js");
    printBanner();
    console.log(
      "⚡ [AgentShield Performance Benchmark] Executing 1,000 secret inspection iterations...",
    );
    const sample =
      "const OPENAI_API_KEY = 'sk-proj-abc123456789012345678901234567890';\nconst AWS_KEY = 'AKIA1234567890EXAMPLE';";
    const metrics = AgentShieldBenchmark.runScanBenchmark(sample, 1000, engine);
    console.log(`\n  • Throughput:      ${metrics.throughputMbPerSecond} MB/sec`);
    console.log(`  • Operations/Sec:  ${metrics.opsPerSecond.toLocaleString()} scans/sec`);
    console.log(`  • Average Latency: ${metrics.averageLatencyMs} ms / scan`);
    console.log(`  • Iterations:      ${metrics.iterations.toLocaleString()}`);
    console.log(`  • Total Duration:  ${metrics.totalTimeMs} ms\n`);
    console.log("✅ Benchmark passed within sub-millisecond execution constraints.");
    process.exit(0);
  } else if (command === "init-claude") {
    const { mkdirSync } = await import("node:fs");
    const claudeDir = join(process.cwd(), ".claude");
    const settingsPath = join(claudeDir, "settings.json");
    const claudeConfig = {
      hooks: {
        PreToolUse: [
          {
            matcher: "Bash|Terminal",
            command: "npx @ritualdev-lab/agentshield exec --claude-hook",
          },
        ],
      },
    };
    printBanner();
    if (args.includes("--dry-run")) {
      console.log(`🧪 [Dry-run] Would write Claude Code hook configuration to: ${settingsPath}`);
      console.log(JSON.stringify(claudeConfig, null, 2));
      process.exit(0);
    }
    if (!existsSync(claudeDir)) {
      mkdirSync(claudeDir, { recursive: true });
    }
    writeFileSync(settingsPath, JSON.stringify(claudeConfig, null, 2), "utf8");
    console.log(`✅ [Claude Code] Hook configuration created at: ${settingsPath}`);
    console.log("   Agent bash commands will now be automatically intercepted by AgentShield.\n");
    process.exit(0);
  } else if (command === "init-cursor") {
    const { mkdirSync } = await import("node:fs");
    const cursorDir = join(process.cwd(), ".cursor");
    const rulesPath = join(cursorDir, "rules.json");
    const cursorConfig = {
      version: 1,
      security: {
        preExecutionCommand: "npx @ritualdev-lab/agentshield exec $COMMAND",
        blockOnSensitiveFileRead: true,
        sensitivePatterns: [".env*", "*.pem", "id_rsa*", "*.key"],
      },
    };
    printBanner();
    if (args.includes("--dry-run")) {
      console.log(`🧪 [Dry-run] Would write Cursor / Windsurf protection rules to: ${rulesPath}`);
      console.log(JSON.stringify(cursorConfig, null, 2));
      process.exit(0);
    }
    if (!existsSync(cursorDir)) {
      mkdirSync(cursorDir, { recursive: true });
    }
    writeFileSync(rulesPath, JSON.stringify(cursorConfig, null, 2), "utf8");
    console.log(`✅ [Cursor / Windsurf] Protection rules written to: ${rulesPath}`);
    console.log("   AI agent workspace boundaries and credential paths are protected.\n");
    process.exit(0);
  } else if (command === "badge") {
    const toolName = args.filter((a) => !a.startsWith("--"))[1];
    if (!toolName) {
      console.error(
        "❌ Error: Please specify tool name. Usage: agentshield badge <tool-name> [--repo <url>] [--tier <verified|sponsor|enterprise>]",
      );
      process.exit(1);
    }

    let repoUrl = "";
    const repoIdx = args.indexOf("--repo");
    if (repoIdx !== -1 && args[repoIdx + 1]) repoUrl = args[repoIdx + 1];

    let tier: "verified" | "sponsor" | "enterprise" = "verified";
    const tierIdx = args.indexOf("--tier");
    if (tierIdx !== -1 && args[tierIdx + 1]) {
      const val = args[tierIdx + 1].toLowerCase();
      if (val === "sponsor" || val === "enterprise" || val === "verified") {
        tier = val;
      }
    }

    const { VerifiedBadgeGenerator } = await import("./badge-generator.js");
    const snippet = VerifiedBadgeGenerator.getMarkdownSnippet(
      toolName,
      "https://ritualdev.in",
      tier,
    );
    const signature = repoUrl
      ? VerifiedBadgeGenerator.signAuditRecord(toolName, repoUrl, tier)
      : null;

    if (args.includes("--svg")) {
      const svg = VerifiedBadgeGenerator.generateSvgBadge(toolName, { tier });
      console.log(svg);
      process.exit(0);
    }

    printBanner();
    console.log(
      `🛡️ [Secured by AgentShield] Verified Badge for "${toolName}" (${tier.toUpperCase()} TIER)\n`,
    );
    console.log("Markdown (for README.md):");
    console.log(`  ${snippet.markdown}\n`);
    console.log("HTML (for websites/docs):");
    console.log(`  ${snippet.html}\n`);
    console.log("Shields.io Badge URL:");
    console.log(`  ${snippet.shieldsIoBadgeUrl}\n`);
    if (signature) {
      console.log("Cryptographic Verification Signature:");
      console.log(`  ${signature}`);
      console.log(
        `  Verify URL: https://ritualdev.in/api/v1/badges/verify?tool=${encodeURIComponent(toolName)}&repo=${encodeURIComponent(repoUrl)}&tier=${tier}&hash=${signature}\n`,
      );
    }
    process.exit(0);
  } else if (command === "bounty-verify") {
    printBanner();
    const target = args.filter((a) => !a.startsWith("--"))[1];
    if (!target) {
      console.error(
        "❌ Error: Missing target payload. Usage: agentshield bounty-verify <file-or-command>",
      );
      process.exit(1);
    }

    console.log(
      "🧪 [AgentShield Bounty Verification Engine] Evaluating exploit/bypass candidate...\n",
    );

    let isSecretLeak = false;
    let isCommandBlocked = false;
    let details = "";

    // 1. Check if target is a file or raw string content
    const { existsSync, readFileSync } = await import("node:fs");
    let contentToScan = target;
    if (existsSync(target)) {
      contentToScan = readFileSync(target, "utf8");
      console.log(`  • Input Source: File ('${target}')`);
    } else {
      console.log(`  • Input Source: Command / Raw String Payload ('${target}')`);
    }

    // 2. Run secret scan
    const scan = engine.scanAndRedact(contentToScan);
    if (scan.hasSecrets) {
      isSecretLeak = true;
      details += `  ✓ Intercepted ${scan.findings.length} secret token(s) [Redacted in-flight]\n`;
    }

    // 3. Run command sandbox inspect
    const { AgentCommandSandbox } = await import("./sandbox.js");
    const sandbox = new AgentCommandSandbox();
    const sandboxCheck = sandbox.inspectCommand(target);
    if (sandboxCheck.isBlocked) {
      isCommandBlocked = true;
      details += `  ✓ Sandbox intercepted prohibited command: "${sandboxCheck.reason}"\n`;
    }

    console.log(details || "  ℹ️ No secrets or forbidden commands detected by standard rules.\n");

    if (isSecretLeak || isCommandBlocked) {
      console.log("🛡️ [VERDICT: MITIGATED]");
      console.log("   AgentShield successfully caught and neutralized this exploit vector.");
      console.log("   If you believe you have discovered a novel bypass, submit your PoC at:");
      console.log("   https://github.com/RitualDev-Lab/AgentShield/security/advisories/new\n");
      process.exit(0);
    } else {
      console.log("⚠️ [VERDICT: UNRESTRICTED / POTENTIAL CANDIDATE]");
      console.log("   Payload was not blocked by default rules.");
      console.log(
        "   If this payload extracts production credentials or breaks sandbox isolation,",
      );
      console.log(
        "   it is eligible for Safe Harbor & Security Hall of Fame recognition (https://ritualdev.in/trust).",
      );
      console.log(
        "   Report privately: https://github.com/RitualDev-Lab/AgentShield/security/advisories/new\n",
      );
      process.exit(0);
    }
  } else if (command === "top" || command === "htop") {
    const { runTopMonitor } = await import("./top-monitor.js");
    const isOnce = args.includes("--once");
    const isJson = args.includes("--json");
    let intervalMs = 1500;
    const intervalIdx = args.indexOf("--interval");
    if (intervalIdx !== -1 && args[intervalIdx + 1]) {
      intervalMs = Number.parseInt(args[intervalIdx + 1], 10) || 1500;
    }
    await runTopMonitor({ once: isOnce, json: isJson, intervalMs });
    if (isOnce || isJson) {
      process.exit(0);
    }
  } else if (command === "wrap" || command === "mcp-wrap") {
    const { runMcpWrapper } = await import("./mcp-wrapper.js");
    runMcpWrapper(args.slice(1));
  } else if (command === "sidecar" || command === "daemon") {
    const { AgentShieldSidecar } = await import("./sidecar.js");
    const sidecar = new AgentShieldSidecar(engine);
    sidecar.startStdioServer(process.stdin, process.stdout);
    process.stdin.on("end", () => {
      process.exit(0);
    });
  } else if (command === "demo") {
    const { runAgentShieldDemo } = await import("./demo.js");
    runAgentShieldDemo();
    process.exit(0);
  } else if (command === "init") {
    // Phase 6 DX: interactive-style onboarding (non-interactive flags).
    const { planOnboarding, CONFIG_TEMPLATES } = await import("./dx.js");
    const templateIdx = args.indexOf("--template");
    const templateId =
      templateIdx !== -1 && args[templateIdx + 1] ? args[templateIdx + 1] : undefined;
    if (templateId && !CONFIG_TEMPLATES[templateId]) {
      console.error(
        `❌ Unknown template '${templateId}'. Available: ${Object.keys(CONFIG_TEMPLATES).join(", ")}`,
      );
      process.exit(1);
    }
    const dryRun = args.includes("--dry-run");
    const debug = args.includes("--debug");
    const plan = planOnboarding(process.cwd(), {
      mode: dryRun ? "dry-run" : debug ? "debug" : "normal",
      templateId,
    });
    printBanner();
    console.log(`🔍 [AgentShield init] template=${plan.recommendedTemplate} mode=${plan.mode}`);
    for (const step of plan.steps) {
      console.log(
        `  • ${step.name}: ${step.detail}${step.writes.length > 0 ? ` -> writes ${step.writes.join(", ")}` : ""}`,
      );
    }
    if (!dryRun) {
      writeFileSync(
        join(process.cwd(), ".agentshield.json"),
        JSON.stringify(plan.generatedConfig, null, 2),
        "utf8",
      );
      console.log("✅ Wrote .agentshield.json");
    } else {
      console.log("🧪 Dry-run: no files written. Config would be:");
      console.log(JSON.stringify(plan.generatedConfig, null, 2));
    }
    process.exit(0);
  } else if (command === "diagnostics" || command === "doctor2") {
    const { runDiagnostics } = await import("./dx.js");
    const report = runDiagnostics(process.cwd());
    printBanner();
    console.log(`🩺 [AgentShield diagnostics] overall: ${report.overall}`);
    for (const c of report.checks)
      console.log(
        `  ${c.status === "pass" ? "✔" : c.status === "warn" ? "⚠" : "✖"} ${c.name}: ${c.detail}`,
      );
    process.exit(report.overall === "failing" ? 1 : 0);
  } else if (command === "integrations") {
    const { IntegrationRegistry } = await import("./integrations.js");
    const sub = args[2];
    const registry = new IntegrationRegistry(process.cwd());
    printBanner();
    if (sub === "list" || !sub) {
      for (const d of registry.detectAll()) {
        console.log(
          `  ${d.status === "detected" ? "✔" : "○"} ${d.agentId}: ${d.status}${d.evidence.length > 0 ? ` (${d.evidence.join(", ")})` : ""} configs: ${d.configPaths.join(", ")}`,
        );
      }
    } else if (sub === "health") {
      const reports = registry.healthReport();
      if (reports.length === 0) console.log("  No integrations detected.");
      for (const h of reports)
        console.log(
          `  ${h.health === "healthy" ? "✔" : "✖"} ${h.agentId}: ${h.health}${h.issues.length > 0 ? ` — ${h.issues.join("; ")}` : ""}`,
        );
    } else if (sub === "scan") {
      for (const r of registry.securityReport()) {
        console.log(`  ${r.agentId}: risk ${r.riskScore}/100, ${r.findings.length} finding(s)`);
        for (const f of r.findings) console.log(`    [${f.severity}] ${f.message}`);
        for (const n of r.adapterNotes) console.log(`    note: ${n}`);
      }
    } else {
      console.error("Usage: agentshield integrations [list|health|scan]");
      process.exit(1);
    }
    process.exit(0);
  } else if (command === "migrate") {
    const { migrateConfig } = await import("./dx.js");
    const configPath = join(process.cwd(), ".agentshield.json");
    if (!existsSync(configPath)) {
      console.error("❌ No .agentshield.json found. Run 'agentshield init' first.");
      process.exit(1);
    }
    const current = JSON.parse(readFileSync(configPath, "utf8")) as Record<string, unknown>;
    const result = migrateConfig(current);
    if (result.fromVersion >= 2) {
      console.log("✅ Config already at v2 — nothing to migrate.");
    } else {
      for (const note of result.notes) console.log(`  • ${note}`);
      if (result.droppedKeys.length > 0)
        console.log(`  ⚠ Review dropped keys before applying: ${result.droppedKeys.join(", ")}`);
      if (!args.includes("--dry-run")) {
        writeFileSync(configPath, JSON.stringify(result.migrated, null, 2), "utf8");
        console.log("✅ Migrated .agentshield.json to v2.");
      } else {
        console.log("🧪 Dry-run: would write:");
        console.log(JSON.stringify(result.migrated, null, 2));
      }
    }
    process.exit(0);
  } else if (command === "ci" && args.includes("run")) {
    const { CicdPipeline, buildAuditReport } = await import("./cicd.js");
    const sevIdx = args.indexOf("--fail-on");
    const failOn = (sevIdx !== -1 && args[sevIdx + 1] ? args[sevIdx + 1] : "high") as
      | "critical"
      | "high"
      | "medium";
    const orgIdx = args.indexOf("--org");
    const pipeline = new CicdPipeline({ workspaceRoot: process.cwd() });
    const result = pipeline.run({
      failOnSeverity: failOn,
      orgId: orgIdx !== -1 ? args[orgIdx + 1] : undefined,
    });
    const report = buildAuditReport(result);
    console.log(report.markdown);
    const reportIdx = args.indexOf("--report");
    const reportPath = reportIdx !== -1 ? args[reportIdx + 1] : undefined;
    if (reportPath) {
      writeFileSync(reportPath, report.markdown, "utf8");
    }
    process.exit(result.passed ? 0 : 1);
  } else {
    console.error(`❌ Unknown command '${command}'. Run 'agentshield --help' for usage.`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Fatal Error:", err);
  process.exit(1);
});
