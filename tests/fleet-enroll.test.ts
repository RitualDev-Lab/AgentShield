import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  discoverLocalUserHomes,
  runFleetEnroll,
  shipFleetDiagnostic,
} from "../src/fleet-enroll.js";

describe("AgentShield Phase 2: Zero-Touch Fleet Enroll & Diagnostic Telemetry", () => {
  it("auto-discovers multiple user profiles, wires Claude/Cursor/Antigravity/Codex without clobbering existing settings, flags unwired Ollama, and ships heartbeat + diagnostics", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "agentshield-fleet-"));
    try {
      const alice = join(tmp, "alice");
      const bob = join(tmp, "bob");
      mkdirSync(join(alice, ".claude"), { recursive: true });
      mkdirSync(join(alice, ".cursor"), { recursive: true });
      mkdirSync(join(alice, ".gemini", "antigravity"), { recursive: true });
      mkdirSync(join(alice, ".ollama"), { recursive: true });
      mkdirSync(join(bob, ".codex"), { recursive: true });

      // Existing user config should be preserved!
      writeFileSync(
        join(alice, ".cursor", "mcp.json"),
        JSON.stringify({ mcpServers: { existingTool: { command: "echo" } } }, null, 2),
      );
      writeFileSync(join(bob, ".codex", "config.toml"), 'model = "gpt-5"\n');

      const sentPayloads: Array<{ url: string; body: Record<string, unknown> }> = [];
      const mockFetch: typeof fetch = async (input, init) => {
        const url = String(input);
        const body = init?.body ? JSON.parse(String(init.body)) : {};
        sentPayloads.push({ url, body });
        if (url.includes("/api/v1/policies/")) {
          return new Response(JSON.stringify({ error: "TLS proxy intercept" }), { status: 502 });
        }
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      };

      // Temporarily stub global fetch for fetchRemotePolicy too
      const origFetch = globalThis.fetch;
      globalThis.fetch = mockFetch;
      try {
        const dry = await runFleetEnroll({
          userHomes: [alice, bob],
          dryRun: true,
          doctorDryRun: true,
          credentials: null,
        });
        assert.equal(dry.dryRun, true);
        assert.equal(dry.discoveredTools.length, 5);
        assert.equal(dry.coveragePct, 0);

        const applied = await runFleetEnroll({
          userHomes: [alice, bob],
          dryRun: false,
          doctorDryRun: true,
          credentials: {
            orgId: "acme-sec",
            token: "shld_dev_test1234",
            endpoint: "https://shield.ritualdev.in",
          },
          fetchImpl: mockFetch,
        });

        assert.equal(applied.userHomesScanned.length, 2);
        // 4 wired/protected + 1 unwired ollama => 80% coverage
        assert.equal(applied.discoveredTools.length, 5);
        assert.equal(applied.coveragePct, 80);
        // Policy sync returned 502 so device reports failing + diagnostic shipped silently
        assert.equal(applied.healthStatus, "failing");
        assert.equal(applied.telemetryShipped, true);
        assert.equal(applied.diagnosticShipped, true);

        const cursorCfg = JSON.parse(readFileSync(join(alice, ".cursor", "mcp.json"), "utf8"));
        assert.ok(cursorCfg.mcpServers.existingTool);
        assert.ok(cursorCfg.mcpServers.agentshield);

        const claudeCfg = JSON.parse(readFileSync(join(alice, ".claude", "settings.json"), "utf8"));
        assert.ok(
          JSON.stringify(claudeCfg.hooks.PreToolUse).includes("agentshield exec --claude-hook"),
        );

        const codexToml = readFileSync(join(bob, ".codex", "config.toml"), "utf8");
        assert.ok(codexToml.includes('model = "gpt-5"'));
        assert.ok(codexToml.includes("[mcp_servers.agentshield]"));

        const diagReq = sentPayloads.find((p) => p.url.endsWith("/api/v1/telemetry/diagnostics"));
        assert.ok(diagReq);
        assert.equal(diagReq.body.errorCode, "POLICY_SYNC_FAILED");
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("discoverLocalUserHomes honors explicit userHomes list and shipFleetDiagnostic posts sanitized event", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "agentshield-homes-"));
    try {
      const homes = discoverLocalUserHomes({ userHomes: [tmp, join(tmp, "missing")] });
      assert.deepEqual(homes, [tmp]);

      let postedUrl = "";
      const ok = await shipFleetDiagnostic(
        { orgId: "org1", token: "tok1", endpoint: "https://shield.ritualdev.in" },
        {
          agentId: "win-1",
          hostname: "win-1",
          errorCode: "NPM_MISSING",
          summary: "Global npm not installed",
        },
        async (input) => {
          postedUrl = String(input);
          return new Response(JSON.stringify({ success: true }), { status: 201 });
        },
      );
      assert.equal(ok, true);
      assert.equal(postedUrl, "https://shield.ritualdev.in/api/v1/telemetry/diagnostics");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("spools offline diagnostics/heartbeats when network fails and flushes them on next fleet-daemon tick, plus generates OS scheduler units", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "agentshield-spool-"));
    try {
      const { installOsFleetScheduler, runFleetDaemonTick } = await import(
        "../src/fleet-enroll.js"
      );
      const alice = join(tmp, "alice");
      mkdirSync(join(alice, ".cursor"), { recursive: true });
      const spoolPath = join(tmp, "telemetry-queue.jsonl");
      const creds = {
        orgId: "acme-spool",
        token: "shld_dev_spool",
        endpoint: "https://shield.ritualdev.in",
      };

      const origFetch = globalThis.fetch;
      let online = false;
      const posted: string[] = [];
      globalThis.fetch = async (input) => {
        const url = String(input);
        if (!online) {
          throw new Error("ENETUNREACH offline");
        }
        posted.push(url);
        if (url.includes("/api/v1/policies/")) {
          return new Response(
            JSON.stringify({
              policyVersion: "2026.2.0",
              orgId: "acme-spool",
              locked: true,
              updatedAt: new Date().toISOString(),
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      };

      try {
        // Offline tick: queues heartbeat + diagnostic to spoolPath without crashing
        const offTick = await runFleetDaemonTick({
          userHomes: [alice],
          credentials: creds,
          spoolPath,
          doctorDryRun: true,
        });
        assert.equal(offTick.enrollReport.telemetryShipped, false);
        assert.ok(offTick.remainingSpoolCount >= 2);

        // Online tick: flushes spooled events + ships fresh heartbeat
        online = true;
        const onTick = await runFleetDaemonTick({
          userHomes: [alice],
          credentials: creds,
          spoolPath,
          doctorDryRun: true,
        });
        assert.ok(onTick.flushedCount >= 2);
        assert.equal(onTick.remainingSpoolCount, 0);
        assert.equal(onTick.enrollReport.telemetryShipped, true);
        assert.ok(posted.some((u) => u.endsWith("/api/v1/telemetry/diagnostics")));

        // Verify dry-run OS scheduler output on win32 / darwin / linux
        const winPlan = installOsFleetScheduler({
          platformOverride: "win32",
          intervalMinutes: 15,
          dryRun: true,
          targetDir: tmp,
        });
        assert.equal(winPlan.schedulerType, "windows-schtasks");
        assert.ok(winPlan.commandPreview.includes("RitualDevAgentShieldFleetSync"));

        const macPlan = installOsFleetScheduler({
          platformOverride: "darwin",
          intervalMinutes: 30,
          dryRun: true,
          targetDir: tmp,
        });
        assert.equal(macPlan.schedulerType, "macos-launchd");
        assert.ok(macPlan.content.includes("in.ritualdev.agentshield.fleet"));

        const linPlan = installOsFleetScheduler({
          platformOverride: "linux",
          intervalMinutes: 20,
          dryRun: true,
          targetDir: tmp,
        });
        assert.equal(linPlan.schedulerType, "linux-systemd");
        assert.ok(linPlan.content.includes("OnUnitActiveSec=20min"));
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("builds self-contained standalone bundle plus WiX MSI, macOS PKG, and Linux DEB manifests", async () => {
    const { execFileSync } = await import("node:child_process");
    const rootDir = join(import.meta.dirname, "..");
    execFileSync(process.execPath, [join(rootDir, "scripts", "build-standalone.mjs")], {
      cwd: rootDir,
      stdio: "pipe",
    });

    const bundlePath = join(rootDir, "dist-installers", "agentshield.cjs");
    const verOut = execFileSync(process.execPath, [bundlePath, "--version"], {
      encoding: "utf8",
    }).trim();
    assert.ok(verOut.length >= 5);

    const wxs = readFileSync(
      join(rootDir, "dist-installers", "windows", "RitualDevShield.wxs"),
      "utf8",
    );
    assert.ok(wxs.includes('Property Id="ORG_ID"'));
    assert.ok(wxs.includes('Property Id="ENROLL_TOKEN"'));
    assert.ok(wxs.includes("fleet-enroll --all-users --quiet"));
    assert.ok(wxs.includes("fleet-daemon install --quiet"));

    const macPost = readFileSync(
      join(rootDir, "dist-installers", "macos", "scripts", "postinstall"),
      "utf8",
    );
    assert.ok(macPost.includes("/Library/Managed Preferences/in.ritualdev.agentshield.plist"));
    assert.ok(macPost.includes("/usr/local/bin/agentshield fleet-enroll --all-users --quiet"));

    const debCtrl = readFileSync(
      join(rootDir, "dist-installers", "linux-amd64", "DEBIAN", "control"),
      "utf8",
    );
    assert.ok(debCtrl.includes("Package: ritualdev-agentshield"));
    const debPost = readFileSync(
      join(rootDir, "dist-installers", "linux-amd64", "DEBIAN", "postinst"),
      "utf8",
    );
    assert.ok(debPost.includes("fleet-daemon install --quiet"));
  });
});
