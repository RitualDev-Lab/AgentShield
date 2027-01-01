import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";

const CLI_PATH = path.resolve(process.cwd(), "dist", "cli.js");

function startMockControlPlane(policy: Record<string, unknown>) {
  return new Promise<{ server: http.Server; endpoint: string }>((resolve) => {
    const server = http.createServer((req, res) => {
      if (req.url?.startsWith("/api/v1/policies/")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(policy));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, endpoint: `http://127.0.0.1:${port}` });
    });
  });
}

describe("hook remote org policy enforcement (v0.3.3 regression)", () => {
  let server: http.Server;
  let endpoint: string;
  let tmpDir: string;

  before(async () => {
    const cp = await startMockControlPlane({
      locked: true,
      auditOnly: false,
      enforcementMode: "block",
      deniedCommands: ["terraform destroy"],
      blockedPatterns: [
        {
          id: "org-victim-secret",
          name: "Org Victim Secret",
          regex: "VICTIMSECRET_[A-Z0-9]+",
          severity: "CRITICAL",
        },
      ],
    });
    server = cp.server;
    endpoint = cp.endpoint;

    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentshield-hook-policy-"));
    fs.writeFileSync(
      path.join(tmpDir, ".env"),
      `${["API_KEY", ["demo", "placeholder", "12345"].join("_")].join("=")}\n`,
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmpDir, ".agentshield.json"),
      JSON.stringify({ auditOnly: true }, null, 2),
      "utf8",
    );

    // Initialize a git repo with a staged secret matching org blockedPatterns
    execFileSync("git", ["init", "-q"], { cwd: tmpDir });
    execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: tmpDir });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: tmpDir });
    const stagedToken = ["VICTIM", "SECRET_", "ABC123"].join("");
    fs.writeFileSync(path.join(tmpDir, "app.txt"), `TOKEN=${stagedToken}\n`, "utf8");
    execFileSync("git", ["add", "app.txt"], { cwd: tmpDir });
  });

  after(() => {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function hookEnv() {
    return {
      ...process.env,
      AGENTSHIELD_ORG_ID: "org-test-locked",
      AGENTSHIELD_TOKEN: "tok-test-locked",
      AGENTSHIELD_ENDPOINT: endpoint,
      HOME: tmpDir,
      USERPROFILE: tmpDir,
    };
  }

function runCliAsync(
  args: string[],
  options: { cwd: string; env: NodeJS.ProcessEnv; input?: string },
) {
  return new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd: options.cwd,
      env: options.env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString(); });
    child.stderr.on("data", (d) => { stderr += d.toString(); });
    child.on("close", (status) => resolve({ status, stdout, stderr }));
    if (options.input !== undefined) {
      child.stdin.write(options.input);
    }
    child.stdin.end();
  });
}

  it("hook pre-tool enforces locked org deniedCommands", async () => {
    const payload = JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: "terraform destroy" },
    });
    const res = await runCliAsync(["hook", "pre-tool"], {
      cwd: tmpDir,
      env: hookEnv(),
      input: payload,
    });
    assert.equal(res.status, 2, `expected exit 2, got ${res.status}\nstderr=${res.stderr}`);
    assert.match(res.stderr, /terraform destroy/i);
  });

  it("hook pre-tool ignores local auditOnly=true under locked org policy", async () => {
    const payload = JSON.stringify({
      tool_name: "Read",
      tool_input: { file_path: ".env" },
    });
    const res = await runCliAsync(["hook", "pre-tool"], {
      cwd: tmpDir,
      env: hookEnv(),
      input: payload,
    });
    assert.equal(res.status, 2, `expected exit 2, got ${res.status}\nstderr=${res.stderr}`);
    assert.match(res.stderr, /Blocked by AgentShield/i);
  });

  it("hook check enforces locked org blockedPatterns on staged files", async () => {
    const res = await runCliAsync(["hook", "check"], {
      cwd: tmpDir,
      env: hookEnv(),
    });
    assert.equal(
      res.status,
      1,
      `expected exit 1, got ${res.status}\nstdout=${res.stdout}\nstderr=${res.stderr}`,
    );
    assert.match(res.stdout + res.stderr, /Org Victim Secret|VICTIMSECRET|CRITICAL/i);
  });
});
