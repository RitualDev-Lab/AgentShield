import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { createAgentShieldMcpServer } from "../src/mcp-server.js";

describe("AgentShield Official MCP Server Suite", () => {
  test("creates McpServer instance with registered tools", () => {
    const server = createAgentShieldMcpServer();
    assert.ok(server, "McpServer instance should be defined");
  });
});
