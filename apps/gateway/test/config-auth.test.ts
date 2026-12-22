import { describe, expect, it } from "vitest";
import { loadConfig, parseAgentKeys } from "../src/config.js";
import { authenticateKey } from "../src/auth.js";
import { events } from "../src/db/schema.js";
import { createContext, agentHeaders, adminHeaders, agentKey, otherAgentKey, adminKey, jsonResponse } from "./fixtures.js";

describe("configuration and key authentication", () => {
  it("parses multiple agent key pairs", () => {
    expect([...parseAgentKeys(`a:${agentKey},b:${otherAgentKey}`)]).toEqual([["a", agentKey], ["b", otherAgentKey]]);
  });

  it("rejects empty agent keys", () => {
    expect(() => parseAgentKeys("agent:")).toThrow(/must not be empty/u);
  });

  it("rejects short agent keys", () => {
    expect(() => parseAgentKeys("agent:short")).toThrow(/at least 24/u);
  });

  it("rejects duplicate agent ids", () => {
    expect(() => parseAgentKeys(`agent:${agentKey},agent:${otherAgentKey}`)).toThrow(/Duplicate agent id/u);
  });

  it("rejects malformed key entries", () => {
    expect(() => parseAgentKeys(`agent-${agentKey}`)).toThrow(/agentId:key/u);
  });

  it("loads documented defaults", () => {
    const config = loadConfig({ AGENTSHIELD_AGENT_KEYS: `bot:${agentKey}`, AGENTSHIELD_ADMIN_KEY: adminKey });
    expect(config.policyPath).toBe("./policy.yaml");
    expect(config.pgliteDir).toBe("./.data/pglite");
    expect(config.port).toBe(8787);
    expect(config.agentKeys.get("bot")).toBe(agentKey);
  });

  it("rejects admin keys shorter than 24 characters", () => {
    expect(() => loadConfig({ AGENTSHIELD_AGENT_KEYS: `bot:${agentKey}`, AGENTSHIELD_ADMIN_KEY: "short" })).toThrow(/AGENTSHIELD_ADMIN_KEY/u);
  });

  it("identifies an agent only from its matching API key", async () => {
    const agents = new Map([["support-bot", agentKey]]);
    await expect(authenticateKey(agentKey, agents, adminKey)).resolves.toEqual({ kind: "agent", agentId: "support-bot" });
    await expect(authenticateKey("invalid-key", agents, adminKey)).resolves.toEqual({ kind: "invalid" });
  });

  it("returns 401 for missing agent credentials", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", body: "{}" });
    expect(response.status).toBe(401);
  });

  it("returns 401 for invalid agent credentials", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders("bad-key"), body: "{}" });
    expect(response.status).toBe(401);
  });

  it("does not let an agent access admin routes", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/events", { headers: agentHeaders() });
    expect(response.status).toBe(403);
  });

  it("does not let an admin use the agent-only tool endpoint", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: adminHeaders(), body: "{}" });
    expect(response.status).toBe(403);
  });

  it("rejects an agentId field instead of trusting request identity", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ agentId: "other-agent", sessionId: "s", toolName: "lookup_order", args: {} }) });
    expect(response.status).toBe(400);
    expect((await jsonResponse(response)).error).toBeDefined();
  });

  it("writes the key-derived agent id to audit rows", async () => {
    const { app, db } = await createContext();
    await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", toolName: "lookup_order", args: {} }) });
    const rows = await db.select().from(events);
    expect(rows[0]?.agentId).toBe("support-bot");
  });
});
