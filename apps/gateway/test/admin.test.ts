import { describe, expect, it } from "vitest";
import { events } from "../src/db/schema.js";
import { createContext, agentHeaders, adminHeaders, jsonResponse } from "./fixtures.js";

describe("admin audit and statistics routes", () => {
  it("lists approvals with pending as the default status", async () => {
    const { app } = await createContext();
    await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", toolName: "create_payment_link", args: { amount_inr: 200 } }) });
    const response = await app.request("/v1/approvals", { headers: adminHeaders() });
    const body = await jsonResponse(response);
    expect(response.status).toBe(200);
    expect(body.approvals).toHaveLength(1);
  });

  it("validates approval queue status", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/approvals?status=unknown", { headers: adminHeaders() });
    expect(response.status).toBe(400);
  });

  it("validates event limits", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/events?limit=201", { headers: adminHeaders() });
    expect(response.status).toBe(400);
  });

  it("returns newest events and a keyset cursor", async () => {
    const { app } = await createContext();
    for (let index = 0; index < 3; index += 1) {
      await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: `s-${index}`, toolName: "lookup_order", args: {} }) });
    }
    const firstResponse = await app.request("/v1/events?limit=2", { headers: adminHeaders() });
    const first = await jsonResponse(firstResponse);
    const firstEvents = first.events as Array<{ id: string }>;
    expect(firstEvents).toHaveLength(2);
    expect(first.nextBefore).toBeTypeOf("string");
    const secondResponse = await app.request(`/v1/events?limit=2&before=${encodeURIComponent(first.nextBefore as string)}`, { headers: adminHeaders() });
    const second = await jsonResponse(secondResponse);
    expect(second.events).toHaveLength(1);
    expect((second.events as Array<{ id: string }>)[0]?.id).not.toBe(firstEvents[0]?.id);
  });

  it("validates keyset cursors", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/events?before=bad", { headers: adminHeaders() });
    expect(response.status).toBe(400);
  });

  it("returns the documented stats shape with SQL percentiles", async () => {
    const { app } = await createContext();
    await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", toolName: "lookup_order", args: {} }) });
    const response = await app.request("/v1/stats?window=1h", { headers: adminHeaders() });
    const body = await jsonResponse(response);
    expect(response.status).toBe(200);
    expect(body.window).toBe("1h");
    expect(body.counts).toMatchObject({ allow: 1, block: 0, redact: 0, require_approval: 0 });
    expect(body.topRuleIds).toEqual([]);
    expect(body.latencyMs).toHaveProperty("p50");
    expect(body.latencyMs).toHaveProperty("p95");
  });

  it("aggregates top rule ids and block counts", async () => {
    const { app } = await createContext();
    await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", toolName: "unknown", args: {} }) });
    const response = await app.request("/v1/stats?window=24h", { headers: adminHeaders() });
    const body = await jsonResponse(response);
    expect(body.counts).toMatchObject({ block: 1 });
    expect(body.topRuleIds).toEqual([{ ruleId: "POLICY_DENY", count: 1 }]);
  });

  it("rejects unsupported stats windows", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/stats?window=30d", { headers: adminHeaders() });
    expect(response.status).toBe(400);
  });

  it("events include only safe finding fields", async () => {
    const { app, db } = await createContext();
    await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", toolName: "unknown", args: {} }) });
    const row = (await db.select().from(events))[0];
    const finding = (row?.findings as Array<Record<string, unknown>>)[0];
    expect(Object.keys(finding ?? {}).sort()).toEqual(["detector", "message", "ruleId", "score", "severity"]);
  });
});
