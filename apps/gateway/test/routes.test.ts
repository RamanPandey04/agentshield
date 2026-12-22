import { describe, expect, it } from "vitest";
import { approvals, events } from "../src/db/schema.js";
import { createContext, agentHeaders, adminHeaders, agentKey, otherAgentKey, jsonResponse } from "./fixtures.js";

describe("gateway validation and tool routes", () => {
  it("returns a uniform 404 response for unknown paths", async () => {
    const { app } = await createContext();
    const response = await app.request("/not-a-route");
    expect(response.status).toBe(404);
    expect(await jsonResponse(response)).toEqual({ error: { code: "NOT_FOUND", message: "Route was not found" } });
  });

  it("rejects malformed tool call bodies", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", args: {} }) });
    expect(response.status).toBe(400);
  });

  it("rejects malformed result bodies", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-results/scan", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s", toolName: "lookup_order", content: "hello", trust: "maybe" }) });
    expect(response.status).toBe(400);
  });

  it("rejects invalid JSON with a uniform error", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: "{" });
    expect(response.status).toBe(400);
    expect((await jsonResponse(response)).error).toBeDefined();
  });

  it("rejects request bodies over one megabyte", async () => {
    const { app } = await createContext();
    const body = JSON.stringify({ sessionId: "s", toolName: "lookup_order", args: { huge: "x".repeat(1024 * 1024) } });
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body });
    expect(response.status).toBe(413);
    expect((await jsonResponse(response)).error).toBeDefined();
  });

  it("checks health with a live database", async () => {
    const { app } = await createContext();
    const response = await app.request("/health");
    expect(response.status).toBe(200);
    expect(await jsonResponse(response)).toEqual({ status: "ok" });
  });

  it("allows a policy-approved call and writes an event", async () => {
    const { app, db } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "lookup_order", args: {} }) });
    const body = await jsonResponse(response);
    expect(response.status).toBe(200);
    expect(body.decision).toBe("allow");
    expect(body.eventId).toBeTypeOf("string");
    const rows = await db.select().from(events);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.kind).toBe("tool_call");
    expect(rows[0]?.latencyMs).toBeGreaterThanOrEqual(0);
  });

  it("blocks unknown tools", async () => {
    const { app, db } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "delete_everything", args: {} }) });
    expect((await jsonResponse(response)).decision).toBe("block");
    const rows = await db.select().from(events);
    expect(rows[0]?.ruleIds).toContain("POLICY_DENY");
  });

  it("blocks a secret in tool args and never stores the secret", async () => {
    const { app, db } = await createContext();
    const secret = "sk-test-0123456789abcdefghijklmnop";
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "lookup_order", args: { note: secret } }) });
    expect((await jsonResponse(response)).decision).toBe("block");
    const rows = await db.select().from(events);
    expect(JSON.stringify(rows)).not.toContain(secret);
  });

  it("uses the per-key agent identity for tool results as well", async () => {
    const { app, db } = await createContext();
    await app.request("/v1/tool-results/scan", { method: "POST", headers: agentHeaders(otherAgentKey), body: JSON.stringify({ sessionId: "s1", toolName: "lookup_order", content: "ok", trust: "trusted" }) });
    const rows = await db.select().from(events);
    expect(rows[0]?.agentId).toBe("other-agent");
  });

  it("returns scanned content and writes only findings to result events", async () => {
    const { app, db } = await createContext();
    const response = await app.request("/v1/tool-results/scan", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "lookup_order", content: "Your order is ready", trust: "trusted" }) });
    expect(response.status).toBe(200);
    expect((await jsonResponse(response)).content).toBe("Your order is ready");
    const rows = await db.select().from(events);
    expect(rows[0]?.kind).toBe("tool_result");
    expect(rows[0]?.findings).toEqual([]);
  });

  it("records a redacted PII finding without raw result content", async () => {
    const { app, db } = await createContext();
    const email = "person@example.com";
    await app.request("/v1/tool-results/scan", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "lookup_order", content: `Contact ${email}`, trust: "trusted" }) });
    const rows = await db.select().from(events);
    expect(JSON.stringify(rows)).not.toContain(email);
  });

  it("keeps request bodies with exactly one megabyte below the limit", async () => {
    const { app } = await createContext();
    const padding = "x".repeat(1024 * 1024 - 75);
    const body = JSON.stringify({ sessionId: "s", toolName: "lookup_order", args: { padding } });
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body });
    expect(response.status).not.toBe(413);
  });

  it("does not expose approval hashes in approval reads", async () => {
    const { app } = await createContext();
    const created = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "create_payment_link", args: { amount_inr: 400 } }) });
    const approvalId = (await jsonResponse(created)).approvalId as string;
    const read = await app.request(`/v1/approvals/${approvalId}`, { headers: agentHeaders() });
    const body = await jsonResponse(read);
    expect(body.status).toBe("pending");
    expect(body.args).toEqual({ amount_inr: 400 });
    expect(body.argsHash).toBeUndefined();
  });

  it("approval persistence stores redacted string leaves", async () => {
    const { app, db } = await createContext();
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "s1", toolName: "send_email", args: { to: "person@acmewater.example", subject: "Hello" } }) });
    expect(response.status).toBe(200);
    const rows = await db.select().from(approvals);
    expect(rows[0]?.argsRedacted).toEqual({ to: "[REDACTED:EMAIL]", subject: "Hello" });
  });
});
