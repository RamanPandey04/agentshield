import { eq } from "drizzle-orm";
import { describe, expect, it } from "vitest";
import { events } from "../src/db/schema.js";
import { createContext, agentHeaders, adminHeaders, jsonResponse } from "./fixtures.js";

describe("DPDP-style erasure routes", () => {
  it("erases one session, reports the range, and still detects tampering elsewhere", async () => {
    const { app, store, db } = await createContext();
    await store.saveEvent({ agentId: "support-bot", sessionId: "erase-session", kind: "tool_call", toolName: "lookup_order", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1 });
    await store.saveEvent({ agentId: "support-bot", sessionId: "keep-session", kind: "tool_call", toolName: "lookup_order", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1 });
    const response = await app.request("/v1/sessions/erase-session/data", { method: "DELETE", headers: adminHeaders() });
    expect(await jsonResponse(response)).toMatchObject({ removedEvents: 1, removedApprovals: 0, erased: [{ firstSeq: 1, lastSeq: 1 }] });
    const verified = await app.request("/v1/audit/verify", { headers: adminHeaders() });
    expect(await jsonResponse(verified)).toMatchObject({ ok: true, erased: [{ firstSeq: 1, lastSeq: 1 }] });
    const kept = (await db.select().from(events)).find((event) => event.sessionId === "keep-session");
    if (kept === undefined) throw new Error("Expected unrelated session event");
    await db.update(events).set({ reasons: ["tampered outside erased range"] }).where(eq(events.id, kept.id));
    const afterTamper = await app.request("/v1/audit/verify", { headers: adminHeaders() });
    expect(await jsonResponse(afterTamper)).toMatchObject({ ok: false, erased: [{ firstSeq: 1, lastSeq: 1 }] });
  });

  it("bulk erases events and approvals older than the requested date", async () => {
    const { app, store } = await createContext();
    const cutoff = new Date("2026-06-01T00:00:00.000Z");
    const oldId = "00000000-0000-4000-8000-000000000041";
    const newId = "00000000-0000-4000-8000-000000000042";
    await store.saveEvent({ agentId: "support-bot", sessionId: "old-date", kind: "input", toolName: "user_input", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1, createdAt: new Date(cutoff.getTime() - 1) });
    await store.saveEvent({ agentId: "support-bot", sessionId: "new-date", kind: "input", toolName: "user_input", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1, createdAt: cutoff });
    await store.createApproval({ id: oldId, createdAt: new Date(cutoff.getTime() - 1), agentId: "support-bot", sessionId: "old-date", toolName: "send_email", argsRedacted: {}, argsHash: "hash", expiresAt: new Date(cutoff.getTime() + 60_000) });
    await store.createApproval({ id: newId, createdAt: cutoff, agentId: "support-bot", sessionId: "new-date", toolName: "send_email", argsRedacted: {}, argsHash: "hash", expiresAt: new Date(cutoff.getTime() + 60_000) });
    const response = await app.request("/v1/erasure", {
      method: "POST",
      headers: adminHeaders(),
      body: JSON.stringify({ before: cutoff.toISOString() }),
    });
    expect(await jsonResponse(response)).toMatchObject({ removedEvents: 1, removedApprovals: 1 });
    expect(await store.getApproval(oldId)).toBeUndefined();
    expect((await store.getApproval(newId))?.status).toBe("pending");
  });

  it("requires admin credentials", async () => {
    const { app } = await createContext();
    expect((await app.request("/v1/sessions/s/data", { method: "DELETE", headers: agentHeaders() })).status).toBe(403);
  });
});
