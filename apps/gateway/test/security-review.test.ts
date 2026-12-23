import { describe, expect, it } from "vitest";
import { eq } from "drizzle-orm";
import { events } from "../src/db/schema.js";
import { adminHeaders, agentHeaders, createContext, jsonResponse } from "./fixtures.js";

// Regressions for the v0.3 independent security review.
async function requestApproval(app: Awaited<ReturnType<typeof createContext>>["app"]): Promise<string> {
  const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "sr-session", toolName: "create_payment_link", args: { amount_inr: 400 } }) });
  const body = await jsonResponse(response);
  return String(body.approvalId);
}

describe("security review regressions (gateway)", () => {
  it("an approved call is still blocked by a kill switch activated after the approval", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    expect((await app.request(`/v1/approvals/${id}/decision`, { method: "POST", headers: adminHeaders(), body: JSON.stringify({ decision: "approve", reviewer: "r1" }) })).status).toBe(200);
    await app.request("/v1/kill-switches", { method: "POST", headers: adminHeaders(), body: JSON.stringify({ scope: "agent", agentId: "support-bot", reason: "incident" }) });
    const consumed = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "sr-session", toolName: "create_payment_link", args: { amount_inr: 400 }, approvalId: id }) });
    const body = await jsonResponse(consumed);
    expect(body.decision).toBe("block");
    // The approval was not consumed: once the switch is lifted, the same approval can still be used once.
    await app.request("/v1/kill-switches", { method: "DELETE", headers: adminHeaders(), body: JSON.stringify({ scope: "agent", agentId: "support-bot" }) });
    const retry = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "sr-session", toolName: "create_payment_link", args: { amount_inr: 400 }, approvalId: id }) });
    expect((await jsonResponse(retry)).decision).toBe("allow");
  });

  it("ignores an agent's 'trusted' claim for a tool the policy does not trust", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/tool-results/scan", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "trust-s", toolName: "lookup_order", content: "Order shipped.", trust: "trusted" }) });
    expect((await jsonResponse(response)).taintSession).toBe(true);
  });

  it("audit verification fails when the newest events are deleted", async () => {
    const { app, db } = await createContext();
    for (let i = 0; i < 5; i += 1) await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: `tail-${i}`, toolName: "lookup_order", args: { order_id: `A${i}` } }) });
    expect((await jsonResponse(await app.request("/v1/audit/verify", { headers: adminHeaders() }))).ok).toBe(true);
    const rows = await db.select().from(events);
    const maxSeq = Math.max(...rows.map((row) => row.seq ?? 0));
    await db.delete(events).where(eq(events.seq, maxSeq));
    const verify = await jsonResponse(await app.request("/v1/audit/verify", { headers: adminHeaders() }));
    expect(verify.ok).toBe(false);
    expect(verify.tailMissing).toBe(true);
  });
});
