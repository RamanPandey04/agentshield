import { describe, expect, it } from "vitest";
import { approvals, events } from "../src/db/schema.js";
import { createContext, agentHeaders, adminHeaders, otherAgentKey, jsonResponse, policyYaml } from "./fixtures.js";

async function requestApproval(app: Awaited<ReturnType<typeof createContext>>["app"], args: Record<string, unknown> = { amount_inr: 400 }): Promise<string> {
  const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "approval-session", toolName: "create_payment_link", args }) });
  const body = await jsonResponse(response);
  if (typeof body.approvalId !== "string") throw new Error("Expected approval id");
  return body.approvalId;
}

async function decide(app: Awaited<ReturnType<typeof createContext>>["app"], id: string, decision: "approve" | "reject" = "approve"): Promise<Response> {
  return app.request(`/v1/approvals/${id}/decision`, { method: "POST", headers: adminHeaders(), body: JSON.stringify({ decision, reviewer: "reviewer-1" }) });
}

async function consume(app: Awaited<ReturnType<typeof createContext>>["app"], id: string, args: Record<string, unknown> = { amount_inr: 400 }): Promise<Response> {
  return app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "approval-session", toolName: "create_payment_link", args, approvalId: id }) });
}

describe("argument-bound approvals", () => {
  it("creates a pending approval and logs its id", async () => {
    const { app, db } = await createContext();
    const id = await requestApproval(app);
    const row = (await db.select().from(approvals))[0];
    const event = (await db.select().from(events))[0];
    expect(row?.id).toBe(id);
    expect(row?.status).toBe("pending");
    expect(event?.approvalId).toBe(id);
    expect(row?.expiresAt.getTime()).toBeGreaterThan(row?.createdAt.getTime() ?? 0);
  });

  it("allows the same args after admin approval and consumes the row", async () => {
    const { app, db } = await createContext();
    const id = await requestApproval(app);
    expect((await decide(app, id)).status).toBe(200);
    const response = await consume(app, id);
    expect(response.status).toBe(200);
    expect((await jsonResponse(response)).decision).toBe("allow");
    expect((await db.select().from(approvals))[0]?.status).toBe("consumed");
  });

  it("rejects a second use of a consumed approval", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id);
    await consume(app, id);
    const second = await consume(app, id);
    expect(second.status).toBe(409);
    expect((await jsonResponse(second)).error).toMatchObject({ code: "APPROVAL_NOT_APPROVED" });
  });

  it("rejects changed arguments", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id);
    const response = await consume(app, id, { amount_inr: 401 });
    expect(response.status).toBe(409);
    expect((await jsonResponse(response)).error).toMatchObject({ code: "APPROVAL_ARGS_MISMATCH" });
  });

  it("hashes canonical JSON with sorted top-level keys", async () => {
    const { app } = await createContext();
    const firstResponse = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "approval-session", toolName: "send_email", args: { to: "ops@acmewater.example", subject: "Order" } }) });
    const first = (await jsonResponse(firstResponse)).approvalId as string;
    expect((await decide(app, first)).status).toBe(200);
    const changedKeyOrder = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "approval-session", toolName: "send_email", args: { subject: "Order", to: "ops@acmewater.example" }, approvalId: first }) });
    expect(changedKeyOrder.status).toBe(200);
  });

  it("does not approve a rejected approval", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id, "reject");
    const response = await consume(app, id);
    expect(response.status).toBe(409);
    expect((await jsonResponse(response)).error).toMatchObject({ code: "APPROVAL_NOT_APPROVED" });
  });

  it("returns 409 for a second admin decision", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    expect((await decide(app, id)).status).toBe(200);
    const second = await decide(app, id, "reject");
    expect(second.status).toBe(409);
    expect((await jsonResponse(second)).error).toMatchObject({ code: "APPROVAL_NOT_PENDING" });
  });

  it("marks an expired approval and returns the specified conflict code", async () => {
    const { app, db, now, setNow } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id);
    setNow(new Date(now().getTime() + 16 * 60_000));
    const response = await consume(app, id);
    expect(response.status).toBe(409);
    expect((await jsonResponse(response)).error).toMatchObject({ code: "APPROVAL_EXPIRED" });
    expect((await db.select().from(approvals))[0]?.status).toBe("expired");
  });

  it("does not let another agent read the approval", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    const response = await app.request(`/v1/approvals/${id}`, { headers: agentHeaders(otherAgentKey) });
    expect(response.status).toBe(403);
  });

  it("does not consume an approval for another session", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id);
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "different-session", toolName: "create_payment_link", args: { amount_inr: 400 }, approvalId: id }) });
    expect(response.status).toBe(409);
    expect((await jsonResponse(response)).error).toMatchObject({ code: "APPROVAL_MISMATCH" });
  });

  it("does not consume an approval for another tool", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id);
    const response = await app.request("/v1/tool-calls/check", { method: "POST", headers: agentHeaders(), body: JSON.stringify({ sessionId: "approval-session", toolName: "lookup_order", args: {}, approvalId: id }) });
    expect(response.status).toBe(409);
    expect((await jsonResponse(response)).error).toMatchObject({ code: "APPROVAL_MISMATCH" });
  });

  it("rejects an unknown approval id", async () => {
    const { app } = await createContext();
    const response = await consume(app, "00000000-0000-4000-8000-000000000001");
    expect(response.status).toBe(404);
  });

  it("allows exactly one of two concurrent approval consumptions", async () => {
    const { app, db } = await createContext();
    const id = await requestApproval(app);
    await decide(app, id);
    const results = await Promise.all([consume(app, id), consume(app, id)]);
    expect(results.filter((result) => result.status === 200)).toHaveLength(1);
    expect(results.filter((result) => result.status === 409)).toHaveLength(1);
    expect((await db.select().from(approvals))[0]?.status).toBe("consumed");
  });

  it("creates no raw tool argument payload in audit events", async () => {
    const { app, db } = await createContext();
    await requestApproval(app, { amount_inr: 400 });
    const rows = await db.select().from(events);
    expect(JSON.stringify(rows)).not.toContain("amount_inr\":400");
  });

  it("returns approval risk and a one-line summary derived from rule ids", async () => {
    const { app } = await createContext();
    const id = await requestApproval(app);
    const response = await app.request(`/v1/approvals/${id}`, { headers: adminHeaders() });
    expect(await jsonResponse(response)).toMatchObject({ risk: "high", summary: "Policy requires review" });
  });

  it("batch approves low and medium risk approvals while skipping high risk", async () => {
    const mediumPolicy = policyYaml.replace("risk: high\n        args:\n          to:", "risk: medium\n        args:\n          to:");
    const { app, store } = await createContext({ policy: mediumPolicy });
    const idLow = "00000000-0000-4000-8000-000000000031";
    const idMedium = "00000000-0000-4000-8000-000000000032";
    const idHigh = "00000000-0000-4000-8000-000000000033";
    for (const [id, toolName] of [[idLow, "lookup_order"], [idMedium, "send_email"], [idHigh, "create_payment_link"]] as const) {
      await store.createApproval({ id, agentId: "support-bot", sessionId: "batch", toolName, argsRedacted: {}, argsHash: "hash", expiresAt: new Date(Date.now() + 60_000) });
    }
    const response = await app.request("/v1/approvals/decisions", {
      method: "POST",
      headers: adminHeaders(),
      body: JSON.stringify({ ids: [idLow, idMedium, idHigh], decision: "approve", reviewer: "operator" }),
    });
    expect(await jsonResponse(response)).toEqual({
      decision: "approve",
      decided: [idLow, idMedium],
      skipped: [{ id: idHigh, reason: "high_risk_requires_individual_decision" }],
    });
    expect((await store.getApproval(idLow))?.status).toBe("approved");
    expect((await store.getApproval(idMedium))?.status).toBe("approved");
    expect((await store.getApproval(idHigh))?.status).toBe("pending");
  });

  it("rejects batch decisions from a non-admin", async () => {
    const { app } = await createContext();
    const response = await app.request("/v1/approvals/decisions", {
      method: "POST",
      headers: agentHeaders(),
      body: JSON.stringify({ ids: ["00000000-0000-4000-8000-000000000034"], decision: "approve", reviewer: "agent" }),
    });
    expect(response.status).toBe(403);
  });
});
