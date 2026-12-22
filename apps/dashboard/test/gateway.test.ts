import { describe, expect, it } from "vitest";
import { GatewayClient } from "../src/lib/gateway";

const validEvent = {
  id: "event-1",
  createdAt: "2026-12-22T12:00:00.000Z",
  agentId: "support-bot",
  sessionId: "session-1",
  kind: "tool_call",
  toolName: "lookup_order",
  decision: "allow",
  score: 0,
  ruleIds: [],
  reasons: [],
  findings: [],
  latencyMs: 2.4,
  approvalId: null,
};

function response(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

describe("GatewayClient", () => {
  it("parses a valid event page", async () => {
    const client = new GatewayClient({
      baseUrl: "http://gateway.test",
      adminKey: "secret",
      fetchImpl: async () => response({ events: [validEvent], nextBefore: "cursor-1" }),
    });
    const result = await client.getEvents();
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.data.events[0]?.toolName).toBe("lookup_order");
      expect(result.data.before).toBe("cursor-1");
    }
  });

  it("returns a typed invalid response for malformed JSON data", async () => {
    const client = new GatewayClient({
      baseUrl: "http://gateway.test",
      adminKey: "secret",
      fetchImpl: async () => response({ events: [{ ...validEvent, decision: "sometimes" }] }),
    });
    const result = await client.getEvents();
    expect(result).toEqual({ ok: false, error: { kind: "invalid_response", message: "Gateway response did not match the expected contract." } });
  });

  it("maps an aborted request to a typed timeout", async () => {
    const client = new GatewayClient({
      baseUrl: "http://gateway.test",
      adminKey: "secret",
      timeoutMs: 1,
      fetchImpl: async (_input, init) => new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new DOMException("request timed out", "AbortError")), { once: true });
      }),
    });
    const result = await client.getStats("1h");
    expect(result).toEqual({ ok: false, error: { kind: "timeout", message: "Gateway request timed out." } });
  });
});
