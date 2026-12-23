import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { GatewayStore, NewApproval, NewEvent } from "../src/store/types.js";
import { verifyEventRows } from "../src/store/event-chain.js";

const date = new Date("2026-01-02T03:04:05.000Z");
const id = (tail: string): string => `00000000-0000-4000-8000-${tail.padStart(12, "0")}`;

export interface StoreContractHandle {
  store: GatewayStore;
  close(): Promise<void>;
}

export function runStoreContract(name: string, createStore: () => Promise<StoreContractHandle>): void {
  describe(`${name} GatewayStore contract`, () => {
    let handle: StoreContractHandle;

    beforeEach(async () => {
      handle = await createStore();
    });

    afterEach(async () => {
      await handle?.close();
    });

    it("saves and keyset paginates events newest first", async () => {
      const events: NewEvent[] = [
        { id: id("1"), createdAt: new Date(date.getTime() - 1000), agentId: "agent-a", sessionId: "session-a", kind: "tool_call", toolName: "lookup", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 8 },
        { id: id("2"), createdAt: date, agentId: "agent-a", sessionId: "session-a", kind: "tool_call", toolName: "lookup", decision: "block", score: 1, ruleIds: ["R1"], reasons: ["blocked"], findings: [{ ruleId: "R1" }], latencyMs: 20 },
        { id: id("3"), createdAt: date, agentId: "agent-b", sessionId: "session-b", kind: "tool_result", toolName: "send", decision: "redact", score: 0.5, ruleIds: ["R2"], reasons: ["redacted"], findings: [], latencyMs: 10 },
      ];
      for (const event of events) await handle.store.saveEvent(event);

      const firstPage = await handle.store.listEvents({ limit: 2 });
      expect(firstPage.map((event) => event.id)).toEqual([id("2"), id("3")]);
      expect(firstPage[0]?.createdAt).toEqual(date);
      expect(firstPage[0]?.findings).toEqual([{ ruleId: "R1" }]);
      const last = firstPage[1];
      expect(last).toBeDefined();
      if (last === undefined) throw new Error("Expected a second event on the first page");
      const secondPage = await handle.store.listEvents({ limit: 2, before: { createdAt: last.createdAt, id: last.id } });
      expect(secondPage.map((event) => event.id)).toEqual([id("1")]);
    });

    it("returns an empty page after the final event cursor", async () => {
      const eventId = await handle.store.saveEvent({
        id: id("4"), createdAt: date, agentId: "agent-a", sessionId: "session-a", kind: "tool_call",
        toolName: "lookup", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1,
      });
      const [event] = await handle.store.listEvents({ limit: 1 });
      expect(event?.id).toBe(eventId);
      if (event === undefined) throw new Error("Expected one event");
      expect(await handle.store.listEvents({ limit: 1, before: { createdAt: event.createdAt, id: event.id } })).toEqual([]);
    });

    it("keeps concurrent event inserts on one verifiable chain", async () => {
      await Promise.all(Array.from({ length: 20 }, (_value, index) => handle.store.saveEvent({
        agentId: "agent-a", sessionId: `parallel-${index}`, kind: "tool_call", toolName: "lookup",
        decision: "allow", score: index / 20, ruleIds: [], reasons: [], findings: [], latencyMs: index + 0.25,
      })));
      const rows = await handle.store.listAuditEvents();
      expect(rows.map((row) => row.seq)).toEqual(Array.from({ length: 20 }, (_value, index) => index + 1));
      expect((await verifyEventRows(rows))).toEqual({ ok: true, checked: 20, unchained: 0 });
    });

    it("creates, reads and decides approvals once", async () => {
      const approval: NewApproval = {
        id: id("11"), createdAt: date, agentId: "agent-a", sessionId: "session-a", toolName: "pay",
        argsRedacted: { amount: 10 }, argsHash: "hash", expiresAt: new Date(date.getTime() + 60_000),
      };
      await handle.store.createApproval(approval);
      expect((await handle.store.getApproval(approval.id))?.status).toBe("pending");
      const decided = await handle.store.decideApproval(approval.id, "approved", "reviewer-a", date);
      expect(decided?.status).toBe("approved");
      expect(decided?.reviewer).toBe("reviewer-a");
      expect(await handle.store.decideApproval(approval.id, "rejected", "reviewer-b", date)).toBeUndefined();
      expect((await handle.store.listApprovals("approved")).map((row) => row.id)).toEqual([approval.id]);
    });

    it("consumes an approved approval atomically exactly once", async () => {
      const approval: NewApproval = {
        id: id("12"), agentId: "agent-a", sessionId: "session-a", toolName: "pay", argsRedacted: {},
        argsHash: "hash", expiresAt: new Date(date.getTime() + 60_000),
      };
      await handle.store.createApproval(approval);
      await handle.store.decideApproval(approval.id, "approved", "reviewer", date);
      const results = await Promise.all([
        handle.store.consumeApproval(approval.id, date),
        handle.store.consumeApproval(approval.id, date),
      ]);
      expect(results.filter(Boolean)).toHaveLength(1);
      expect((await handle.store.getApproval(approval.id))?.status).toBe("consumed");
    });

    it("expires an approval and refuses later consumption", async () => {
      const approval: NewApproval = {
        id: id("13"), agentId: "agent-a", sessionId: "session-a", toolName: "pay", argsRedacted: {},
        argsHash: "hash", expiresAt: new Date(date.getTime() - 1),
      };
      await handle.store.createApproval(approval);
      await handle.store.expireApproval(approval.id);
      expect((await handle.store.getApproval(approval.id))?.status).toBe("expired");
      expect(await handle.store.consumeApproval(approval.id, date)).toBe(false);
    });

    it("does not expire an approval that already has a rejection", async () => {
      const approval: NewApproval = {
        id: id("14"), agentId: "agent-a", sessionId: "session-a", toolName: "pay", argsRedacted: {},
        argsHash: "hash", expiresAt: new Date(date.getTime() + 60_000),
      };
      await handle.store.createApproval(approval);
      await handle.store.decideApproval(approval.id, "rejected", "reviewer", date);
      await handle.store.expireApproval(approval.id);
      expect((await handle.store.getApproval(approval.id))?.status).toBe("rejected");
    });

    it("returns counts, top rules and latency percentiles for the window", async () => {
      const examples: NewEvent[] = [
        { agentId: "agent-a", sessionId: "s", kind: "tool_call", toolName: "a", decision: "allow", score: 0, ruleIds: ["R1"], reasons: [], findings: [], latencyMs: 10, createdAt: date },
        { agentId: "agent-a", sessionId: "s", kind: "tool_call", toolName: "b", decision: "block", score: 1, ruleIds: ["R1", "R2"], reasons: [], findings: [], latencyMs: 30, createdAt: date },
      ];
      for (const event of examples) await handle.store.saveEvent(event);
      await handle.store.saveEvent({ ...examples[0]!, createdAt: new Date(date.getTime() - 86_400_001), decision: "redact" });
      const stats = await handle.store.stats(86_400_000, date);
      expect(stats.window).toBe("24h");
      expect(stats.counts).toEqual({ allow: 1, redact: 0, block: 1, require_approval: 0 });
      expect(stats.topRuleIds).toEqual([{ ruleId: "R1", count: 2 }, { ruleId: "R2", count: 1 }]);
      expect(stats.latencyMs.p50).toBe(20);
      expect(stats.latencyMs.p95).toBe(29);
    });

    it("returns the empty stats shape when there are no matching rows", async () => {
      expect(await handle.store.stats(3_600_000, date)).toEqual({
        window: "1h",
        counts: { allow: 0, redact: 0, block: 0, require_approval: 0 },
        topRuleIds: [],
        latencyMs: { p50: null, p95: null },
      });
    });

    it("erases only selected session records and verifies the bridged hash range", async () => {
      await handle.store.saveEvent({ agentId: "agent-a", sessionId: "erase-me", kind: "tool_call", toolName: "lookup", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1, createdAt: date });
      await handle.store.saveEvent({ agentId: "agent-a", sessionId: "keep-me", kind: "tool_call", toolName: "lookup", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1, createdAt: date });
      await handle.store.createApproval({ id: id("21"), agentId: "agent-a", sessionId: "erase-me", toolName: "pay", argsRedacted: {}, argsHash: "h", expiresAt: new Date(date.getTime() + 60_000) });
      await handle.store.createApproval({ id: id("22"), agentId: "agent-a", sessionId: "keep-me", toolName: "pay", argsRedacted: {}, argsHash: "h", expiresAt: new Date(date.getTime() + 60_000) });

      const result = await handle.store.eraseData({ sessionIds: ["erase-me"] });
      expect(result).toMatchObject({ removedEvents: 1, removedApprovals: 1, erased: [{ firstSeq: 1, lastSeq: 1 }] });
      expect((await handle.store.getApproval(id("21")))).toBeUndefined();
      expect((await handle.store.getApproval(id("22")))?.status).toBe("pending");
      expect((await handle.store.listAuditEvents()).filter((row) => row.kind !== "erasure").map((row) => row.sessionId)).toEqual(["keep-me"]);
      expect(await verifyEventRows(await handle.store.listAuditEvents())).toMatchObject({ ok: true, erased: [{ firstSeq: 1, lastSeq: 1 }] });
    });

    it("purges rows before a date while retaining newer session records", async () => {
      await handle.store.saveEvent({ agentId: "agent-a", sessionId: "old", kind: "tool_call", toolName: "lookup", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1, createdAt: new Date(date.getTime() - 1000) });
      await handle.store.saveEvent({ agentId: "agent-a", sessionId: "new", kind: "tool_call", toolName: "lookup", decision: "allow", score: 0, ruleIds: [], reasons: [], findings: [], latencyMs: 1, createdAt: date });
      await handle.store.createApproval({ id: id("23"), createdAt: new Date(date.getTime() - 1000), agentId: "agent-a", sessionId: "old", toolName: "pay", argsRedacted: {}, argsHash: "h", expiresAt: new Date(date.getTime() + 60_000) });
      const result = await handle.store.purgeBefore(date);
      expect(result).toMatchObject({ removedEvents: 1, removedApprovals: 1 });
      expect((await handle.store.getApproval(id("23")))).toBeUndefined();
      expect((await handle.store.listAuditEvents()).filter((row) => row.kind !== "erasure").map((row) => row.sessionId)).toEqual(["new"]);
      expect((await verifyEventRows(await handle.store.listAuditEvents())).ok).toBe(true);
    });
  });
}
