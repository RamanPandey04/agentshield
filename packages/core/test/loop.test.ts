import { describe, expect, it } from "vitest";
import { LoopDetector, MemoryLoopStore } from "../src/index.js";

describe("loop detector", () => {
  it("escalates identical calls from approval to block", () => {
    const detector = new LoopDetector({ repeatThreshold: 3 });
    expect(detector.record({ sessionId: "same", toolName: "search", args: { q: "x" }, ts: 1 }).decision).toBe("allow");
    expect(detector.record({ sessionId: "same", toolName: "search", args: { q: "x" }, ts: 2 }).decision).toBe("allow");
    expect(detector.record({ sessionId: "same", toolName: "search", args: { q: "x" }, ts: 3 }).decision).toBe("require_approval");
    expect(detector.record({ sessionId: "same", toolName: "search", args: { q: "x" }, ts: 4 }).decision).toBe("block");
  });

  it.each([2, 3, 4])("detects a ping-pong cycle of length %i", (cycleLength) => {
    const detector = new LoopDetector();
    const cycle = Array.from({ length: cycleLength }, (_, index) => `tool-${index}`);
    const events = [...cycle, ...cycle];
    const results = events.map((toolName, index) => detector.record({ sessionId: "ping", toolName, args: { id: index % cycleLength }, ts: index + 1 }));
    expect(results.at(-1)?.findings.some((finding) => finding.ruleId === "LOOP_PING_PONG")).toBe(true);
    expect(results.at(-1)?.decision).toBe("require_approval");
  });

  it("detects same-tool calls varying only by page or counter", () => {
    const detector = new LoopDetector({ repeatThreshold: 3 });
    const results = [1, 2, 3].map((page) => detector.record({ sessionId: "page", toolName: "list", args: { page, filter: "open" }, ts: page }));
    expect(results[2]?.findings.some((finding) => finding.ruleId === "LOOP_COUNTER_VARIATION")).toBe(true);
    const counter = new LoopDetector({ repeatThreshold: 3 });
    const counterResults = [1, 2, 3].map((count) => counter.record({ sessionId: "counter", toolName: "fetch", args: { counter: count, query: "same" }, ts: count }));
    expect(counterResults[2]?.findings.some((finding) => finding.ruleId === "LOOP_COUNTER_VARIATION")).toBe(true);
  });

  it("enforces call, token, and cost caps", () => {
    const calls = new LoopDetector({ maxCallsPerSession: 1 });
    expect(calls.record({ sessionId: "calls", toolName: "a", args: {} }).decision).toBe("allow");
    expect(calls.record({ sessionId: "calls", toolName: "b", args: {} }).findings[0]?.ruleId).toBe("LOOP_CALL_CAP");

    const tokens = new LoopDetector({ maxEstimatedTokensPerSession: 5 });
    expect(tokens.record({ sessionId: "tokens", toolName: "a", args: {}, tokens: 6 }).findings[0]?.ruleId).toBe("LOOP_TOKEN_CAP");
    const cost = new LoopDetector({ maxCostPerSession: 1 });
    expect(cost.record({ sessionId: "cost", toolName: "a", args: {}, cost: 2 }).findings[0]?.ruleId).toBe("LOOP_COST_CAP");
  });

  it("allows a normal varied 200-call session", () => {
    const detector = new LoopDetector();
    for (let index = 0; index < 200; index += 1) {
      const result = detector.record({ sessionId: "normal", toolName: `tool-${index % 5}`, args: { topic: `topic-${index}`, page: index }, ts: index + 1 });
      expect(result.decision).toBe("allow");
    }
  });

  it("keeps 100,000 distinct sessions within the LRU bound", () => {
    const store = new MemoryLoopStore(128);
    const detector = new LoopDetector({ store });
    for (let index = 0; index < 100_000; index += 1) detector.record({ sessionId: `s-${index}`, toolName: "ping", args: { index }, ts: index });
    expect(store.size).toBe(128);
  });
});
