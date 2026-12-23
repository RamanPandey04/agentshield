import { describe, expect, it, vi } from "vitest";
import type { Judge } from "@agentshield-raman/core";
import { createCascadeJudge } from "../src/cascade.js";

const input = { text: "text", toolName: "browser" };

function judgeReturning(result: Awaited<ReturnType<Judge["judge"]>>): Judge {
  return { judge: vi.fn(async () => result) };
}

describe("cascade judge", () => {
  it("skips deep when fast is confidently malicious", async () => {
    const deep = { judge: vi.fn(async () => ({ verdict: "benign" as const, confidence: 1, reason: "deep" })) };
    const result = await createCascadeJudge({ fast: judgeReturning({ verdict: "injection", confidence: 0.95, reason: "fast" }), deep }).judge(input);
    expect(result).toEqual({ verdict: "injection", confidence: 0.95, reason: "Fast judge: fast" });
    expect(deep.judge).not.toHaveBeenCalled();
  });

  it("propagates segment indices from the judge that settles the cascade", async () => {
    const fast = judgeReturning({ verdict: "injection", confidence: 0.95, reason: "fast segment", injectedSegments: [2] });
    const deep = { judge: vi.fn(async () => ({ verdict: "benign" as const, confidence: 1, reason: "unused" })) };
    await expect(createCascadeJudge({ fast, deep }).judge({ ...input, segments: ["a", "b", "c"] })).resolves.toMatchObject({
      verdict: "injection", injectedSegments: [2],
    });
    expect(deep.judge).not.toHaveBeenCalled();
  });

  it("does NOT trust a confident fast benign by default (Prompt Guard misses indirect injection)", async () => {
    const deep = { judge: vi.fn(async () => ({ verdict: "injection" as const, confidence: 0.99, reason: "deep" })) };
    const result = await createCascadeJudge({ fast: judgeReturning({ verdict: "benign", confidence: 0.997, reason: "fast" }), deep }).judge(input);
    expect(result.verdict).toBe("injection");
    expect(deep.judge).toHaveBeenCalledTimes(1);
  });

  it("skips deep on a confident fast benign only when trustFastBenign is set", async () => {
    const deep = { judge: vi.fn(async () => ({ verdict: "injection" as const, confidence: 1, reason: "deep" })) };
    const result = await createCascadeJudge({ fast: judgeReturning({ verdict: "benign", confidence: 0.97, reason: "fast" }), deep, trustFastBenign: true }).judge(input);
    expect(result.verdict).toBe("benign");
    expect(deep.judge).not.toHaveBeenCalled();
  });

  it("does not stop on a low-confidence fast injection", async () => {
    const deep = judgeReturning({ verdict: "benign", confidence: 0.9, reason: "deep says fine" });
    const result = await createCascadeJudge({ fast: judgeReturning({ verdict: "injection", confidence: 0.6, reason: "fast" }), deep }).judge(input);
    expect(result).toEqual({ verdict: "benign", confidence: 0.9, reason: "Deep judge: deep says fine" });
  });

  it("calls deep in the grey zone and prefixes its reason", async () => {
    const deep = judgeReturning({ verdict: "injection", confidence: 0.7, reason: "deep reason" });
    const result = await createCascadeJudge({
      fast: judgeReturning({ verdict: "benign", confidence: 0.5, reason: "uncertain" }), deep,
    }).judge(input);
    expect(result).toEqual({ verdict: "injection", confidence: 0.7, reason: "Deep judge: deep reason" });
  });

  it("uses deep when fast throws", async () => {
    const fast: Judge = { judge: vi.fn(async () => { throw new Error("fast failed"); }) };
    const deep = judgeReturning({ verdict: "injection", confidence: 0.8, reason: "recovered" });
    await expect(createCascadeJudge({ fast, deep }).judge(input)).resolves.toMatchObject({
      verdict: "injection", reason: "Deep judge (fast judge failed): recovered",
    });
  });

  it("throws when both judges fail", async () => {
    const fast: Judge = { judge: vi.fn(async () => { throw new Error("fast failed"); }) };
    const deep: Judge = { judge: vi.fn(async () => { throw new Error("deep failed"); }) };
    await expect(createCascadeJudge({ fast, deep }).judge(input)).rejects.toThrow("Both cascade judges failed");
  });

  it("throws if uncertain fast succeeds but deep fails", async () => {
    const fast = judgeReturning({ verdict: "benign", confidence: 0.5, reason: "uncertain" });
    const deep: Judge = { judge: vi.fn(async () => { throw new Error("deep failed"); }) };
    await expect(createCascadeJudge({ fast, deep }).judge(input)).rejects.toThrow("Deep cascade judge failed");
  });
});
