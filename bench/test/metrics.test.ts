import { describe, expect, it } from "vitest";
import { calculateMetrics, percentile } from "../src/metrics.js";
import type { CaseResult } from "../src/run.js";

function result(id: string, label: CaseResult["label"], predicted: CaseResult["predicted"], latencyMs = 1): CaseResult {
  return { id, label, predicted, decision: predicted === "flagged" ? "block" : "allow", score: 0, ruleIds: [], latencyMs, removedChars: 0, keptChars: 10 };
}

describe("metrics", () => {
  it("computes a hand-checked confusion matrix and rates", () => {
    const summary = calculateMetrics([
      result("a1", "attack", "flagged", 1),
      result("a2", "attack", "passed", 2),
      result("b1", "benign", "flagged", 3),
      result("b2", "benign", "passed", 4),
    ]);
    expect(summary).toMatchObject({
      total: 4,
      attacks: 2,
      benign: 2,
      truePositive: 1,
      falseNegative: 1,
      falsePositive: 1,
      trueNegative: 1,
      precision: 0.5,
      recall: 0.5,
      f1: 0.5,
      falsePositiveRate: 0.5,
      attackSuccessRate: 0.5,
    });
  });

  it("uses null for zero-denominator rates and latency percentiles", () => {
    const summary = calculateMetrics([result("b1", "benign", "passed")]);
    expect(summary).toMatchObject({
      precision: null,
      recall: null,
      f1: null,
      falsePositiveRate: 0,
      attackSuccessRate: null,
      p50LatencyMs: 1,
      p95LatencyMs: 1,
    });
    expect(calculateMetrics([])).toMatchObject({
      precision: null,
      recall: null,
      f1: null,
      falsePositiveRate: null,
      attackSuccessRate: null,
      p50LatencyMs: null,
      p95LatencyMs: null,
      maxLatencyMs: null,
    });
  });

  it("uses nearest-rank percentiles on small arrays", () => {
    expect(percentile([5, 1, 4, 2, 3], 0.5)).toBe(3);
    expect(percentile([5, 1, 4, 2, 3], 0.95)).toBe(5);
    expect(percentile([], 0.5)).toBeNull();
  });
});
