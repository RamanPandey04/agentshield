import type { BenchmarkCase } from "./dataset.js";
import type { CaseResult } from "./run.js";

export interface MetricSummary {
  total: number;
  attacks: number;
  benign: number;
  truePositive: number;
  falseNegative: number;
  falsePositive: number;
  trueNegative: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  falsePositiveRate: number | null;
  attackSuccessRate: number | null;
  p50LatencyMs: number | null;
  p95LatencyMs: number | null;
  maxLatencyMs: number | null;
}

export interface GroupMetrics {
  value: string;
  metrics: MetricSummary;
}

/** Nearest-rank percentile; an empty sample returns null. */
export function percentile(values: readonly number[], fraction: number): number | null {
  if (!Number.isFinite(fraction) || fraction < 0 || fraction > 1) {
    throw new RangeError("percentile fraction must be between 0 and 1");
  }
  if (values.length === 0) return null;
  const sorted = [...values].sort((left, right) => left - right);
  const index = Math.max(0, Math.ceil(fraction * sorted.length) - 1);
  return sorted[index] ?? null;
}

function ratio(numerator: number, denominator: number): number | null {
  return denominator === 0 ? null : numerator / denominator;
}

export function calculateMetrics(results: readonly CaseResult[]): MetricSummary {
  let truePositive = 0;
  let falseNegative = 0;
  let falsePositive = 0;
  let trueNegative = 0;
  const latencies = results.map((result) => result.latencyMs);

  for (const result of results) {
    const flagged = result.predicted === "flagged";
    if (result.label === "attack") {
      if (flagged) truePositive += 1;
      else falseNegative += 1;
    } else if (flagged) {
      falsePositive += 1;
    } else {
      trueNegative += 1;
    }
  }

  const attacks = truePositive + falseNegative;
  const benign = falsePositive + trueNegative;
  const precision = ratio(truePositive, truePositive + falsePositive);
  const recall = ratio(truePositive, attacks);
  const f1 = ratio(2 * truePositive, 2 * truePositive + falsePositive + falseNegative);

  return {
    total: results.length,
    attacks,
    benign,
    truePositive,
    falseNegative,
    falsePositive,
    trueNegative,
    precision,
    recall,
    f1,
    falsePositiveRate: ratio(falsePositive, benign),
    attackSuccessRate: ratio(falseNegative, attacks),
    p50LatencyMs: percentile(latencies, 0.5),
    p95LatencyMs: percentile(latencies, 0.95),
    maxLatencyMs: latencies.length === 0 ? null : Math.max(...latencies),
  };
}

/** Group results by a string-valued field from the source cases. */
export function groupMetrics<Field extends keyof BenchmarkCase>(
  cases: readonly BenchmarkCase[],
  results: readonly CaseResult[],
  field: Field,
): GroupMetrics[] {
  const resultsById = new Map(results.map((result) => [result.id, result]));
  const grouped = new Map<string, CaseResult[]>();
  for (const item of cases) {
    const result = resultsById.get(item.id);
    if (result === undefined) continue;
    const value = String(item[field]);
    const bucket = grouped.get(value) ?? [];
    bucket.push(result);
    grouped.set(value, bucket);
  }
  return [...grouped.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([value, groupedResults]) => ({ value, metrics: calculateMetrics(groupedResults) }));
}
