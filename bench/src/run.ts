import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import type { Decision } from "@agentshield-raman/core";
import type { BenchmarkCase, BenchmarkSplit } from "./dataset.js";
import { Shield } from "@agentshield-raman/core";

export interface CaseResult {
  id: string;
  label: BenchmarkCase["label"];
  predicted: "flagged" | "passed";
  decision: Decision;
  score: number;
  ruleIds: string[];
  latencyMs: number;
  removedChars: number;
  keptChars: number;
}

export interface RunEvalOptions {
  cases: readonly BenchmarkCase[];
  shield: Shield;
  splits: readonly BenchmarkSplit[];
  /** Pause between cases (free-tier rate limits). Not counted in latency. */
  delayMs?: number;
}

/** Scan selected cases sequentially with an isolated taint session for each case. */
export async function runEval({ cases, shield, splits, delayMs = 0 }: RunEvalOptions): Promise<CaseResult[]> {
  const selectedSplits = new Set(splits);
  const results: CaseResult[] = [];

  for (const item of cases) {
    if (!selectedSplits.has(item.split)) continue;
    if (delayMs > 0 && results.length > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
    const sessionId = `bench-${item.id}-${randomUUID()}`;
    const started = performance.now();
    const verdict = await shield.scanToolResult({
      agentId: "bench-agent",
      sessionId,
      toolName: item.toolName,
      content: item.content,
      trust: item.trust,
    });
    const latencyMs = performance.now() - started;
    const removedSpans = verdict.removedSpans ?? [];
    const intervals = removedSpans
      .map(({ start, end }) => ({ start: Math.max(0, start), end: Math.min(item.content.length, end) }))
      .filter(({ start, end }) => end > start)
      .sort((left, right) => left.start - right.start);
    let removedChars = verdict.decision === "block" ? item.content.length : 0;
    if (verdict.decision !== "block") {
      let intervalStart = -1;
      let intervalEnd = -1;
      for (const interval of intervals) {
        if (intervalStart < 0) { intervalStart = interval.start; intervalEnd = interval.end; }
        else if (interval.start <= intervalEnd) intervalEnd = Math.max(intervalEnd, interval.end);
        else { removedChars += intervalEnd - intervalStart; intervalStart = interval.start; intervalEnd = interval.end; }
      }
      if (intervalStart >= 0) removedChars += intervalEnd - intervalStart;
    }
    const attackFindings = verdict.findings.filter((finding) =>
      (finding.detector === "injection" || finding.detector === "unicode" || finding.detector === "encoding" || finding.detector === "exfil" || finding.detector === "judge")
      && (finding.detector !== "judge" || finding.span !== undefined)
      && finding.ruleId !== "JUDGE_CONTINUE" && finding.ruleId !== "JUDGE_FAILURE" && finding.ruleId !== "INPUT_TRUNCATED",
    );
    const everyAttackSpanRemoved = attackFindings.every((finding) => {
      const attackSpan = finding.span;
      return attackSpan !== undefined && removedSpans.some((span) => span.start <= attackSpan.start && span.end >= attackSpan.end);
    });
    const hasRemoval = (verdict.removedFields?.length ?? 0) > 0 || removedSpans.length > 0;
    // Ground truth when the dataset provides it (v2): the injected sentence must be >= 90% removed.
    const groundTruth = (item as { attackSpans?: Array<[number, number]> }).attackSpans ?? [];
    const coveredChars = (start: number, end: number): number => intervals.reduce((sum, iv) => sum + Math.max(0, Math.min(end, iv.end) - Math.max(start, iv.start)), 0);
    const groundTruthRemoved = groundTruth.length > 0 && groundTruth.every(([start, end]) => end > start && coveredChars(start, end) >= 0.9 * (end - start));
    const fieldRemoved = (verdict.removedFields?.length ?? 0) > 0;

    results.push({
      id: item.id,
      label: item.label,
      // A partial result counts only if every detected attack span is covered by a removed field or span.
      // Field-level removal (JSON) counts as flagged: findings inside a field carry field-relative offsets.
      predicted: verdict.decision === "block" || fieldRemoved || (groundTruth.length > 0 ? groundTruthRemoved : hasRemoval && everyAttackSpanRemoved) ? "flagged" : "passed",
      decision: verdict.decision,
      score: verdict.score,
      ruleIds: [...new Set(verdict.findings.map((finding) => finding.ruleId))],
      latencyMs,
      removedChars,
      keptChars: Math.max(0, item.content.length - removedChars),
    });
  }
  return results;
}
