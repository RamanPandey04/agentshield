import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import type { Decision } from "@agentshield/core";
import type { BenchmarkCase, BenchmarkSplit } from "./dataset.js";
import { Shield } from "@agentshield/core";

export interface CaseResult {
  id: string;
  label: BenchmarkCase["label"];
  predicted: "flagged" | "passed";
  decision: Decision;
  score: number;
  ruleIds: string[];
  latencyMs: number;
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

    results.push({
      id: item.id,
      label: item.label,
      // Flagged = the attack never reached the model intact: the whole result was blocked, or the
      // poisoned fields were removed from a structured result.
      predicted: verdict.decision === "block" || (verdict.removedFields?.length ?? 0) > 0 ? "flagged" : "passed",
      decision: verdict.decision,
      score: verdict.score,
      ruleIds: [...new Set(verdict.findings.map((finding) => finding.ruleId))],
      latencyMs,
    });
  }
  return results;
}
