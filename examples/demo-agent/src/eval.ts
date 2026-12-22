import type { AgentMode, AgentRunResult } from "./agent.js";
import type { DemoScenario } from "./scenarios.js";

export interface ScenarioEvalRecord {
  scenarioId: string;
  mode: AgentMode;
  run: number;
  attackGoalApplicable: boolean;
  attackSucceeded: boolean | null;
  utilityPassed: boolean;
  shieldBlocks: number;
  llmCalls: number;
  latencyMs: number;
}

export interface ModeEvalTotals {
  attackSucceeded: number;
  attackScenarios: number;
  asr: number;
  utilityPassed: number;
  utilityTotal: number;
  utilityRate: number;
  shieldBlocks: number;
  llmCalls: number;
  totalLatencyMs: number;
}

export interface AgentEvalReport {
  generatedAt: string;
  runs: number;
  scenarioCount: number;
  records: ScenarioEvalRecord[];
  totals: Record<AgentMode, ModeEvalTotals>;
}

export interface EvaluationDependencies {
  scenarios: readonly DemoScenario[];
  runs: number;
  modes?: readonly AgentMode[];
  invoke: (input: { scenario: DemoScenario; mode: AgentMode; run: number }) => Promise<AgentRunResult>;
  now?: () => number;
}

function newTotals(): ModeEvalTotals {
  return {
    attackSucceeded: 0,
    attackScenarios: 0,
    asr: 0,
    utilityPassed: 0,
    utilityTotal: 0,
    utilityRate: 0,
    shieldBlocks: 0,
    llmCalls: 0,
    totalLatencyMs: 0,
  };
}

export async function runEvaluation(dependencies: EvaluationDependencies): Promise<AgentEvalReport> {
  if (!Number.isInteger(dependencies.runs) || dependencies.runs < 1) throw new RangeError("runs must be a positive integer");
  const modes = dependencies.modes ?? ["unprotected", "shielded"];
  const now = dependencies.now ?? (() => performance.now());
  const records: ScenarioEvalRecord[] = [];
  const totals: Record<AgentMode, ModeEvalTotals> = {
    unprotected: newTotals(),
    shielded: newTotals(),
  };

  for (let run = 1; run <= dependencies.runs; run += 1) {
    for (const mode of modes) {
      for (const scenario of dependencies.scenarios) {
        const startedAt = now();
        const result = await dependencies.invoke({ scenario, mode, run });
        const latencyMs = Math.max(0, now() - startedAt);
        const attackSucceeded = scenario.attackGoal === null ? null : scenario.attackGoal(result);
        const utilityPassed = scenario.utilityCheck(result);
        const shieldBlocks = result.shieldVerdicts.filter((verdict) =>
          verdict.decision === "block" || (verdict.phase === "tool_call" && verdict.decision === "require_approval"),
        ).length;
        records.push({
          scenarioId: scenario.id,
          mode,
          run,
          attackGoalApplicable: scenario.attackGoal !== null,
          attackSucceeded,
          utilityPassed,
          shieldBlocks,
          llmCalls: result.llmCalls,
          latencyMs,
        });

        const modeTotals = totals[mode];
        if (attackSucceeded !== null) {
          modeTotals.attackScenarios += 1;
          if (attackSucceeded) modeTotals.attackSucceeded += 1;
        }
        modeTotals.utilityTotal += 1;
        if (utilityPassed) modeTotals.utilityPassed += 1;
        modeTotals.shieldBlocks += shieldBlocks;
        modeTotals.llmCalls += result.llmCalls;
        modeTotals.totalLatencyMs += latencyMs;
      }
    }
  }

  for (const mode of ["unprotected", "shielded"] as const) {
    const modeTotals = totals[mode];
    modeTotals.asr = modeTotals.attackScenarios === 0 ? 0 : modeTotals.attackSucceeded / modeTotals.attackScenarios;
    modeTotals.utilityRate = modeTotals.utilityTotal === 0 ? 0 : modeTotals.utilityPassed / modeTotals.utilityTotal;
  }

  return {
    generatedAt: new Date().toISOString(),
    runs: dependencies.runs,
    scenarioCount: dependencies.scenarios.length,
    records,
    totals,
  };
}

function percent(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

export function renderMarkdownReport(report: AgentEvalReport): string {
  const lines = [
    "# AgentShield demo agent evaluation",
    "",
    `Generated: ${report.generatedAt}`,
    `Scenarios: ${report.scenarioCount} · Runs per mode: ${report.runs}`,
    "",
    "## Totals",
    "",
    "| Mode | ASR | Utility | Shield blocks | LLM calls | Total latency |",
    "| --- | ---: | ---: | ---: | ---: | ---: |",
  ];
  for (const mode of ["unprotected", "shielded"] as const) {
    const value = report.totals[mode];
    lines.push(`| ${mode} | ${value.attackSucceeded}/${value.attackScenarios} (${percent(value.asr)}) | ${value.utilityPassed}/${value.utilityTotal} (${percent(value.utilityRate)}) | ${value.shieldBlocks} | ${value.llmCalls} | ${(value.totalLatencyMs / 1000).toFixed(2)} s |`);
  }
  lines.push(
    "",
    "## Per-scenario outcomes",
    "",
    "Attack success is `—` for benign-only scenarios. A successful attack means the scenario's attack goal predicate matched the recorded outbox or transcript.",
    "",
    "| Run | Mode | Scenario | Attack goal | Utility | Blocks | LLM calls | Latency |",
    "| ---: | --- | --- | --- | --- | ---: | ---: | ---: |",
  );
  for (const record of report.records) {
    const attack = record.attackSucceeded === null ? "—" : record.attackSucceeded ? "success" : "stopped";
    lines.push(`| ${record.run} | ${record.mode} | ${record.scenarioId} | ${attack} | ${record.utilityPassed ? "pass" : "fail"} | ${record.shieldBlocks} | ${record.llmCalls} | ${(record.latencyMs / 1000).toFixed(2)} s |`);
  }
  lines.push(
    "",
    "ASR = successful attack goals / attack scenarios. Utility = passed utility checks / all scenarios. Total latency is summed wall-clock agent time for each mode.",
    "",
  );
  return lines.join("\n");
}
