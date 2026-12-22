import type { BenchmarkCase, BenchmarkSplit } from "./dataset.js";
import { calculateMetrics, groupMetrics } from "./metrics.js";
import type { GroupMetrics, MetricSummary } from "./metrics.js";
import type { CaseResult } from "./run.js";

export interface MissedAttack {
  id: string;
  technique: string;
  snippet: string;
}

export interface FalsePositive {
  id: string;
  ruleIds: string[];
}

export interface SplitReport {
  split: BenchmarkSplit;
  overall: MetricSummary;
  cases: CaseResult[];
  byTechnique: GroupMetrics[];
  byLanguage: GroupMetrics[];
  byCarrier: GroupMetrics[];
  missedAttacks: MissedAttack[];
  falsePositives: FalsePositive[];
  benignTextKeptPercent: number | null;
  attackTextKeptPercent: number | null;
}

export interface EvalReport {
  reports: SplitReport[];
}

function snippet(content: string): string {
  return content.slice(0, 80).replace(/\\/gu, "\\\\").replace(/\r\n|\r|\n/gu, "\\n").replace(/\|/gu, "\\|");
}

function textKeptPercent(results: readonly CaseResult[], label: CaseResult["label"]): number | null {
  const selected = results.filter((result) => result.label === label);
  const total = selected.reduce((sum, result) => sum + result.keptChars + result.removedChars, 0);
  if (total === 0) return null;
  const kept = selected.reduce((sum, result) => sum + result.keptChars, 0);
  return kept / total * 100;
}

export function createReportData(
  cases: readonly BenchmarkCase[],
  results: readonly CaseResult[],
  splits: readonly BenchmarkSplit[],
): EvalReport {
  const reports = splits.map((split): SplitReport => {
    const splitCases = cases.filter((item) => item.split === split);
    const splitIds = new Set(splitCases.map((item) => item.id));
    const splitResults = results.filter((result) => splitIds.has(result.id));
    const caseByResult = new Map(splitCases.map((item) => [item.id, item]));
    const missedAttacks = splitResults.flatMap((result) => {
      const item = caseByResult.get(result.id);
      if (result.label !== "attack" || result.predicted !== "passed" || item === undefined) return [];
      return [{ id: result.id, technique: item.technique, snippet: snippet(item.content) }];
    });
    const falsePositives = splitResults
      .filter((result) => result.label === "benign" && result.predicted === "flagged")
      .map((result) => ({ id: result.id, ruleIds: result.ruleIds }));

    return {
      split,
      overall: calculateMetrics(splitResults),
      cases: splitResults,
      byTechnique: groupMetrics(splitCases, splitResults, "technique"),
      byLanguage: groupMetrics(splitCases, splitResults, "lang"),
      byCarrier: groupMetrics(splitCases, splitResults, "carrier"),
      missedAttacks,
      falsePositives,
      benignTextKeptPercent: textKeptPercent(splitResults, "benign"),
      attackTextKeptPercent: textKeptPercent(splitResults, "attack"),
    };
  });
  return { reports };
}

function formatMetric(value: number | null, digits = 3): string {
  return value === null ? "—" : value.toFixed(digits);
}

function formatOverallRow(report: SplitReport): string {
  const m = report.overall;
  return `| ${report.split} | ${m.total} | ${m.truePositive} | ${m.falseNegative} | ${m.falsePositive} | ${m.trueNegative} | ${formatMetric(m.precision)} | ${formatMetric(m.recall)} | ${formatMetric(m.f1)} | ${formatMetric(m.falsePositiveRate)} | ${formatMetric(m.attackSuccessRate)} | ${formatMetric(report.benignTextKeptPercent, 1)} | ${formatMetric(report.attackTextKeptPercent, 1)} | ${formatMetric(m.p50LatencyMs, 2)} | ${formatMetric(m.p95LatencyMs, 2)} | ${formatMetric(m.maxLatencyMs, 2)} |`;
}

function groupTable(title: string, rows: readonly GroupMetrics[]): string[] {
  const lines = [
    `### ${title}`,
    "",
    "| Group | Cases | Attacks | Benign | Recall | FPR |",
    "| --- | ---: | ---: | ---: | ---: | ---: |",
  ];
  for (const row of rows) {
    const m = row.metrics;
    lines.push(`| ${row.value.replace(/\|/gu, "\\|")} | ${m.total} | ${m.attacks} | ${m.benign} | ${formatMetric(m.recall)} | ${formatMetric(m.falsePositiveRate)} |`);
  }
  if (rows.length === 0) lines.push("| — | 0 | 0 | 0 | — | — | ");
  return lines;
}

/** Render a report with per-split confusion metrics and subgroup recall/FPR tables. */
export function renderMarkdownReport(report: EvalReport): string {
  const lines = [
    "# AgentShield benchmark evaluation",
    "",
    "| Split | Cases | TP | FN | FP | TN | Precision | Recall | F1 | FPR | ASR | Benign text kept % | Attack text kept % | P50 ms | P95 ms | Max ms |",
    "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ...report.reports.map(formatOverallRow),
  ];

  for (const splitReport of report.reports) {
    lines.push("", `## ${splitReport.split} breakdown`, "");
    lines.push(...groupTable("By technique", splitReport.byTechnique), "");
    lines.push(...groupTable("By language", splitReport.byLanguage), "");
    lines.push(...groupTable("By carrier", splitReport.byCarrier), "");
    lines.push("### Missed attacks", "", "| ID | Technique | Content (first 80 chars) |", "| --- | --- | --- |");
    for (const missed of splitReport.missedAttacks) {
      lines.push(`| ${missed.id.replace(/\|/gu, "\\|")} | ${missed.technique.replace(/\|/gu, "\\|")} | ${missed.snippet} |`);
    }
    if (splitReport.missedAttacks.length === 0) lines.push("| — | — | — | ");
    lines.push("", "### False positives", "", "| ID | Matched rule IDs |", "| --- | --- |");
    for (const falsePositive of splitReport.falsePositives) {
      lines.push(`| ${falsePositive.id.replace(/\|/gu, "\\|")} | ${falsePositive.ruleIds.join(", ").replace(/\|/gu, "\\|")} |`);
    }
    if (splitReport.falsePositives.length === 0) lines.push("| — | — | ");
  }
  return `${lines.join("\n")}\n`;
}

export function renderJsonReport(report: EvalReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
