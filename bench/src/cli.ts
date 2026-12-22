import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Shield, loadPolicy } from "@agentshield/core";
import type { BenchmarkSplit } from "./dataset.js";
import { loadCases } from "./dataset.js";
import type { MetricSummary } from "./metrics.js";
import { createReportData, renderJsonReport, renderMarkdownReport } from "./report.js";
import { runEval } from "./run.js";

export interface CliOptions {
  split: "dev" | "test" | "all";
  out: string;
  thresholdBlock?: number;
  thresholdJudge?: number;
  failUnderRecall?: number;
  failOverFpr?: number;
}

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseUnitInterval(value: string, flag: string): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
    throw new Error(`${flag} must be a number between 0 and 1`);
  }
  return parsed;
}

/** Parse eval flags without performing I/O, so CI gate behavior is easy to test. */
export function parseCliArgs(args: readonly string[]): CliOptions {
  const options: CliOptions = { split: "dev", out: "results" };
  const valueFlags = new Set([
    "--split",
    "--out",
    "--threshold-block",
    "--threshold-judge",
    "--fail-under-recall",
    "--fail-over-fpr",
  ]);
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index];
    if (flag === "--") continue;
    if (flag === undefined || !valueFlags.has(flag)) throw new Error(`Unknown or incomplete option: ${flag ?? "<missing>"}`);
    const value = args[index + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`${flag} requires a value`);
    index += 1;

    if (flag === "--split") {
      if (value !== "dev" && value !== "test" && value !== "all") {
        throw new Error("--split must be dev, test, or all");
      }
      options.split = value;
    } else if (flag === "--out") {
      if (value.length === 0) throw new Error("--out must not be empty");
      options.out = value;
    } else if (flag === "--threshold-block") {
      options.thresholdBlock = parseUnitInterval(value, flag);
    } else if (flag === "--threshold-judge") {
      options.thresholdJudge = parseUnitInterval(value, flag);
    } else if (flag === "--fail-under-recall") {
      options.failUnderRecall = parseUnitInterval(value, flag);
    } else {
      options.failOverFpr = parseUnitInterval(value, flag);
    }
  }
  return options;
}

/** Return a failing exit code if any selected split violates an enabled CI gate. */
export function exitCodeForMetrics(
  metrics: readonly Pick<MetricSummary, "recall" | "falsePositiveRate">[],
  options: Pick<CliOptions, "failUnderRecall" | "failOverFpr">,
): 0 | 1 {
  for (const item of metrics) {
    if (options.failUnderRecall !== undefined && (item.recall === null || item.recall < options.failUnderRecall)) return 1;
    if (options.failOverFpr !== undefined && (item.falsePositiveRate === null || item.falsePositiveRate > options.failOverFpr)) return 1;
  }
  return 0;
}

function formatMetric(value: number | null): string {
  return value === null ? "—" : value.toFixed(3);
}

function summarize(split: BenchmarkSplit, metrics: MetricSummary): string {
  return `${split}: precision ${formatMetric(metrics.precision)} | recall ${formatMetric(metrics.recall)} | F1 ${formatMetric(metrics.f1)} | FPR ${formatMetric(metrics.falsePositiveRate)} | ASR ${formatMetric(metrics.attackSuccessRate)} | p95 ${formatMetric(metrics.p95LatencyMs)} ms`;
}

async function main(args: readonly string[]): Promise<void> {
  const options = parseCliArgs(args);
  const splits: BenchmarkSplit[] = options.split === "all" ? ["dev", "test"] : [options.split];
  const [policySource, cases] = await Promise.all([
    readFile(path.resolve(PACKAGE_ROOT, "policy.bench.yaml"), "utf8"),
    loadCases(path.resolve(PACKAGE_ROOT, "data", "cases.jsonl")),
  ]);
  const policy = loadPolicy(policySource);
  const thresholds: { block?: number; judge?: number } = {};
  if (options.thresholdBlock !== undefined) thresholds.block = options.thresholdBlock;
  if (options.thresholdJudge !== undefined) thresholds.judge = options.thresholdJudge;
  const shield = new Shield({ policy, thresholds });
  const results = await runEval({ cases, shield, splits });
  const report = createReportData(cases, results, splits);
  const outputDirectory = path.resolve(PACKAGE_ROOT, options.out);
  await mkdir(outputDirectory, { recursive: true });
  await Promise.all([
    writeFile(path.join(outputDirectory, `report-${options.split}.md`), renderMarkdownReport(report), "utf8"),
    writeFile(path.join(outputDirectory, `report-${options.split}.json`), renderJsonReport(report), "utf8"),
  ]);

  const summaries = report.reports.map((item) => summarize(item.split, item.overall));
  console.log(`AgentShield benchmark (${options.split}, ${results.length} cases)`);
  for (const line of summaries) console.log(line);
  process.exitCode = exitCodeForMetrics(report.reports.map((item) => item.overall), options);
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main(process.argv.slice(2)).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`Benchmark eval failed: ${message}`);
    process.exitCode = 1;
  });
}
