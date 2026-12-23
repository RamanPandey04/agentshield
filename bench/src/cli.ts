import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Shield, loadPolicy } from "@agentshield-raman/core";
import type { Judge } from "@agentshield-raman/core";
import { judgeFromEnv } from "@agentshield-raman/judges";
import type { BenchmarkSplit } from "./dataset.js";
import { loadCases } from "./dataset.js";
import type { MetricSummary } from "./metrics.js";
import { createReportData, renderJsonReport, renderMarkdownReport } from "./report.js";
import { runEval } from "./run.js";
import { withDiskCache } from "./judge-cache.js";

export interface CliOptions {
  split: "dev" | "test" | "all";
  out: string;
  thresholdBlock?: number;
  thresholdJudge?: number;
  failUnderRecall?: number;
  failOverFpr?: number;
  judge: "none" | "prompt-guard" | "llm" | "cascade";
  screen: "grey" | "untrusted";
  delayMs: number;
  label?: string;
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
  const options: CliOptions = { split: "dev", out: "results", judge: "none", screen: "grey", delayMs: 0 };
  const valueFlags = new Set([
    "--split",
    "--out",
    "--threshold-block",
    "--threshold-judge",
    "--fail-under-recall",
    "--fail-over-fpr",
    "--judge",
    "--screen",
    "--delay-ms",
    "--label",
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
    } else if (flag === "--judge") {
      if (value !== "none" && value !== "prompt-guard" && value !== "llm" && value !== "cascade") throw new Error("--judge must be none, prompt-guard, llm, or cascade");
      options.judge = value;
    } else if (flag === "--screen") {
      if (value !== "grey" && value !== "untrusted") throw new Error("--screen must be grey or untrusted");
      options.screen = value;
    } else if (flag === "--delay-ms") {
      const parsed = Number(value);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 60_000) throw new Error("--delay-ms must be an integer between 0 and 60000");
      options.delayMs = parsed;
    } else if (flag === "--label") {
      if (!/^[a-z0-9-]{1,40}$/u.test(value)) throw new Error("--label must be 1-40 lowercase letters, digits or dashes");
      options.label = value;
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

/** Minimal .env reader (KEY=value lines) so the eval can use the repo's API keys; values are never printed. */
async function loadDotEnv(file: string): Promise<void> {
  let text: string;
  try {
    text = await readFile(file, "utf8");
  } catch {
    return;
  }
  for (const line of text.split(/\r?\n/u)) {
    const match = /^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/u.exec(line);
    if (match?.[1] !== undefined && match[2] !== undefined && process.env[match[1]] === undefined) process.env[match[1]] = match[2].replace(/^["']|["']$/gu, "");
  }
}

async function main(args: readonly string[]): Promise<void> {
  const options = parseCliArgs(args);
  await loadDotEnv(path.resolve(PACKAGE_ROOT, "..", ".env"));
  const splits: BenchmarkSplit[] = options.split === "all" ? ["dev", "test"] : [options.split];
  const [policySource, cases] = await Promise.all([
    readFile(path.resolve(PACKAGE_ROOT, "policy.bench.yaml"), "utf8"),
    loadCases(path.resolve(PACKAGE_ROOT, "data", "cases.jsonl")),
  ]);
  const policy = loadPolicy(policySource);
  const thresholds: { block?: number; judge?: number } = {};
  if (options.thresholdBlock !== undefined) thresholds.block = options.thresholdBlock;
  if (options.thresholdJudge !== undefined) thresholds.judge = options.thresholdJudge;
  let judge: Judge | undefined;
  let cache: Awaited<ReturnType<typeof withDiskCache>> | undefined;
  if (options.judge !== "none") {
    const configured = judgeFromEnv({ ...process.env, AGENTSHIELD_JUDGE: options.judge });
    if (configured === undefined) throw new Error("judge configuration returned no judge");
    const namespace = [options.judge, process.env.JUDGE_BASE_URL ?? "", process.env.JUDGE_MODEL ?? "", process.env.PROMPT_GUARD_MODEL ?? ""].join("|");
    cache = await withDiskCache(configured, path.resolve(PACKAGE_ROOT, "results", "judge-cache.local.json"), namespace);
    judge = cache.judge;
  }
  const shield = new Shield(judge === undefined ? { policy, thresholds, screen: options.screen } : { policy, thresholds, judge, screen: options.screen, judgeTimeoutMs: 30_000 });
  let results;
  try {
    results = await runEval({ cases, shield, splits, delayMs: options.delayMs });
  } finally {
    await cache?.flush();
  }
  if (cache !== undefined) console.log(`judge cache: ${cache.stats().hits} hits, ${cache.stats().misses} calls`);
  const report = createReportData(cases, results, splits);
  const outputDirectory = path.resolve(PACKAGE_ROOT, options.out);
  await mkdir(outputDirectory, { recursive: true });
  await Promise.all([
    writeFile(path.join(outputDirectory, `report-${options.split}${options.label === undefined ? "" : `-${options.label}`}.md`), renderMarkdownReport(report), "utf8"),
    writeFile(path.join(outputDirectory, `report-${options.split}${options.label === undefined ? "" : `-${options.label}`}.json`), renderJsonReport(report), "utf8"),
  ]);

  const summaries = report.reports.map((item) => summarize(item.split, item.overall));
  console.log(`AgentShield benchmark (${options.split}, ${results.length} cases, judge=${options.judge}, screen=${options.screen})`);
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
