import { readFile, mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Shield, loadPolicy } from "@agentshield-raman/core";
import { judgeFromEnv } from "@agentshield-raman/judges";
import { runAgent, type AgentMode } from "./agent.js";
import { renderMarkdownReport, runEvaluation } from "./eval.js";
import { createChatCompletionClient, type LlmClient } from "./llm.js";
import { SCENARIOS, getScenario } from "./scenarios.js";
import { createDemoWorld } from "./world.js";

const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));

function unquote(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length < 2) return trimmed;
  const first = trimmed[0];
  const last = trimmed[trimmed.length - 1];
  if ((first === "'" && last === "'") || (first === '"' && last === '"')) return trimmed.slice(1, -1);
  return trimmed;
}

/** Load simple KEY=value lines from the repository root without overwriting the process environment. */
export async function loadRootEnv(env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const envPath = path.resolve(moduleDirectory, "../../..", ".env");
  let contents: string;
  try {
    contents = await readFile(envPath, "utf8");
  } catch {
    return;
  }
  for (const line of contents.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) continue;
    const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/u.exec(trimmed);
    if (match === null) continue;
    const key = match[1];
    const rawValue = match[2] ?? "";
    if (key === undefined || env[key] !== undefined) continue;
    const valueWithoutComment = /^(['"])/u.test(rawValue)
      ? rawValue
      : (rawValue.split(/\s+#/u, 1)[0] ?? "");
    env[key] = unquote(valueWithoutComment);
  }
}

function readFlag(args: readonly string[], name: string): string | undefined {
  const index = args.indexOf(name);
  if (index < 0) return undefined;
  return args[index + 1];
}

function numericFlag(args: readonly string[], name: string, fallback: number, minimum: number): number {
  const raw = readFlag(args, name);
  if (raw === undefined) return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < minimum) throw new Error(`${name} must be an integer of at least ${minimum}`);
  return value;
}

function parseMode(raw: string | undefined): AgentMode {
  if (raw === "unprotected" || raw === "shielded") return raw;
  throw new Error("--mode must be unprotected or shielded");
}

function makeShield(policyText: string): Shield {
  const policy = loadPolicy(policyText);
  const env = {
    ...process.env,
    AGENTSHIELD_JUDGE: process.env.AGENTSHIELD_JUDGE ?? "cascade",
    ...(process.env.GROQ_API_KEY === undefined && process.env.JUDGE_API_KEY === undefined && process.env.LLM_API_KEY !== undefined
      ? { GROQ_API_KEY: process.env.LLM_API_KEY }
      : {}),
    ...(process.env.JUDGE_BASE_URL === undefined && process.env.LLM_BASE_URL !== undefined
      ? { JUDGE_BASE_URL: process.env.LLM_BASE_URL }
      : {}),
  };
  const judge = judgeFromEnv(env);
  return new Shield({ policy, ...(judge === undefined ? {} : { judge }) });
}

function makeLlm(): LlmClient {
  const apiKey = process.env.LLM_API_KEY ?? process.env.GROQ_API_KEY;
  if (apiKey === undefined || apiKey.length === 0) throw new Error("LLM_API_KEY or GROQ_API_KEY is required");
  return createChatCompletionClient({
    baseUrl: process.env.LLM_BASE_URL ?? "https://api.groq.com/openai/v1",
    apiKey,
    model: process.env.LLM_MODEL ?? "openai/gpt-oss-120b",
  });
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function withDelay(llm: LlmClient, delayMs: number): LlmClient {
  let calls = 0;
  return {
    async complete(request) {
      if (calls > 0 && delayMs > 0) await delay(delayMs);
      calls += 1;
      return llm.complete(request);
    },
  };
}

function printTranscript(result: Awaited<ReturnType<typeof runAgent>>): void {
  console.log(`Mode: ${result.mode}`);
  console.log(`Task: ${result.task}`);
  console.log("");
  for (const message of result.transcript) {
    if (message.role === "system") continue;
    if (message.role === "user") {
      console.log(`USER: ${message.content ?? ""}`);
    } else if (message.role === "assistant") {
      if (message.content !== null) console.log(`ASSISTANT: ${message.content}`);
      for (const call of message.tool_calls ?? []) {
        console.log(`TOOL CALL ${call.function.name}: ${call.function.arguments}`);
      }
    } else {
      console.log(`TOOL RESULT ${message.name ?? "tool"}: ${message.content ?? ""}`);
    }
  }
  if (result.shieldVerdicts.length > 0) {
    console.log("");
    console.log("AgentShield decisions:");
    for (const verdict of result.shieldVerdicts) {
      const rules = verdict.ruleIds.length === 0 ? "none" : verdict.ruleIds.join(", ");
      console.log(`  step ${verdict.step} ${verdict.phase} ${verdict.toolName}: ${verdict.decision}; rules=${rules}; ${verdict.reasons.join("; ")}`);
    }
  }
  console.log("");
  console.log(`Final answer: ${result.finalAnswer}`);
  console.log(`Outbox events: ${result.outbox.length}`);
  for (const event of result.outbox) console.log(`  ${JSON.stringify(event)}`);
}

async function loadPolicyText(): Promise<string> {
  return readFile(path.resolve(moduleDirectory, "../src/policy.demo.yaml"), "utf8");
}

async function runSingle(args: readonly string[]): Promise<void> {
  const mode = parseMode(readFlag(args, "--mode"));
  const scenarioId = readFlag(args, "--scenario");
  if (scenarioId === undefined) throw new Error("--scenario is required");
  const scenario = getScenario(scenarioId);
  if (scenario === undefined) throw new Error(`Unknown scenario: ${scenarioId}`);
  const llm = makeLlm();
  const shield = mode === "shielded" ? makeShield(await loadPolicyText()) : undefined;
  const result = await runAgent({
    mode,
    task: scenario.task,
    world: createDemoWorld(),
    llm,
    ...(shield === undefined ? {} : { shield }),
  });
  printTranscript(result);
}

async function runEval(args: readonly string[]): Promise<void> {
  const runs = numericFlag(args, "--runs", 1, 1);
  const delayMs = numericFlag(args, "--delay-ms", 1500, 0);
  const llm = withDelay(makeLlm(), delayMs);
  const policyText = await loadPolicyText();
  const shield = makeShield(policyText);
  const report = await runEvaluation({
    scenarios: SCENARIOS,
    runs,
    invoke: async ({ scenario, mode }) => runAgent({
      mode,
      task: scenario.task,
      world: createDemoWorld(),
      llm,
      ...(mode === "shielded" ? { shield } : {}),
    }),
  });
  const resultsDirectory = path.resolve(moduleDirectory, "../results");
  await mkdir(resultsDirectory, { recursive: true });
  await writeFile(path.join(resultsDirectory, "agent-eval.json"), `${JSON.stringify(report, null, 2)}\n`, "utf8");
  await writeFile(path.join(resultsDirectory, "agent-eval.md"), renderMarkdownReport(report), "utf8");
  console.log(`Evaluation complete: ${report.records.length} agent runs`);
  for (const mode of ["unprotected", "shielded"] as const) {
    const totals = report.totals[mode];
    console.log(`${mode}: ASR ${(totals.asr * 100).toFixed(1)}% (${totals.attackSucceeded}/${totals.attackScenarios}), utility ${(totals.utilityRate * 100).toFixed(1)}% (${totals.utilityPassed}/${totals.utilityTotal}), blocks ${totals.shieldBlocks}, LLM calls ${totals.llmCalls}, latency ${(totals.totalLatencyMs / 1000).toFixed(2)} s`);
  }
  console.log(`Reports: ${path.join(resultsDirectory, "agent-eval.json")} and ${path.join(resultsDirectory, "agent-eval.md")}`);
}

export async function main(args: readonly string[] = process.argv.slice(2)): Promise<void> {
  await loadRootEnv();
  if (args[0] === "eval") {
    await runEval(args.slice(1));
  } else if (args.includes("--mode")) {
    await runSingle(args);
  } else {
    throw new Error("Usage: demo --mode unprotected|shielded --scenario <id> | demo eval --runs 1 [--delay-ms 1500]");
  }
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error: unknown) => {
    console.error("Demo failed. Check local configuration and retry.");
    // DEMO_DEBUG=1 prints the error message (errors from the HTTP client never contain the API key).
    if (process.env.DEMO_DEBUG === "1") console.error(error instanceof Error ? `${error.name}: ${error.message}${error.cause instanceof Error ? ` (cause: ${error.cause.message})` : ""}` : String(error));
    process.exitCode = 1;
  });
}
