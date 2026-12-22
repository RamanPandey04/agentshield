import type { Judge } from "@agentshield/core";
import { createCascadeJudge } from "./cascade.js";
import { createLlmJudge } from "./llm-judge.js";
import { createPromptGuardJudge } from "./prompt-guard.js";

export type JudgeEnvironment = Readonly<Record<string, string | undefined>>;

export function judgeFromEnv(env: JudgeEnvironment): Judge | undefined {
  const mode = env.AGENTSHIELD_JUDGE ?? "none";
  if (mode === "none") return undefined;
  if (mode !== "llm" && mode !== "prompt-guard" && mode !== "cascade") {
    throw new Error("AGENTSHIELD_JUDGE must be one of: none, llm, prompt-guard, cascade");
  }

  const apiKey = env.JUDGE_API_KEY ?? env.GROQ_API_KEY;
  if (apiKey === undefined || apiKey.length === 0) {
    throw new Error("JUDGE_API_KEY is required (or provide GROQ_API_KEY)");
  }
  const baseUrl = env.JUDGE_BASE_URL ?? "https://api.groq.com/openai/v1";
  const llm = () => createLlmJudge({
    baseUrl,
    apiKey,
    model: env.JUDGE_MODEL ?? "openai/gpt-oss-120b",
  });
  const guard = () => createPromptGuardJudge({
    baseUrl,
    apiKey,
    model: env.PROMPT_GUARD_MODEL ?? "meta-llama/llama-prompt-guard-2-86m",
  });

  if (mode === "llm") return llm();
  if (mode === "prompt-guard") return guard();
  return createCascadeJudge({ fast: guard(), deep: llm() });
}
