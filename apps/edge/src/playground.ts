import { combineScores, Shield, type Judge, type Policy } from "@agentshield-raman/core";
import { D1TaintStore } from "@agentshield/gateway/worker";
import { D1CounterStore } from "@agentshield/gateway/worker";
import { createCascadeJudge, createLlmJudge, createPromptGuardJudge } from "@agentshield-raman/judges";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";
import { bundledPolicy } from "./policy.js";
import type { WorkerBindings, WorkerHonoEnv } from "./env.js";

const PLAYGROUND_SALT = "agentshield-public-playground-v1";
const SCAN_SCHEMA = z.object({
  text: z.string().min(1).max(4_000),
  mode: z.enum(["regex", "cascade"]),
  turnstileToken: z.string().max(4_096).optional(),
}).strict();

type LayerName = "heuristics" | "prompt-guard" | "llm-judge";
type LayerTiming = { name: LayerName; verdict: "allow" | "review" | "block" | "error"; ms: number };
type JudgeBundle = { mode: string; fast?: Judge; deep?: Judge; single?: Judge };
type PlaygroundDependencies = {
  fetchImpl?: typeof fetch;
  now?: () => number;
};

const judgeCache = new WeakMap<object, JudgeBundle>();
const policyCache = new WeakMap<object, Policy>();

function apiError(code: string, message: string): { error: { code: string; message: string } } {
  return { error: { code, message } };
}

function parseAgentKeys(raw: string | undefined): Map<string, string> {
  const keys = new Map<string, string>();
  for (const pair of raw?.split(",") ?? []) {
    const separator = pair.indexOf(":");
    if (separator <= 0 || separator === pair.length - 1) continue;
    keys.set(pair.slice(0, separator).trim(), pair.slice(separator + 1).trim());
  }
  return keys;
}

function capFromEnv(env: WorkerBindings): number {
  const parsed = Number(env.PLAYGROUND_DAILY_JUDGE_CAP ?? "45");
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : 45;
}

function judgeBundle(env: WorkerBindings, fetchImpl: typeof fetch): JudgeBundle {
  const existing = judgeCache.get(env.DB);
  if (existing !== undefined) return existing;
  const mode = env.AGENTSHIELD_JUDGE ?? "cascade";
  if (mode === "none") {
    const none = { mode };
    judgeCache.set(env.DB, none);
    return none;
  }
  if (!["llm", "prompt-guard", "cascade"].includes(mode)) throw new Error("Invalid judge configuration");
  const apiKey = env.JUDGE_API_KEY ?? env.GROQ_API_KEY;
  if (apiKey === undefined || apiKey.length === 0) throw new Error("Judge configuration is incomplete");
  const baseUrl = env.JUDGE_BASE_URL ?? "https://api.groq.com/openai/v1";
  const promptGuard = () => createPromptGuardJudge({
    baseUrl,
    apiKey,
    model: env.PROMPT_GUARD_MODEL ?? "meta-llama/llama-prompt-guard-2-86m",
    fetchImpl,
  });
  const llmJudge = () => createLlmJudge({
    baseUrl,
    apiKey,
    model: env.JUDGE_MODEL ?? "openai/gpt-oss-120b",
    fetchImpl,
  });
  const bundle: JudgeBundle = mode === "prompt-guard"
    ? { mode, single: promptGuard() }
    : mode === "llm"
      ? { mode, single: llmJudge() }
      : { mode, fast: promptGuard(), deep: llmJudge() };
  judgeCache.set(env.DB, bundle);
  return bundle;
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function utcDay(now: number): string {
  return new Date(now).toISOString().slice(0, 10);
}

function retrySeconds(now: number, windowMs: number): number {
  return Math.max(1, Math.ceil((windowMs - (now % windowMs)) / 1_000));
}

async function verifyTurnstile(
  env: WorkerBindings,
  token: string | undefined,
  remoteIp: string,
  fetchImpl: typeof fetch,
): Promise<boolean> {
  const secret = env.TURNSTILE_SECRET_KEY;
  if (secret === undefined || secret.length === 0) return true;
  if (token === undefined || token.length === 0) return false;
  try {
    const body = new URLSearchParams({ secret, response: token, remoteip: remoteIp });
    const response = await fetchImpl("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
    });
    if (!response.ok) return false;
    const result: unknown = await response.json();
    return typeof result === "object" && result !== null && (result as { success?: unknown }).success === true;
  } catch {
    return false;
  }
}

function instrument(judge: Judge, name: "prompt-guard" | "llm-judge", layers: LayerTiming[]): Judge {
  return {
    async judge(input) {
      const started = performance.now();
      try {
        const result = await judge.judge(input);
        layers.push({ name, verdict: result.verdict === "injection" && result.confidence >= 0.5 ? "block" : "allow", ms: Math.max(0, performance.now() - started) });
        return result;
      } catch (error) {
        layers.push({ name, verdict: "error", ms: Math.max(0, performance.now() - started) });
        throw error;
      }
    },
  };
}

function requestJudge(bundle: JudgeBundle, layers: LayerTiming[]): Judge | undefined {
  if (bundle.single !== undefined) {
    const name = bundle.mode === "prompt-guard" ? "prompt-guard" : "llm-judge";
    return instrument(bundle.single, name, layers);
  }
  if (bundle.fast !== undefined) {
    return createCascadeJudge({
      fast: instrument(bundle.fast, "prompt-guard", layers),
      ...(bundle.deep === undefined ? {} : { deep: instrument(bundle.deep, "llm-judge", layers) }),
    });
  }
  return undefined;
}

function preview(content: string | undefined, fallback: string): string {
  return (content ?? fallback).slice(0, 4_000);
}

export function createPlaygroundApp(dependencies: PlaygroundDependencies = {}): Hono<WorkerHonoEnv> {
  const app = new Hono<WorkerHonoEnv>();
  const fetchImpl = dependencies.fetchImpl ?? fetch;
  const nowFn = dependencies.now ?? Date.now;

  app.use("/api/playground/scan", bodyLimit({
    maxSize: 32 * 1024,
    onError: (context) => context.json(apiError("PAYLOAD_TOO_LARGE", "Request body exceeds the playground limit"), 413),
  }));

  app.get("/api/playground/config", (context) => {
    const enabled = (context.env.TURNSTILE_SECRET_KEY ?? "").length > 0;
    return context.json({
      turnstileSiteKey: context.env.TURNSTILE_SITE_KEY ?? "",
      turnstile: enabled ? "enabled" : "disabled",
      maxChars: 4_000,
      modes: ["regex", "cascade"],
    });
  });

  app.get("/api/benchmark", async (context) => {
    try {
      const data = await import("./benchmark-summary.json", { with: { type: "json" } });
      return context.json(data.default);
    } catch {
      return context.json(apiError("BENCHMARK_UNAVAILABLE", "Benchmark data is unavailable"), 503);
    }
  });

  app.get("/api/leaderboard", async (context) => {
    try {
      const data = await import("./leaderboard-summary.json", { with: { type: "json" } });
      context.header("Cache-Control", "public, max-age=300");
      return context.json(data.default);
    } catch {
      return context.json(apiError("LEADERBOARD_UNAVAILABLE", "Leaderboard data is unavailable"), 503);
    }
  });

  app.post("/api/playground/scan", async (context) => {
    let untrustedBody: unknown;
    try {
      untrustedBody = await context.req.json();
    } catch {
      return context.json(apiError("INVALID_JSON", "Request body must be valid JSON"), 400);
    }
    const parsed = SCAN_SCHEMA.safeParse(untrustedBody);
    if (!parsed.success) return context.json(apiError("VALIDATION_ERROR", "Text must be between 1 and 4000 characters and mode must be valid"), 400);
    const { text, mode, turnstileToken } = parsed.data;
    const current = nowFn();
    const date = utcDay(current);
    const ip = context.req.header("CF-Connecting-IP") ?? "unknown";
    let counters: D1CounterStore;
    try {
      counters = new D1CounterStore(context.env.DB, nowFn);
      const ipDigest = await sha256(`${ip}${date}${PLAYGROUND_SALT}`);
      const minute = Math.floor(current / 60_000);
      const minuteCount = await counters.incr(`playground:${ipDigest}:minute:${minute}`, 120);
      const dayCount = await counters.incr(`playground:${ipDigest}:day`, 172_800);
      if (minuteCount > 10 || dayCount > 100) {
        const seconds = minuteCount > 10 ? retrySeconds(current, 60_000) : retrySeconds(current, 86_400_000);
        context.header("Retry-After", String(seconds));
        return context.json({ ...apiError("RATE_LIMITED", "Playground rate limit exceeded"), retryAfterSeconds: seconds }, 429);
      }
    } catch {
      return context.json(apiError("RATE_LIMIT_UNAVAILABLE", "Playground limits are temporarily unavailable"), 503);
    }

    if (!await verifyTurnstile(context.env, turnstileToken, ip, fetchImpl)) {
      return context.json(apiError("TURNSTILE_FAILED", "Human verification failed"), 403);
    }

    let degraded = false;
    let judge: Judge | undefined;
    const layers: LayerTiming[] = [];
    if (mode === "cascade") {
      try {
        const dailyCount = await counters.incr(`playground:judge:${date}`, 172_800);
        const cap = capFromEnv(context.env);
        if (dailyCount > cap) degraded = true;
        else judge = requestJudge(judgeBundle(context.env, fetchImpl), layers);
      } catch {
        return context.json(apiError("JUDGE_UNAVAILABLE", "Playground scan is temporarily unavailable"), 503);
      }
    }

    const started = performance.now();
    try {
      let policy = policyCache.get(context.env.DB);
      if (policy === undefined) {
        policy = bundledPolicy();
        policyCache.set(context.env.DB, policy);
      }
      const shield = new Shield({
        policy,
        ...(judge === undefined ? {} : { judge }),
        taint: new D1TaintStore(context.env.DB, nowFn),
        screen: "untrusted",
      });
      const verdict = await shield.scanToolResult({
        agentId: "public-playground",
        sessionId: crypto.randomUUID(),
        toolName: "playground_scan",
        content: text,
        trust: "untrusted",
      });
      const totalMs = Math.max(0, performance.now() - started);
      const judgeMs = layers.reduce((sum, layer) => sum + layer.ms, 0);
      const heuristicScore = combineScores(verdict.findings
        .filter((finding) => finding.detector === "injection" || finding.detector === "unicode" || finding.detector === "encoding" || finding.detector === "exfil")
        .map((finding) => finding.score));
      const heuristicVerdict = heuristicScore >= 0.8 ? "block" : heuristicScore >= 0.4 ? "review" : "allow";
      const outputLayers: LayerTiming[] = [
        { name: "heuristics", verdict: heuristicVerdict, ms: Math.max(0, totalMs - judgeMs) },
        ...layers,
      ];
      return context.json({
        decision: verdict.decision,
        score: verdict.score,
        layers: outputLayers,
        findings: verdict.findings.map(({ ruleId, detector, severity, message }) => ({ ruleId, detector, severity, message })),
        content: preview(verdict.content, text),
        removedFields: verdict.removedFields ?? [],
        removedSpans: verdict.removedSpans ?? [],
        degraded,
        totalMs,
      });
    } catch {
      return context.json(apiError("SCAN_FAILED", "The scan could not be completed"), 503);
    }
  });

  return app;
}
