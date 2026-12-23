import { KillSwitch, Shield } from "@agentshield-raman/core";
import {
  applyD1Migration,
  createApp as createGatewayApp,
  D1CounterStore,
  D1Store,
  D1TaintStore,
  CachedKillSwitchStore,
  AlertDispatcher,
  createAlertSinks,
} from "@agentshield/gateway/worker";
import { judgeFromEnv } from "@agentshield-raman/judges";
import { Hono } from "hono";
import type { MiddlewareHandler } from "hono";
import type { StatusCode } from "hono/utils/http-status";
import { createPlaygroundApp } from "./playground.js";
import type { WorkerBindings, WorkerHonoEnv } from "./env.js";
import { bundledPolicy } from "./policy.js";

type GatewayApp = ReturnType<typeof createGatewayApp>;
type Runtime = { gateway: GatewayApp; pending: Promise<void>[] };
type EdgeDependencies = { fetchImpl?: typeof fetch; now?: () => number };

const runtimes = new WeakMap<object, Runtime>();
const migrations = new WeakMap<object, Promise<void>>();

function gatewayConfiguration(env: WorkerBindings): Runtime {
  const cached = runtimes.get(env.DB);
  if (cached !== undefined) return cached;
  const policy = bundledPolicy();
  const judgeEnv: Record<string, string | undefined> = {
    AGENTSHIELD_JUDGE: env.AGENTSHIELD_JUDGE,
    JUDGE_API_KEY: env.JUDGE_API_KEY,
    GROQ_API_KEY: env.GROQ_API_KEY,
    JUDGE_BASE_URL: env.JUDGE_BASE_URL,
    JUDGE_MODEL: env.JUDGE_MODEL,
    PROMPT_GUARD_MODEL: env.PROMPT_GUARD_MODEL,
  };
  const judge = judgeFromEnv(judgeEnv);
  const store = new D1Store(env.DB);
  const killSwitch = new KillSwitch(new CachedKillSwitchStore(store));
  const pending: Promise<void>[] = [];
  const alerts = new AlertDispatcher(createAlertSinks({
    ...(env.ALERT_WEBHOOK_URL === undefined ? {} : { webhookUrl: env.ALERT_WEBHOOK_URL }),
    ...(env.ALERT_WEBHOOK_SECRET === undefined ? {} : { webhookSecret: env.ALERT_WEBHOOK_SECRET }),
    ...(env.ALERT_SLACK_WEBHOOK_URL === undefined ? {} : { slackWebhookUrl: env.ALERT_SLACK_WEBHOOK_URL }),
    ...(env.ALERT_TELEGRAM_BOT_TOKEN === undefined ? {} : { telegramBotToken: env.ALERT_TELEGRAM_BOT_TOKEN }),
    ...(env.ALERT_TELEGRAM_CHAT_ID === undefined ? {} : { telegramChatId: env.ALERT_TELEGRAM_CHAT_ID }),
    minimum: env.ALERT_MIN_SEVERITY ?? "approval",
    ...(env.DASHBOARD_URL === undefined ? {} : { dashboardUrl: env.DASHBOARD_URL }),
  }), env.ALERT_MIN_SEVERITY ?? "approval", (task) => { pending.push(task); });
  const gateway = createGatewayApp({
    policy,
    shield: new Shield({ policy, ...(judge === undefined ? {} : { judge }), taint: new D1TaintStore(env.DB), screen: "untrusted", killSwitch }),
    store,
    counters: new D1CounterStore(env.DB),
    agentKeys: parseAgentKeys(env.AGENTSHIELD_AGENT_KEYS),
    adminKey: env.AGENTSHIELD_ADMIN_KEY ?? "",
    killSwitch,
    alerts,
    ...(env.DASHBOARD_URL === undefined ? {} : { dashboardUrl: env.DASHBOARD_URL }),
  });
  const runtime = { gateway, pending };
  runtimes.set(env.DB, runtime);
  return runtime;
}

function parseAgentKeys(raw: string | undefined): Map<string, string> {
  const keys = new Map<string, string>();
  for (const entry of raw?.split(",") ?? []) {
    const separator = entry.indexOf(":");
    if (separator <= 0 || separator === entry.length - 1) continue;
    keys.set(entry.slice(0, separator).trim(), entry.slice(separator + 1).trim());
  }
  return keys;
}

async function ensureDatabase(env: WorkerBindings): Promise<void> {
  let migration = migrations.get(env.DB);
  if (migration === undefined) {
    migration = applyD1Migration(env.DB);
    migrations.set(env.DB, migration);
  }
  try {
    await migration;
  } catch (error) {
    migrations.delete(env.DB);
    throw error;
  }
}

function applySecurityHeaders(headers: Headers): void {
  headers.set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self'; img-src 'self' data:; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=()");
}

export function createEdgeApp(dependencies: EdgeDependencies = {}): Hono<WorkerHonoEnv> {
  const app = new Hono<WorkerHonoEnv>();
  app.use("*", async (context, next) => {
    await next();
    applySecurityHeaders(context.res.headers);
  });
  const initialize: MiddlewareHandler<WorkerHonoEnv> = async (context, next) => {
    try {
      await ensureDatabase(context.env as WorkerBindings);
      await next();
    } catch {
      return context.json({ error: { code: "SERVICE_UNAVAILABLE", message: "The service could not complete the request" } }, 503);
    }
  };
  app.use("/health", initialize);
  app.use("/v1/*", initialize);
  app.use("/api/*", initialize);

  const playground = createPlaygroundApp(dependencies);
  app.route("/", playground);

  app.get("/health", async (context) => {
    try {
      return await gatewayConfiguration(context.env).gateway.fetch(context.req.raw);
    } catch {
      return context.json({ error: { code: "SERVICE_UNAVAILABLE", message: "The service could not complete the request" } }, 503);
    }
  });
  app.all("/v1/*", async (context) => {
    try {
      const runtime = gatewayConfiguration(context.env);
      const response = await runtime.gateway.fetch(context.req.raw);
      const tasks = runtime.pending.splice(0);
      if (tasks.length > 0) context.executionCtx.waitUntil(Promise.all(tasks));
      return response;
    } catch {
      return context.json({ error: { code: "SERVICE_UNAVAILABLE", message: "The service could not complete the request" } }, 503);
    }
  });
  app.all("*", async (context) => {
    if (context.env.ASSETS !== undefined) {
      const assetResponse = await context.env.ASSETS.fetch(context.req.url);
      return context.newResponse(await assetResponse.arrayBuffer(), assetResponse.status as StatusCode, Object.fromEntries(assetResponse.headers));
    }
    return context.newResponse("Not found", 404);
  });
  app.onError((_error, context) => context.json({ error: { code: "INTERNAL_ERROR", message: "The service could not complete the request" } }, 500));
  app.notFound((context) => context.json({ error: { code: "NOT_FOUND", message: "Route was not found" } }, 404));
  return app;
}

/** Purge D1 records older than RETENTION_DAYS when a Worker cron trigger runs. */
export function scheduled(_controller: { cron: string }, env: WorkerBindings, context: { waitUntil(task: Promise<unknown>): void }): void {
  const days = Number(env.RETENTION_DAYS);
  if (!Number.isInteger(days) || days <= 0) return;
  const task = ensureDatabase(env).then(() => new D1Store(env.DB).purgeBefore(new Date(Date.now() - days * 86_400_000))).then(() => undefined).catch(() => undefined);
  context.waitUntil(task);
}

const app = createEdgeApp();
export default app;
