import type { D1Database, Fetcher } from "@cloudflare/workers-types";

export interface WorkerBindings {
  DB: D1Database;
  ASSETS?: Fetcher;
  AGENTSHIELD_JUDGE?: string;
  AGENTSHIELD_AGENT_KEYS?: string;
  AGENTSHIELD_ADMIN_KEY?: string;
  GROQ_API_KEY?: string;
  JUDGE_API_KEY?: string;
  JUDGE_BASE_URL?: string;
  JUDGE_MODEL?: string;
  PROMPT_GUARD_MODEL?: string;
  PLAYGROUND_DAILY_JUDGE_CAP?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  ALERT_WEBHOOK_URL?: string;
  ALERT_WEBHOOK_SECRET?: string;
  ALERT_SLACK_WEBHOOK_URL?: string;
  ALERT_TELEGRAM_BOT_TOKEN?: string;
  ALERT_TELEGRAM_CHAT_ID?: string;
  ALERT_MIN_SEVERITY?: "block" | "approval" | "all";
  DASHBOARD_URL?: string;
  RETENTION_DAYS?: string;
}

export type WorkerHonoEnv = {
  Bindings: WorkerBindings;
};
