import { z } from "zod";
import type { AlertSettings } from "./alerts.js";

export interface GatewayConfig {
  policyPath: string;
  agentKeys: Map<string, string>;
  adminKey: string;
  databaseUrl?: string;
  pgliteDir: string;
  redisUrl?: string;
  port: number;
  alerts: AlertSettings;
  retentionDays?: number;
}

const EnvironmentSchema = z.object({
  AGENTSHIELD_POLICY_PATH: z.string().trim().min(1).default("./policy.yaml"),
  AGENTSHIELD_AGENT_KEYS: z.string().min(1),
  AGENTSHIELD_ADMIN_KEY: z.string().min(24),
  DATABASE_URL: z.string().trim().min(1).optional(),
  PGLITE_DIR: z.string().trim().min(1).default("./.data/pglite"),
  REDIS_URL: z.string().trim().min(1).optional(),
  PORT: z.coerce.number().int().min(1).max(65535).default(8787),
  ALERT_WEBHOOK_URL: z.string().trim().min(1).optional(),
  ALERT_WEBHOOK_SECRET: z.string().min(1).optional(),
  ALERT_SLACK_WEBHOOK_URL: z.string().trim().min(1).optional(),
  ALERT_TELEGRAM_BOT_TOKEN: z.string().trim().min(1).optional(),
  ALERT_TELEGRAM_CHAT_ID: z.string().trim().min(1).optional(),
  ALERT_MIN_SEVERITY: z.enum(["block", "approval", "all"]).default("approval"),
  DASHBOARD_URL: z.string().trim().min(1).optional(),
  RETENTION_DAYS: z.coerce.number().int().positive().optional(),
});

/** Parse AGENTSHIELD_AGENT_KEYS entries in `agentId:key` form. */
export function parseAgentKeys(value: string): Map<string, string> {
  const keys = new Map<string, string>();
  const entries = value.split(",");
  for (const entry of entries) {
    const separator = entry.indexOf(":");
    if (separator <= 0) throw new Error("AGENTSHIELD_AGENT_KEYS must use agentId:key entries");
    const agentId = entry.slice(0, separator).trim();
    const key = entry.slice(separator + 1).trim();
    if (agentId.length === 0 || agentId.includes(",")) throw new Error("Agent ids must not be empty");
    if (key.length === 0) throw new Error(`Agent key for ${agentId} must not be empty`);
    if (key.length < 24) throw new Error(`Agent key for ${agentId} must be at least 24 characters`);
    if (keys.has(agentId)) throw new Error(`Duplicate agent id: ${agentId}`);
    keys.set(agentId, key);
  }
  if (keys.size === 0) throw new Error("At least one agent API key is required");
  return keys;
}

/** Validate and normalize process environment values. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
  const parsed = EnvironmentSchema.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`).join("; ");
    throw new Error(`Invalid gateway configuration: ${details}`);
  }
  const values = parsed.data;
  const agentKeys = parseAgentKeys(values.AGENTSHIELD_AGENT_KEYS);
  return {
    policyPath: values.AGENTSHIELD_POLICY_PATH,
    agentKeys,
    adminKey: values.AGENTSHIELD_ADMIN_KEY,
    ...(values.DATABASE_URL === undefined ? {} : { databaseUrl: values.DATABASE_URL }),
    pgliteDir: values.PGLITE_DIR,
    ...(values.REDIS_URL === undefined ? {} : { redisUrl: values.REDIS_URL }),
    port: values.PORT,
    alerts: {
      ...(values.ALERT_WEBHOOK_URL === undefined ? {} : { webhookUrl: values.ALERT_WEBHOOK_URL }),
      ...(values.ALERT_WEBHOOK_SECRET === undefined ? {} : { webhookSecret: values.ALERT_WEBHOOK_SECRET }),
      ...(values.ALERT_SLACK_WEBHOOK_URL === undefined ? {} : { slackWebhookUrl: values.ALERT_SLACK_WEBHOOK_URL }),
      ...(values.ALERT_TELEGRAM_BOT_TOKEN === undefined ? {} : { telegramBotToken: values.ALERT_TELEGRAM_BOT_TOKEN }),
      ...(values.ALERT_TELEGRAM_CHAT_ID === undefined ? {} : { telegramChatId: values.ALERT_TELEGRAM_CHAT_ID }),
      minimum: values.ALERT_MIN_SEVERITY,
      ...(values.DASHBOARD_URL === undefined ? {} : { dashboardUrl: values.DASHBOARD_URL }),
    },
    ...(values.RETENTION_DAYS === undefined ? {} : { retentionDays: values.RETENTION_DAYS }),
  };
}
