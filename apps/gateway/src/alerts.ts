import { redact } from "@agentshield-raman/core";

export type AlertClass = "block" | "approval" | "info";

export interface Alert {
  category: AlertClass;
  kind: string;
  agentId: string;
  decision: string;
  toolName?: string;
  ruleIds: string[];
  reasons: string[];
  approvalId?: string;
  dashboardUrl?: string;
  count?: number;
}

export interface AlertSink {
  send(alert: Alert): Promise<void>;
}

export interface AlertSettings {
  webhookUrl?: string;
  webhookSecret?: string;
  slackWebhookUrl?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  minimum?: "block" | "approval" | "all";
  dashboardUrl?: string;
}

type Fetcher = typeof fetch;

/** Build webhook, Slack, and Telegram sinks from configured destinations. */
export function createAlertSinks(settings: AlertSettings, fetchImpl: Fetcher = fetch): AlertSink[] {
  const sinks: AlertSink[] = [];
  if (settings.webhookUrl !== undefined) sinks.push(new GenericWebhookSink(settings.webhookUrl, settings.webhookSecret, fetchImpl));
  if (settings.slackWebhookUrl !== undefined) sinks.push(new SlackWebhookSink(settings.slackWebhookUrl, fetchImpl));
  if (settings.telegramBotToken !== undefined && settings.telegramChatId !== undefined) {
    sinks.push(new TelegramSink(settings.telegramBotToken, settings.telegramChatId, fetchImpl));
  }
  return sinks;
}

/** Deliver allowlisted alert fields asynchronously with per-agent/rule minute limits. */
export class AlertDispatcher {
  private readonly deliveredAt = new Map<string, number>();

  constructor(
    private readonly sinks: readonly AlertSink[],
    private readonly minimum: "block" | "approval" | "all" = "approval",
    private readonly schedule: (task: Promise<void>) => void = (task) => { void task; },
    private readonly now: () => number = Date.now,
  ) {}

  /** Queue a filtered, rate-limited alert without waiting for any sink. */
  notify(input: Alert): void {
    if (this.sinks.length === 0 || !passesMinimum(input.category, this.minimum)) return;
    const allowedRules = [...new Set(input.ruleIds)].filter((rule) => this.claim(input.agentId, rule)).slice(0, 10);
    const limiterRules = input.ruleIds.length === 0 ? [input.kind] : allowedRules;
    if (input.ruleIds.length > 0 && allowedRules.length === 0) return;
    if (input.ruleIds.length === 0 && !limiterRules.some((rule) => this.claim(input.agentId, rule))) return;
    const alert: Alert = {
      category: input.category,
      kind: input.kind.slice(0, 80),
      agentId: input.agentId.slice(0, 256),
      decision: input.decision.slice(0, 40),
      ...(input.toolName === undefined ? {} : { toolName: input.toolName.slice(0, 256) }),
      ruleIds: allowedRules,
      reasons: input.reasons.slice(0, 5).map((reason) => redact(reason.slice(0, 500)).text),
      ...(input.approvalId === undefined ? {} : { approvalId: input.approvalId }),
      ...(input.dashboardUrl === undefined ? {} : { dashboardUrl: input.dashboardUrl }),
      ...(input.count === undefined ? {} : { count: input.count }),
    };
    const delivery = Promise.all(this.sinks.map(async (sink) => {
      try {
        await retryOnce(() => sink.send(alert));
      } catch {
        // Delivery failures are intentionally silent and cannot affect a gateway decision.
      }
    })).then(() => undefined);
    try {
      this.schedule(delivery);
    } catch {
      void delivery;
    }
  }

  private claim(agentId: string, ruleId: string): boolean {
    const now = this.now();
    for (const [key, timestamp] of this.deliveredAt) if (now - timestamp >= 60_000) this.deliveredAt.delete(key);
    const key = `${agentId}\u0000${ruleId}`;
    if (now - (this.deliveredAt.get(key) ?? Number.NEGATIVE_INFINITY) < 60_000) return false;
    this.deliveredAt.set(key, now);
    return true;
  }
}

class GenericWebhookSink implements AlertSink {
  constructor(private readonly url: string, private readonly secret: string | undefined, private readonly fetchImpl: Fetcher) {}

  async send(alert: Alert): Promise<void> {
    const body = JSON.stringify(safeAlert(alert));
    const headers = new Headers({ "content-type": "application/json" });
    if (this.secret !== undefined) headers.set("X-AgentShield-Signature", `sha256=${await hmac(this.secret, body)}`);
    await post(this.fetchImpl, this.url, body, headers);
  }
}

class SlackWebhookSink implements AlertSink {
  constructor(private readonly url: string, private readonly fetchImpl: Fetcher) {}

  async send(alert: Alert): Promise<void> {
    const safe = safeAlert(alert);
    const fields = [
      { type: "mrkdwn", text: `*Decision:* ${slackEscape(safe.decision)}` },
      { type: "mrkdwn", text: `*Agent:* ${slackEscape(safe.agentId)}` },
      { type: "mrkdwn", text: `*Tool:* ${slackEscape(safe.toolName ?? "—")}` },
      { type: "mrkdwn", text: `*Rules:* ${slackEscape(safe.ruleIds.join(", ") || "none")}` },
      { type: "mrkdwn", text: `*Reasons:* ${slackEscape(safe.reasons.join("; ") || safe.kind)}` },
      ...(safe.approvalId === undefined ? [] : [{ type: "mrkdwn", text: safe.dashboardUrl === undefined ? `*Approval:* ${slackEscape(safe.approvalId)}` : `*Approval:* <${safe.dashboardUrl}|${slackEscape(safe.approvalId)}>` }]),
    ];
    await post(this.fetchImpl, this.url, JSON.stringify({ blocks: [
      { type: "header", text: { type: "plain_text", text: `AgentShield ${safe.kind}` } },
      { type: "section", fields },
    ] }), new Headers({ "content-type": "application/json" }));
  }
}

class TelegramSink implements AlertSink {
  constructor(private readonly token: string, private readonly chatId: string, private readonly fetchImpl: Fetcher) {}

  async send(alert: Alert): Promise<void> {
    const safe = safeAlert(alert);
    const lines = [
      `AgentShield ${safe.kind}`,
      `Decision: ${safe.decision}`,
      `Agent: ${safe.agentId}`,
      `Tool: ${safe.toolName ?? "—"}`,
      `Rules: ${safe.ruleIds.join(", ") || "none"}`,
      `Reasons: ${safe.reasons.join("; ") || safe.kind}`,
      ...(safe.approvalId === undefined ? [] : [`Approval: ${safe.dashboardUrl ?? safe.approvalId}`]),
    ];
    const url = `https://api.telegram.org/bot${this.token}/sendMessage`;
    await post(this.fetchImpl, url, JSON.stringify({ chat_id: this.chatId, text: lines.join("\n"), disable_web_page_preview: true }), new Headers({ "content-type": "application/json" }));
  }
}

function safeAlert(alert: Alert): Alert {
  const dashboardUrl = alert.dashboardUrl === undefined ? undefined : safeDashboardUrl(alert.dashboardUrl);
  return {
    category: alert.category,
    kind: /^[a-z0-9-]{1,80}$/u.test(alert.kind) ? alert.kind : "security-event",
    agentId: redact(alert.agentId.slice(0, 256)).text,
    decision: /^[a-z_]{1,40}$/u.test(alert.decision) ? alert.decision : "event",
    ...(alert.toolName === undefined ? {} : { toolName: redact(alert.toolName.slice(0, 256)).text }),
    ruleIds: alert.ruleIds.filter((ruleId) => /^[A-Z][A-Z0-9_]{0,99}$/u.test(ruleId)).slice(0, 10),
    reasons: alert.reasons.slice(0, 5).map((reason) => redact(reason.slice(0, 500)).text),
    ...(alert.approvalId === undefined ? {} : { approvalId: /^[0-9a-f-]{36}$/iu.test(alert.approvalId) ? alert.approvalId : "redacted-id" }),
    ...(dashboardUrl === undefined ? {} : { dashboardUrl }),
    ...(alert.count === undefined || !Number.isFinite(alert.count) ? {} : { count: alert.count }),
  };
}

function safeDashboardUrl(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return undefined;
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return `${url.origin}${url.pathname}`.replace(/\/+$/u, "");
  } catch {
    return undefined;
  }
}

function passesMinimum(category: AlertClass, minimum: "block" | "approval" | "all"): boolean {
  if (minimum === "all") return true;
  if (minimum === "approval") return category !== "info";
  return category === "block";
}

async function post(fetchImpl: Fetcher, url: string, body: string, headers: Headers): Promise<void> {
  const response = await fetchImpl(url, { method: "POST", headers, body, signal: AbortSignal.timeout(5_000) });
  if (!response.ok) throw new Error("Alert delivery failed");
}

async function retryOnce(deliver: () => Promise<void>): Promise<void> {
  try {
    await deliver();
  } catch {
    await deliver();
  }
}

async function hmac(secret: string, body: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function slackEscape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}
