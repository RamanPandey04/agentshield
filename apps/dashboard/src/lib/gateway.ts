import "server-only";
import { z } from "zod";

const decisionSchema = z.enum(["allow", "redact", "block", "require_approval"]);
const approvalStatusSchema = z.enum(["pending", "approved", "rejected", "consumed", "expired"]);

export const eventSchema = z.object({
  id: z.string(),
  createdAt: z.string(),
  agentId: z.string(),
  sessionId: z.string(),
  kind: z.enum(["tool_call", "tool_result"]),
  toolName: z.string(),
  decision: decisionSchema,
  score: z.number().min(0).max(1),
  ruleIds: z.array(z.string()),
  reasons: z.array(z.string()).default([]),
  findings: z.array(z.unknown()).default([]),
  latencyMs: z.number().nullable().optional(),
  approvalId: z.string().nullable().optional(),
});
export type AuditEvent = z.infer<typeof eventSchema>;

export const approvalSchema = z.object({
  id: z.string(),
  createdAt: z.string(),
  agentId: z.string(),
  sessionId: z.string(),
  toolName: z.string(),
  argsRedacted: z.record(z.string(), z.unknown()),
  status: approvalStatusSchema,
  reviewer: z.string().nullable().optional(),
  decidedAt: z.string().nullable().optional(),
  expiresAt: z.string(),
});
export type Approval = z.infer<typeof approvalSchema>;

const eventsEnvelopeSchema = z.union([
  z.array(eventSchema).transform((events) => ({ events, before: null as string | null })),
  z.object({ events: z.array(eventSchema), before: z.string().nullable().optional(), nextBefore: z.string().nullable().optional(), nextCursor: z.string().nullable().optional() })
    .transform((value) => ({ events: value.events, before: value.nextBefore ?? value.nextCursor ?? value.before ?? null })),
]);
const approvalsEnvelopeSchema = z.union([
  z.array(approvalSchema),
  z.object({ approvals: z.array(approvalSchema) }).transform(({ approvals }) => approvals),
]);

const countsSchema = z.object({
  allow: z.number().nonnegative().default(0),
  redact: z.number().nonnegative().default(0),
  block: z.number().nonnegative().default(0),
  require_approval: z.number().nonnegative().default(0),
}).passthrough();
const ruleSchema = z.object({ ruleId: z.string(), count: z.number().nonnegative() });
const statsSchema = z.object({
  window: z.string().optional(),
  totalEvents: z.number().nonnegative().optional(),
  total: z.number().nonnegative().optional(),
  byDecision: countsSchema.optional(),
  countsByDecision: countsSchema.optional(),
  decisions: countsSchema.optional(),
  topRuleIds: z.array(ruleSchema).optional(),
  topRules: z.array(ruleSchema).optional(),
  p50LatencyMs: z.number().nonnegative().optional(),
  p95LatencyMs: z.number().nonnegative().optional(),
  latencyMs: z.object({ p50: z.number().nonnegative().optional(), p95: z.number().nonnegative().optional() }).optional(),
}).superRefine((value, context) => {
  if (value.totalEvents === undefined && value.total === undefined) {
    context.addIssue({ code: "custom", message: "Stats response is missing a total event count." });
  }
  if (!value.byDecision && !value.countsByDecision && !value.decisions) {
    context.addIssue({ code: "custom", message: "Stats response is missing decision counts." });
  }
  if (!value.topRuleIds && !value.topRules) {
    context.addIssue({ code: "custom", message: "Stats response is missing top rule ids." });
  }
  if (value.p50LatencyMs === undefined && value.latencyMs?.p50 === undefined) {
    context.addIssue({ code: "custom", message: "Stats response is missing p50 latency." });
  }
  if (value.p95LatencyMs === undefined && value.latencyMs?.p95 === undefined) {
    context.addIssue({ code: "custom", message: "Stats response is missing p95 latency." });
  }
}).transform((value) => ({
  totalEvents: value.totalEvents ?? value.total ?? 0,
  byDecision: value.byDecision ?? value.countsByDecision ?? value.decisions ?? { allow: 0, redact: 0, block: 0, require_approval: 0 },
  topRuleIds: value.topRuleIds ?? value.topRules ?? [],
  p50LatencyMs: value.p50LatencyMs ?? value.latencyMs?.p50 ?? 0,
  p95LatencyMs: value.p95LatencyMs ?? value.latencyMs?.p95 ?? 0,
}));
export type GatewayStats = z.infer<typeof statsSchema>;

export type GatewayError =
  | { kind: "timeout"; message: string }
  | { kind: "network"; message: string }
  | { kind: "http"; status: number; code: string; message: string }
  | { kind: "invalid_response"; message: string };
export type GatewayResult<T> = { ok: true; data: T } | { ok: false; error: GatewayError };

export interface GatewayClientOptions {
  baseUrl: string;
  adminKey: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export interface EventPage {
  events: AuditEvent[];
  before: string | null;
}

export class GatewayClient {
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(private readonly options: GatewayClientOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 5_000;
  }

  getEvents(params: { limit?: number; before?: string } = {}): Promise<GatewayResult<EventPage>> {
    const query = new URLSearchParams({ limit: String(params.limit ?? 10) });
    if (params.before) query.set("before", params.before);
    return this.request(`/v1/events?${query.toString()}`, eventsEnvelopeSchema);
  }

  getStats(window: "1h" | "24h" | "7d"): Promise<GatewayResult<GatewayStats>> {
    return this.request(`/v1/stats?window=${window}`, statsSchema);
  }

  getApprovals(status: "pending" | "approved" | "rejected"): Promise<GatewayResult<Approval[]>> {
    return this.request(`/v1/approvals?status=${status}`, approvalsEnvelopeSchema);
  }

  decideApproval(id: string, decision: "approve" | "reject", reviewer = "dashboard"): Promise<GatewayResult<{ status: string }>> {
    return this.request(`/v1/approvals/${encodeURIComponent(id)}/decision`, z.object({ status: z.string().optional() }).transform((value) => ({ status: value.status ?? decision })), {
      method: "POST",
      body: JSON.stringify({ decision, reviewer }),
    });
  }

  private async request<T>(path: string, schema: z.ZodType<T>, init: RequestInit = {}): Promise<GatewayResult<T>> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(new URL(path, this.options.baseUrl), {
        ...init,
        signal: controller.signal,
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${this.options.adminKey}`,
          ...(init.body ? { "Content-Type": "application/json" } : {}),
          ...init.headers,
        },
        cache: "no-store",
      });
      let body: unknown;
      try {
        body = await response.json();
      } catch {
        return { ok: false, error: { kind: "invalid_response", message: "Gateway returned invalid JSON." } };
      }
      if (!response.ok) {
        const apiError = z.object({ error: z.object({ code: z.string(), message: z.string() }) }).safeParse(body);
        return {
          ok: false,
          error: {
            kind: "http",
            status: response.status,
            code: apiError.success ? apiError.data.error.code : "HTTP_ERROR",
            message: apiError.success ? apiError.data.error.message : `Gateway returned HTTP ${response.status}.`,
          },
        };
      }
      const parsed = schema.safeParse(body);
      if (!parsed.success) return { ok: false, error: { kind: "invalid_response", message: "Gateway response did not match the expected contract." } };
      return { ok: true, data: parsed.data };
    } catch (error: unknown) {
      if (error instanceof Error && (error.name === "AbortError" || error.name === "TimeoutError")) {
        return { ok: false, error: { kind: "timeout", message: "Gateway request timed out." } };
      }
      return { ok: false, error: { kind: "network", message: "Could not connect to the gateway." } };
    } finally {
      clearTimeout(timer);
    }
  }
}

export function createGatewayClient(overrides: Partial<GatewayClientOptions> = {}): GatewayClient {
  return new GatewayClient({
    baseUrl: overrides.baseUrl ?? process.env.GATEWAY_URL ?? "http://127.0.0.1:8787",
    adminKey: overrides.adminKey ?? process.env.AGENTSHIELD_ADMIN_KEY ?? "",
    ...(overrides.fetchImpl ? { fetchImpl: overrides.fetchImpl } : {}),
    ...(overrides.timeoutMs === undefined ? {} : { timeoutMs: overrides.timeoutMs }),
  });
}
