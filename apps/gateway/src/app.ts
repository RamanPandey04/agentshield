import { createHash, randomUUID } from "node:crypto";
import { and, asc, desc, eq, gt, gte, inArray, lt, or, sql, type SQL } from "drizzle-orm";
import { bodyLimit } from "hono/body-limit";
import type { Context } from "hono";
import { Hono } from "hono";
import { z } from "zod";
import { redact, type Finding, type Policy, type Shield } from "@agentshield/core";
import { adminAuth, agentAuth, eitherAuth } from "./auth.js";
import type { GatewayDb } from "./db/client.js";
import { approvals, events } from "./db/schema.js";
import type { GatewayEnv } from "./http-types.js";
import type { CounterStore } from "./stores.js";

const CALL_SCHEMA = z.object({
  sessionId: z.string().trim().min(1).max(256),
  toolName: z.string().trim().min(1).max(256),
  args: z.record(z.string(), z.unknown()),
  approvalId: z.uuid().optional(),
}).strict();

const RESULT_SCHEMA = z.object({
  sessionId: z.string().trim().min(1).max(256),
  toolName: z.string().trim().min(1).max(256),
  content: z.string(),
  trust: z.enum(["trusted", "untrusted"]),
}).strict();

const DECISION_SCHEMA = z.object({
  decision: z.enum(["approve", "reject"]),
  reviewer: z.string().trim().min(1).max(200),
}).strict();

const STATUS_SCHEMA = z.enum(["pending", "approved", "rejected", "consumed", "expired"]);

interface CreateAppDeps {
  shield: Shield;
  policy: Policy;
  db: GatewayDb;
  counters: CounterStore;
  agentKeys: ReadonlyMap<string, string>;
  adminKey: string;
  now?: () => Date;
}

interface SafeFinding {
  detector: Finding["detector"];
  ruleId: string;
  severity: Finding["severity"];
  score: number;
  message: string;
  span?: { start: number; end: number };
}

function errorBody(code: string, message: string): { error: { code: string; message: string } } {
  return { error: { code, message } };
}

function safeFindings(findings: Finding[]): SafeFinding[] {
  return findings.map((finding) => ({
    detector: finding.detector,
    ruleId: finding.ruleId,
    severity: finding.severity,
    score: finding.score,
    message: finding.message,
    ...(finding.span === undefined ? {} : { span: finding.span }),
  }));
}

function canonical(value: unknown): string {
  const encode = (item: unknown): string => {
    if (Array.isArray(item)) return `[${item.map(encode).join(",")}]`;
    if (typeof item === "object" && item !== null) {
      const input = item as Record<string, unknown>;
      return `{${Object.keys(input).sort().map((key) => `${JSON.stringify(key)}:${encode(input[key])}`).join(",")}}`;
    }
    return JSON.stringify(item) ?? "null";
  };
  return encode(value);
}

function hashArgs(args: Record<string, unknown>): string {
  return createHash("sha256").update(canonical(args)).digest("hex");
}

function redactLeaves(value: unknown): unknown {
  if (typeof value === "string") return redact(value).text;
  if (Array.isArray(value)) return value.map(redactLeaves);
  if (typeof value === "object" && value !== null) {
    const result: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value)) {
      Object.defineProperty(result, key, { value: redactLeaves(child), enumerable: true, configurable: true, writable: true });
    }
    return result;
  }
  return value;
}

function elapsed(startedAt: number, now: () => Date): number {
  return Math.max(0, now().getTime() - startedAt);
}

async function saveEvent(input: {
  db: GatewayDb;
  agentId: string;
  sessionId: string;
  toolName: string;
  kind: "tool_call" | "tool_result";
  decision: "allow" | "redact" | "block" | "require_approval";
  score: number;
  reasons: string[];
  findings: Finding[];
  latencyMs: number;
  approvalId?: string;
}): Promise<string> {
  const findings = safeFindings(input.findings);
  const inserted = await input.db.insert(events).values({
    id: randomUUID(),
    agentId: input.agentId,
    sessionId: input.sessionId,
    kind: input.kind,
    toolName: input.toolName,
    decision: input.decision,
    score: input.score,
    ruleIds: [...new Set(findings.map((finding) => finding.ruleId))],
    reasons: input.reasons,
    findings,
    latencyMs: input.latencyMs,
    ...(input.approvalId === undefined ? {} : { approvalId: input.approvalId }),
  }).returning();
  const created = inserted[0];
  if (created === undefined) throw new Error("Event insert did not return an id");
  return created.id;
}

async function readJson<T>(context: Context<GatewayEnv>, schema: z.ZodType<T>): Promise<T | Response> {
  let body: unknown;
  try {
    body = await context.req.json();
  } catch {
    return context.json(errorBody("INVALID_JSON", "Request body must be valid JSON"), 400);
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) return context.json(errorBody("VALIDATION_ERROR", "Request body does not match the required schema"), 400);
  return parsed.data;
}

function isResponse(value: unknown): value is Response {
  return value instanceof Response;
}

/** Build the testable Hono API. All identity is derived from authenticated keys. */
export function createApp(deps: CreateAppDeps): Hono<GatewayEnv> {
  const app = new Hono<GatewayEnv>();
  const now = deps.now ?? (() => new Date());

  app.use("*", bodyLimit({
    maxSize: 1024 * 1024,
    onError: (context) => context.json(errorBody("PAYLOAD_TOO_LARGE", "Request body exceeds 1 MB"), 413),
  }));

  app.onError((error, context) => {
    if (error.name === "HTTPException" && "status" in error && error.status === 413) {
      return context.json(errorBody("PAYLOAD_TOO_LARGE", "Request body exceeds 1 MB"), 413);
    }
    return context.json(errorBody("SERVICE_UNAVAILABLE", "The gateway could not complete the request"), 503);
  });
  app.notFound((context) => context.json(errorBody("NOT_FOUND", "Route was not found"), 404));

  app.get("/health", async (context) => {
    try {
      await deps.db.select({ id: events.id }).from(events).limit(1);
    } catch {
      return context.json(errorBody("SERVICE_UNAVAILABLE", "Database health check failed"), 503);
    }
    return context.json({ status: "ok" });
  });

  app.post("/v1/tool-calls/check", agentAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, CALL_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const agentId = context.get("agentId");
    const startedAt = now().getTime();
    const { args, sessionId, toolName, approvalId } = parsed;
    const agentPolicy = deps.policy.agents[agentId];
    const toolPolicy = agentPolicy?.tools[toolName];
    const rejectApproval = async (code: string, message: string, status: 409 | 404 = 409, auditApprovalId?: string): Promise<Response> => {
      const finding: Finding = { detector: "policy", ruleId: code, severity: "high", score: 1, message: "Approval validation did not pass" };
      await saveEvent({
        db: deps.db,
        agentId,
        sessionId,
        toolName,
        kind: "tool_call",
        decision: "block",
        score: 1,
        reasons: [message],
        findings: [finding],
        latencyMs: elapsed(startedAt, now),
        ...(auditApprovalId === undefined ? {} : { approvalId: auditApprovalId }),
      });
      return context.json(errorBody(code, message), status);
    };

    try {
      const minuteLimit = agentPolicy?.budget?.calls_per_minute;
      if (minuteLimit !== undefined) {
        const minute = Math.floor(startedAt / 60_000);
        const count = await deps.counters.incr(`budget:${agentId}:minute:${minute}`, 60);
        if (count > minuteLimit) {
          const finding: Finding = { detector: "policy", ruleId: "BUDGET_EXCEEDED", severity: "high", score: 1, message: "Per-minute tool call budget was exceeded" };
          await saveEvent({ db: deps.db, agentId, sessionId, toolName, kind: "tool_call", decision: "block", score: 1, reasons: ["calls per minute budget exceeded"], findings: [finding], latencyMs: elapsed(startedAt, now) });
          return context.json(errorBody("BUDGET_EXCEEDED", "Per-minute tool call budget was exceeded"), 429);
        }
      }
      const dayLimit = agentPolicy?.budget?.calls_per_day;
      if (dayLimit !== undefined) {
        const day = Math.floor(startedAt / 86_400_000);
        const count = await deps.counters.incr(`budget:${agentId}:day:${day}`, 86400);
        if (count > dayLimit) {
          const finding: Finding = { detector: "policy", ruleId: "BUDGET_EXCEEDED", severity: "high", score: 1, message: "Daily tool call budget was exceeded" };
          await saveEvent({ db: deps.db, agentId, sessionId, toolName, kind: "tool_call", decision: "block", score: 1, reasons: ["calls per day budget exceeded"], findings: [finding], latencyMs: elapsed(startedAt, now) });
          return context.json(errorBody("BUDGET_EXCEEDED", "Daily tool call budget was exceeded"), 429);
        }
      }
    } catch {
      if (toolPolicy?.risk !== "low" || deps.policy.defaults.fail_mode !== "open") {
        return context.json(errorBody("BUDGET_STORE_UNAVAILABLE", "Budget storage is unavailable"), 503);
      }
    }

    if (approvalId !== undefined) {
      const found = await deps.db.select().from(approvals).where(eq(approvals.id, approvalId)).limit(1);
      const approval = found[0];
      if (approval === undefined) return rejectApproval("NOT_FOUND", "Approval was not found", 404, approvalId);
      if (approval.agentId !== agentId || approval.sessionId !== sessionId || approval.toolName !== toolName) {
        return rejectApproval("APPROVAL_MISMATCH", "Approval does not match this agent, session, and tool");
      }
      const currentTime = now();
      if (approval.expiresAt.getTime() <= currentTime.getTime()) {
        await deps.db.update(approvals).set({ status: "expired" }).where(and(eq(approvals.id, approvalId), inArray(approvals.status, ["pending", "approved"])));
        return rejectApproval("APPROVAL_EXPIRED", "Approval has expired", 409, approvalId);
      }
      if (approval.status !== "approved") return rejectApproval("APPROVAL_NOT_APPROVED", "Approval is not approved or has already been used", 409, approvalId);
      if (approval.argsHash !== hashArgs(args)) return rejectApproval("APPROVAL_ARGS_MISMATCH", "Tool arguments differ from the approved arguments", 409, approvalId);
      const consumeTime = now();
      const consumed = await deps.db.update(approvals).set({ status: "consumed" }).where(and(eq(approvals.id, approvalId), eq(approvals.status, "approved"), gt(approvals.expiresAt, consumeTime))).returning();
      if (consumed.length === 0) {
        const latestRows = await deps.db.select().from(approvals).where(eq(approvals.id, approvalId)).limit(1);
        const latest = latestRows[0];
        if (latest !== undefined && latest.expiresAt.getTime() <= now().getTime()) {
          await deps.db.update(approvals).set({ status: "expired" }).where(and(eq(approvals.id, approvalId), inArray(approvals.status, ["pending", "approved"])));
          return rejectApproval("APPROVAL_EXPIRED", "Approval has expired", 409, approvalId);
        }
        return rejectApproval("APPROVAL_NOT_APPROVED", "Approval is not approved or has already been used", 409, approvalId);
      }
      const eventId = await saveEvent({ db: deps.db, agentId, sessionId, toolName, kind: "tool_call", decision: "allow", score: 0, reasons: ["approved tool call consumed"], findings: [], latencyMs: elapsed(startedAt, now), approvalId });
      return context.json({ eventId, decision: "allow", reasons: ["approved tool call consumed"], findings: [], score: 0, approvalId });
    }

    const verdict = await deps.shield.checkToolCall({ agentId, sessionId, toolName, args });
    let createdApprovalId: string | undefined;
    if (verdict.decision === "require_approval") {
      createdApprovalId = randomUUID();
      await deps.db.insert(approvals).values({
        id: createdApprovalId,
        agentId,
        sessionId,
        toolName,
        argsRedacted: redactLeaves(args),
        argsHash: hashArgs(args),
        status: "pending",
        expiresAt: new Date(now().getTime() + 15 * 60_000),
      });
    }
    const eventId = await saveEvent({
      db: deps.db,
      agentId,
      sessionId,
      toolName,
      kind: "tool_call",
      decision: verdict.decision,
      score: verdict.score,
      reasons: verdict.reasons,
      findings: verdict.findings,
      latencyMs: elapsed(startedAt, now),
      ...(createdApprovalId === undefined ? {} : { approvalId: createdApprovalId }),
    });
    return context.json({
      eventId,
      decision: verdict.decision,
      reasons: verdict.reasons,
      findings: safeFindings(verdict.findings),
      score: verdict.score,
      ...(verdict.args === undefined ? {} : { args: verdict.args }),
      ...(createdApprovalId === undefined ? {} : { approvalId: createdApprovalId }),
    });
  });

  app.post("/v1/tool-results/scan", agentAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, RESULT_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const agentId = context.get("agentId");
    const startedAt = now().getTime();
    const verdict = await deps.shield.scanToolResult({ ...parsed, agentId });
    const eventId = await saveEvent({ db: deps.db, agentId, sessionId: parsed.sessionId, toolName: parsed.toolName, kind: "tool_result", decision: verdict.decision, score: verdict.score, reasons: verdict.reasons, findings: verdict.findings, latencyMs: elapsed(startedAt, now) });
    return context.json({ eventId, decision: verdict.decision, content: verdict.content ?? parsed.content, reasons: verdict.reasons, findings: safeFindings(verdict.findings), score: verdict.score, taintSession: verdict.taintSession });
  });

  app.get("/v1/approvals/:id", eitherAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const idResult = z.uuid().safeParse(context.req.param("id"));
    if (!idResult.success) return context.json(errorBody("VALIDATION_ERROR", "Approval id must be a UUID"), 400);
    const found = await deps.db.select().from(approvals).where(eq(approvals.id, idResult.data)).limit(1);
    const approval = found[0];
    if (approval === undefined) return context.json(errorBody("NOT_FOUND", "Approval was not found"), 404);
    if (context.get("authRole") === "agent" && context.get("agentId") !== approval.agentId) {
      return context.json(errorBody("FORBIDDEN", "Agents may only read their own approvals"), 403);
    }
    return context.json({
      id: approval.id,
      createdAt: approval.createdAt,
      agentId: approval.agentId,
      sessionId: approval.sessionId,
      toolName: approval.toolName,
      args: approval.argsRedacted,
      status: approval.status,
      reviewer: approval.reviewer,
      decidedAt: approval.decidedAt,
      expiresAt: approval.expiresAt,
    });
  });

  app.post("/v1/approvals/:id/decision", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const idResult = z.uuid().safeParse(context.req.param("id"));
    if (!idResult.success) return context.json(errorBody("VALIDATION_ERROR", "Approval id must be a UUID"), 400);
    const parsed = await readJson(context, DECISION_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const status = parsed.decision === "approve" ? "approved" : "rejected";
    const decidedAt = now();
    const updated = await deps.db.update(approvals).set({ status, reviewer: parsed.reviewer, decidedAt }).where(and(eq(approvals.id, idResult.data), eq(approvals.status, "pending"))).returning();
    const result = updated[0];
    if (result === undefined) {
      const existing = await deps.db.select({ id: approvals.id }).from(approvals).where(eq(approvals.id, idResult.data)).limit(1);
      if (existing.length === 0) return context.json(errorBody("NOT_FOUND", "Approval was not found"), 404);
      return context.json(errorBody("APPROVAL_NOT_PENDING", "Approval has already received a decision"), 409);
    }
    return context.json(result);
  });

  app.get("/v1/approvals", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const rawStatus = context.req.query("status") ?? "pending";
    const status = STATUS_SCHEMA.safeParse(rawStatus);
    if (!status.success) return context.json(errorBody("VALIDATION_ERROR", "Approval status is invalid"), 400);
    const rows = await deps.db.select({
      id: approvals.id,
      createdAt: approvals.createdAt,
      agentId: approvals.agentId,
      sessionId: approvals.sessionId,
      toolName: approvals.toolName,
      args: approvals.argsRedacted,
      status: approvals.status,
      reviewer: approvals.reviewer,
      decidedAt: approvals.decidedAt,
      expiresAt: approvals.expiresAt,
    }).from(approvals).where(eq(approvals.status, status.data)).orderBy(desc(approvals.createdAt), desc(approvals.id));
    return context.json({ approvals: rows });
  });

  app.get("/v1/events", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const rawLimit = context.req.query("limit");
    const limitResult = rawLimit === undefined ? { success: true as const, data: 50 } : z.coerce.number().int().min(1).max(200).safeParse(rawLimit);
    if (!limitResult.success) return context.json(errorBody("VALIDATION_ERROR", "Limit must be between 1 and 200"), 400);
    const rawBefore = context.req.query("before");
    let beforePredicate: SQL | undefined;
    let before: { createdAt: Date; id: string } | undefined;
    if (rawBefore !== undefined) {
      const delimiter = rawBefore.lastIndexOf("|");
      if (delimiter <= 0) return context.json(errorBody("VALIDATION_ERROR", "Before must use <iso timestamp>|<uuid>"), 400);
      const dateString = rawBefore.slice(0, delimiter);
      const parsedDateResult = z.iso.datetime().safeParse(dateString);
      const parsedDate = new Date(dateString);
      const parsedId = z.uuid().safeParse(rawBefore.slice(delimiter + 1));
      if (!parsedDateResult.success || !Number.isFinite(parsedDate.getTime()) || !parsedId.success) {
        return context.json(errorBody("VALIDATION_ERROR", "Before must use <iso timestamp>|<uuid>"), 400);
      }
      before = { createdAt: parsedDate, id: parsedId.data };
      beforePredicate = or(lt(events.createdAt, before.createdAt), and(eq(events.createdAt, before.createdAt), gt(events.id, before.id)));
    }
    const query = deps.db.select().from(events).orderBy(desc(events.createdAt), asc(events.id)).limit(limitResult.data + 1);
    const rows = beforePredicate === undefined ? await query : await query.where(beforePredicate);
    const page = rows.slice(0, limitResult.data);
    const last = page[page.length - 1];
    const nextBefore = rows.length > limitResult.data && last !== undefined ? `${last.createdAt.toISOString()}|${last.id}` : null;
    return context.json({ events: page, nextBefore });
  });

  app.get("/v1/stats", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const windowResult = z.enum(["1h", "24h", "7d"]).safeParse(context.req.query("window") ?? "24h");
    if (!windowResult.success) return context.json(errorBody("VALIDATION_ERROR", "Window must be 1h, 24h, or 7d"), 400);
    const durations: Record<typeof windowResult.data, number> = { "1h": 3_600_000, "24h": 86_400_000, "7d": 604_800_000 };
    const cutoff = new Date(now().getTime() - durations[windowResult.data]);
    const rows = await deps.db.select({ decision: events.decision, ruleIds: events.ruleIds }).from(events).where(gte(events.createdAt, cutoff));
    const counts: Record<"allow" | "redact" | "block" | "require_approval", number> = { allow: 0, redact: 0, block: 0, require_approval: 0 };
    const ruleCounts = new Map<string, number>();
    for (const row of rows) {
      counts[row.decision] += 1;
      for (const ruleId of row.ruleIds) ruleCounts.set(ruleId, (ruleCounts.get(ruleId) ?? 0) + 1);
    }
    const topRuleIds = [...ruleCounts].map(([ruleId, count]) => ({ ruleId, count })).sort((left, right) => right.count - left.count || left.ruleId.localeCompare(right.ruleId)).slice(0, 10);
    const latencyRows = await deps.db.select({
      p50: sql<number | null>`percentile_cont(0.5) within group (order by ${events.latencyMs})`,
      p95: sql<number | null>`percentile_cont(0.95) within group (order by ${events.latencyMs})`,
    }).from(events).where(gte(events.createdAt, cutoff));
    const latency = latencyRows[0];
    return context.json({ window: windowResult.data, counts, topRuleIds, latencyMs: { p50: latency?.p50 ?? null, p95: latency?.p95 ?? null } });
  });

  return app;
}
