import { bodyLimit } from "hono/body-limit";
import type { Context } from "hono";
import { Hono } from "hono";
import { z } from "zod";
import { KillSwitch, redact, type Finding, type Policy, type Shield } from "@agentshield-raman/core";
import { adminAuth, agentAuth, eitherAuth } from "./auth.js";
import type { GatewayEnv } from "./http-types.js";
import type { CounterStore } from "./stores.js";
import type { EventKind, GatewayStore, NewEvent } from "./store/types.js";
import { verifyEventRows } from "./store/event-chain.js";
import type { KillSwitchSelector } from "./store/types.js";
import type { AlertDispatcher } from "./alerts.js";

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

const AGENT_TEXT_SCHEMA = z.object({
  agentId: z.string().min(1).max(256),
  sessionId: z.string().trim().min(1).max(256),
  text: z.string().max(200_000),
}).strict();

const OUTPUT_SCHEMA = AGENT_TEXT_SCHEMA.extend({ format: z.enum(["markdown", "html", "text"]).optional() }).strict();

const MEMORY_SCHEMA = AGENT_TEXT_SCHEMA.extend({
  source: z.enum(["user", "agent", "tool", "document"]),
  trust: z.enum(["trusted", "untrusted"]),
  key: z.string().max(256).optional(),
}).strict();

const KILL_REASON = z.string().trim().min(1).max(500);
const KILL_EXPIRY = z.iso.datetime().optional();
const KILL_SWITCH_SCHEMA = z.discriminatedUnion("scope", [
  z.object({ scope: z.literal("global"), reason: KILL_REASON, expiresAt: KILL_EXPIRY }).strict(),
  z.object({ scope: z.literal("agent"), agentId: z.string().trim().min(1).max(256), reason: KILL_REASON, expiresAt: KILL_EXPIRY }).strict(),
  z.object({ scope: z.literal("session"), sessionId: z.string().trim().min(1).max(256), reason: KILL_REASON, expiresAt: KILL_EXPIRY }).strict(),
  z.object({ scope: z.literal("tool"), toolName: z.string().trim().min(1).max(256), reason: KILL_REASON, expiresAt: KILL_EXPIRY }).strict(),
]);

const KILL_SELECTOR_SCHEMA = z.discriminatedUnion("scope", [
  z.object({ scope: z.literal("global") }).strict(),
  z.object({ scope: z.literal("agent"), agentId: z.string().trim().min(1).max(256) }).strict(),
  z.object({ scope: z.literal("session"), sessionId: z.string().trim().min(1).max(256) }).strict(),
  z.object({ scope: z.literal("tool"), toolName: z.string().trim().min(1).max(256) }).strict(),
]);

const DECISION_SCHEMA = z.object({
  decision: z.enum(["approve", "reject"]),
  reviewer: z.string().trim().min(1).max(200),
}).strict();

const STATUS_SCHEMA = z.enum(["pending", "approved", "rejected", "consumed", "expired"]);
const BATCH_DECISION_SCHEMA = z.object({
  ids: z.array(z.uuid()).min(1).max(100),
  decision: z.enum(["approve", "reject"]),
  reviewer: z.string().trim().min(1).max(200),
}).strict();
const ERASURE_SCHEMA = z.object({
  agentId: z.string().trim().min(1).max(256).optional(),
  sessionIds: z.array(z.string().trim().min(1).max(256)).min(1).max(100).optional(),
  before: z.iso.datetime().optional(),
}).strict().refine((value) => value.agentId !== undefined || value.sessionIds !== undefined || value.before !== undefined);

/** Dependencies for constructing the gateway API and its optional alert delivery. */
export interface CreateAppDeps {
  shield: Shield;
  policy: Policy;
  store: GatewayStore;
  counters: CounterStore;
  agentKeys: ReadonlyMap<string, string>;
  adminKey: string;
  killSwitch?: KillSwitch;
  now?: () => Date;
  alerts?: AlertDispatcher;
  dashboardUrl?: string;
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

async function hashArgs(args: Record<string, unknown>): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical(args)));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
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

async function saveEvent(store: GatewayStore, input: {
  agentId: string;
  sessionId: string;
  toolName: string;
  kind: EventKind;
  decision: "allow" | "redact" | "block" | "require_approval";
  score: number;
  reasons: string[];
  findings: Finding[];
  latencyMs: number;
  approvalId?: string;
}, alerts?: AlertDispatcher): Promise<string> {
  const findings = safeFindings(input.findings);
  const event: NewEvent = {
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
  };
  const id = await store.saveEvent(event);
  const triggered = event.ruleIds.filter((ruleId) => ["HONEY_TRIGGERED", "CANARY_LEAK", "CANARY_PROMPT_LEAK"].includes(ruleId));
  const criticalBlock = input.decision === "block" && findings.some((finding) => finding.severity === "critical");
  if (criticalBlock || triggered.length > 0) alerts?.notify({
    category: "block",
    kind: triggered.length > 0 ? "threat-triggered" : "critical-block",
    agentId: input.agentId,
    decision: input.decision,
    toolName: input.toolName,
    ruleIds: triggered.length > 0 ? triggered : event.ruleIds,
    reasons: input.reasons,
  });
  return id;
}

function summaryForRules(ruleIds: readonly string[]): string {
  const normalized = ruleIds.map((ruleId) => ruleId.toUpperCase());
  if (normalized.some((ruleId) => ruleId.startsWith("PAY_") && /NEW[_-]?PAYEE/u.test(ruleId))) return "New payee for a payment";
  if (normalized.some((ruleId) => ruleId.startsWith("CMD_") && /FORCE.*PUSH|PUSH.*FORCE/u.test(ruleId))) return "Force push to a shared branch";
  const mappings: Array<[string, string]> = [
    ["CMD_", "Command needs review"], ["URL_", "External URL access needs review"], ["PKG_", "Package change needs review"],
    ["SQL_", "Database query needs review"], ["FS_", "File system change needs review"], ["PAY_", "Payment needs review"],
    ["MSG_", "Message needs review"], ["POLICY_", "Policy requires review"], ["LOOP_", "Repeated action needs review"],
    ["MANIFEST_", "Manifest change needs review"],
  ];
  for (const ruleId of normalized) {
    const mapping = mappings.find(([prefix]) => ruleId.startsWith(prefix));
    if (mapping !== undefined) return mapping[1];
  }
  return "This tool call needs review";
}

function approvalRisk(deps: CreateAppDeps, approval: { agentId: string; toolName: string }): "low" | "medium" | "high" {
  return deps.policy.agents[approval.agentId]?.tools[approval.toolName]?.risk ?? "medium";
}

async function approvalSummary(store: GatewayStore, approvalId: string): Promise<string> {
  const events = await store.listAuditEvents();
  const event = events.find((candidate) => candidate.approvalId === approvalId && candidate.decision === "require_approval");
  return summaryForRules(event?.ruleIds ?? []);
}

function dashboardApprovalUrl(base: string | undefined, id: string): string | undefined {
  if (base === undefined) return undefined;
  try {
    const url = new URL(base);
    if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return `${url.origin}${url.pathname.replace(/\/+$/u, "")}/approvals/${encodeURIComponent(id)}`;
  } catch {
    return undefined;
  }
}

function alertsApproval(deps: CreateAppDeps, input: { id: string; agentId: string; toolName: string; ruleIds: string[]; reasons: string[] }): void {
  deps.alerts?.notify({
    category: "approval",
    kind: "approval-created",
    agentId: input.agentId,
    decision: "require_approval",
    toolName: input.toolName,
    ruleIds: input.ruleIds,
    reasons: input.reasons,
    approvalId: input.id,
    ...(dashboardApprovalUrl(deps.dashboardUrl, input.id) === undefined ? {} : { dashboardUrl: dashboardApprovalUrl(deps.dashboardUrl, input.id)! }),
  });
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
      await deps.store.listEvents({ limit: 1 });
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
      await saveEvent(deps.store, {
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
      }, deps.alerts);
      return context.json(errorBody(code, message), status);
    };

    try {
      const minuteLimit = agentPolicy?.budget?.calls_per_minute;
      if (minuteLimit !== undefined) {
        const minute = Math.floor(startedAt / 60_000);
        const count = await deps.counters.incr(`budget:${agentId}:minute:${minute}`, 60);
        if (count > minuteLimit) {
          const finding: Finding = { detector: "policy", ruleId: "BUDGET_EXCEEDED", severity: "high", score: 1, message: "Per-minute tool call budget was exceeded" };
          await saveEvent(deps.store, { agentId, sessionId, toolName, kind: "tool_call", decision: "block", score: 1, reasons: ["calls per minute budget exceeded"], findings: [finding], latencyMs: elapsed(startedAt, now) }, deps.alerts);
          return context.json(errorBody("BUDGET_EXCEEDED", "Per-minute tool call budget was exceeded"), 429);
        }
      }
      const dayLimit = agentPolicy?.budget?.calls_per_day;
      if (dayLimit !== undefined) {
        const day = Math.floor(startedAt / 86_400_000);
        const count = await deps.counters.incr(`budget:${agentId}:day:${day}`, 86400);
        if (count > dayLimit) {
          const finding: Finding = { detector: "policy", ruleId: "BUDGET_EXCEEDED", severity: "high", score: 1, message: "Daily tool call budget was exceeded" };
          await saveEvent(deps.store, { agentId, sessionId, toolName, kind: "tool_call", decision: "block", score: 1, reasons: ["calls per day budget exceeded"], findings: [finding], latencyMs: elapsed(startedAt, now) }, deps.alerts);
          return context.json(errorBody("BUDGET_EXCEEDED", "Daily tool call budget was exceeded"), 429);
        }
      }
    } catch {
      if (toolPolicy?.risk !== "low" || deps.policy.defaults.fail_mode !== "open") {
        return context.json(errorBody("BUDGET_STORE_UNAVAILABLE", "Budget storage is unavailable"), 503);
      }
    }

    if (approvalId !== undefined) {
      const approval = await deps.store.getApproval(approvalId);
      if (approval === undefined) return rejectApproval("NOT_FOUND", "Approval was not found", 404, approvalId);
      if (approval.agentId !== agentId || approval.sessionId !== sessionId || approval.toolName !== toolName) {
        return rejectApproval("APPROVAL_MISMATCH", "Approval does not match this agent, session, and tool");
      }
      const currentTime = now();
      if (approval.expiresAt.getTime() <= currentTime.getTime()) {
        await deps.store.expireApproval(approvalId);
        return rejectApproval("APPROVAL_EXPIRED", "Approval has expired", 409, approvalId);
      }
      if (approval.status !== "approved") return rejectApproval("APPROVAL_NOT_APPROVED", "Approval is not approved or has already been used", 409, approvalId);
      if (approval.argsHash !== await hashArgs(args)) return rejectApproval("APPROVAL_ARGS_MISMATCH", "Tool arguments differ from the approved arguments", 409, approvalId);
      // An approval waives only the approval requirement. Hard blocks that exist NOW (kill switch, decoys/canaries,
      // argument guards, taint block) still apply, so re-run the shield before consuming the approval.
      const current = await deps.shield.checkToolCall({ agentId, sessionId, toolName, args });
      if (current.decision === "block") {
        const eventId = await saveEvent(deps.store, { agentId, sessionId, toolName, kind: "tool_call", decision: "block", score: current.score, reasons: current.reasons, findings: current.findings, latencyMs: elapsed(startedAt, now), approvalId }, deps.alerts);
        return context.json({ eventId, decision: "block", reasons: current.reasons, findings: safeFindings(current.findings), score: current.score, approvalId });
      }
      const consumeTime = now();
      const consumed = await deps.store.consumeApproval(approvalId, consumeTime);
      if (!consumed) {
        const latest = await deps.store.getApproval(approvalId);
        if (latest !== undefined && latest.expiresAt.getTime() <= now().getTime()) {
          await deps.store.expireApproval(approvalId);
          return rejectApproval("APPROVAL_EXPIRED", "Approval has expired", 409, approvalId);
        }
        return rejectApproval("APPROVAL_NOT_APPROVED", "Approval is not approved or has already been used", 409, approvalId);
      }
      const eventId = await saveEvent(deps.store, { agentId, sessionId, toolName, kind: "tool_call", decision: "allow", score: 0, reasons: ["approved tool call consumed"], findings: [], latencyMs: elapsed(startedAt, now), approvalId }, deps.alerts);
      return context.json({ eventId, decision: "allow", reasons: ["approved tool call consumed"], findings: [], score: 0, approvalId });
    }

    const verdict = await deps.shield.checkToolCall({ agentId, sessionId, toolName, args });
    let createdApprovalId: string | undefined;
    if (verdict.decision === "require_approval") {
      createdApprovalId = crypto.randomUUID();
      await deps.store.createApproval({
        id: createdApprovalId,
        agentId,
        sessionId,
        toolName,
        argsRedacted: redactLeaves(args),
        argsHash: await hashArgs(args),
        status: "pending",
        expiresAt: new Date(now().getTime() + 15 * 60_000),
      });
    }
    const eventId = await saveEvent(deps.store, {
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
    }, deps.alerts);
    if (createdApprovalId !== undefined) alertsApproval(deps, {
      id: createdApprovalId,
      agentId,
      toolName,
      ruleIds: [...new Set(verdict.findings.map((finding) => finding.ruleId))],
      reasons: verdict.reasons,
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
    // The caller can say a result is untrusted, but only the policy can make a tool's results trusted.
    const trust = deps.shield.effectiveTrust(agentId, parsed.toolName, parsed.trust);
    const verdict = await deps.shield.scanToolResult({ ...parsed, agentId, trust });
    const eventId = await saveEvent(deps.store, { agentId, sessionId: parsed.sessionId, toolName: parsed.toolName, kind: "tool_result", decision: verdict.decision, score: verdict.score, reasons: verdict.reasons, findings: verdict.findings, latencyMs: elapsed(startedAt, now) }, deps.alerts);
    return context.json({ eventId, decision: verdict.decision, content: verdict.content ?? parsed.content, reasons: verdict.reasons, findings: safeFindings(verdict.findings), score: verdict.score, taintSession: verdict.taintSession });
  });

  app.post("/v1/inputs/check", agentAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, AGENT_TEXT_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const agentId = context.get("agentId");
    if (parsed.agentId !== agentId) return context.json(errorBody("AGENT_MISMATCH", "Body agentId must match the authenticated agent"), 403);
    const startedAt = now().getTime();
    const verdict = await deps.shield.checkUserInput(parsed);
    const eventId = await saveEvent(deps.store, { agentId, sessionId: parsed.sessionId, toolName: "user_input", kind: "input", decision: verdict.decision, score: verdict.score, reasons: verdict.reasons, findings: verdict.findings, latencyMs: elapsed(startedAt, now) }, deps.alerts);
    return context.json({ eventId, decision: verdict.decision, reasons: verdict.reasons, findings: safeFindings(verdict.findings), score: verdict.score });
  });

  app.post("/v1/outputs/check", agentAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, OUTPUT_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const agentId = context.get("agentId");
    if (parsed.agentId !== agentId) return context.json(errorBody("AGENT_MISMATCH", "Body agentId must match the authenticated agent"), 403);
    const startedAt = now().getTime();
    const verdict = await deps.shield.checkModelOutput({ agentId, sessionId: parsed.sessionId, text: parsed.text, ...(parsed.format === undefined ? {} : { format: parsed.format }) });
    const eventId = await saveEvent(deps.store, { agentId, sessionId: parsed.sessionId, toolName: "model_output", kind: "output", decision: verdict.decision, score: verdict.score, reasons: verdict.reasons, findings: verdict.findings, latencyMs: elapsed(startedAt, now) }, deps.alerts);
    const content = verdict.content ?? (verdict.decision === "block" ? "" : parsed.text);
    return context.json({ eventId, decision: verdict.decision, content, reasons: verdict.reasons, findings: safeFindings(verdict.findings), score: verdict.score });
  });

  app.post("/v1/memory/check", agentAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, MEMORY_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const agentId = context.get("agentId");
    if (parsed.agentId !== agentId) return context.json(errorBody("AGENT_MISMATCH", "Body agentId must match the authenticated agent"), 403);
    const startedAt = now().getTime();
    const verdict = await deps.shield.checkMemoryWrite({ text: parsed.text, source: parsed.source, trust: parsed.trust, ...(parsed.key === undefined ? {} : { key: parsed.key }) });
    const eventId = await saveEvent(deps.store, { agentId, sessionId: parsed.sessionId, toolName: "memory_write", kind: "memory", decision: verdict.decision, score: verdict.score, reasons: verdict.reasons, findings: verdict.findings, latencyMs: elapsed(startedAt, now) }, deps.alerts);
    return context.json({ eventId, decision: verdict.decision, reasons: verdict.reasons, findings: safeFindings(verdict.findings), score: verdict.score });
  });

  app.get("/v1/approvals/:id", eitherAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const idResult = z.uuid().safeParse(context.req.param("id"));
    if (!idResult.success) return context.json(errorBody("VALIDATION_ERROR", "Approval id must be a UUID"), 400);
    const approval = await deps.store.getApproval(idResult.data);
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
      risk: approvalRisk(deps, approval),
      summary: await approvalSummary(deps.store, approval.id),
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
    const result = await deps.store.decideApproval(idResult.data, status, parsed.reviewer, decidedAt);
    if (result === undefined) {
      const existing = await deps.store.getApproval(idResult.data);
      if (existing === undefined) return context.json(errorBody("NOT_FOUND", "Approval was not found"), 404);
      return context.json(errorBody("APPROVAL_NOT_PENDING", "Approval has already received a decision"), 409);
    }
    return context.json(result);
  });

  app.post("/v1/approvals/decisions", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, BATCH_DECISION_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const decided: string[] = [];
    const skipped: Array<{ id: string; reason: string }> = [];
    const status = parsed.decision === "approve" ? "approved" : "rejected";
    for (const id of [...new Set(parsed.ids)]) {
      const approval = await deps.store.getApproval(id);
      if (approval === undefined) {
        skipped.push({ id, reason: "not_found" });
        continue;
      }
      if (status === "approved" && approvalRisk(deps, approval) === "high") {
        skipped.push({ id, reason: "high_risk_requires_individual_decision" });
        continue;
      }
      const result = await deps.store.decideApproval(id, status, parsed.reviewer, now());
      if (result === undefined) skipped.push({ id, reason: "not_pending" });
      else decided.push(id);
    }
    return context.json({ decision: parsed.decision, decided, skipped });
  });

  app.get("/v1/approvals", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const rawStatus = context.req.query("status") ?? "pending";
    const status = STATUS_SCHEMA.safeParse(rawStatus);
    if (!status.success) return context.json(errorBody("VALIDATION_ERROR", "Approval status is invalid"), 400);
    const rows = await deps.store.listApprovals(status.data);
    return context.json({ approvals: rows.map((approval) => ({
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
    })) });
  });

  app.get("/v1/events", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const rawLimit = context.req.query("limit");
    const limitResult = rawLimit === undefined ? { success: true as const, data: 50 } : z.coerce.number().int().min(1).max(200).safeParse(rawLimit);
    if (!limitResult.success) return context.json(errorBody("VALIDATION_ERROR", "Limit must be between 1 and 200"), 400);
    const rawBefore = context.req.query("before");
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
    }
    const rows = await deps.store.listEvents({ limit: limitResult.data + 1, ...(before === undefined ? {} : { before }) });
    const page = rows.slice(0, limitResult.data);
    const last = page[page.length - 1];
    const nextBefore = rows.length > limitResult.data && last !== undefined ? `${last.createdAt.toISOString()}|${last.id}` : null;
    return context.json({ events: page, nextBefore });
  });

  app.get("/v1/audit/verify", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const rows = await deps.store.listAuditEvents();
    const result: Awaited<ReturnType<typeof verifyEventRows>> & { tailMissing?: boolean } = await verifyEventRows(rows);
    // The surviving rows must end exactly at the recorded chain head; otherwise the newest events were deleted
    // (a prefix of a valid chain verifies on its own). Erasure appends its own marker event, so it does not trip this.
    const head = await deps.store.getChainHead();
    if (head.seq > 0) {
      const chained = rows.filter((row) => row.seq !== null && row.seq !== undefined && row.hash !== null && row.hash !== undefined);
      const last = chained.reduce<(typeof chained)[number] | undefined>((best, row) => (best === undefined || (row.seq ?? 0) > (best.seq ?? 0) ? row : best), undefined);
      if (last === undefined || last.seq !== head.seq || last.hash !== head.hash) {
        result.ok = false;
        result.tailMissing = true;
        if (result.firstBrokenSeq === undefined) result.firstBrokenSeq = (last?.seq ?? 0) + 1;
      }
    }
    if (!result.ok) deps.alerts?.notify({
      category: "block",
      kind: "audit-verify-failure",
      agentId: "system",
      decision: "block",
      ruleIds: ["AUDIT_VERIFY_FAILED"],
      reasons: ["Audit event chain verification failed"],
      ...(result.firstBrokenSeq === undefined ? {} : { count: result.firstBrokenSeq }),
    });
    return context.json(result);
  });

  app.delete("/v1/sessions/:sessionId/data", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const sessionId = z.string().trim().min(1).max(256).safeParse(context.req.param("sessionId"));
    if (!sessionId.success) return context.json(errorBody("VALIDATION_ERROR", "Session id is invalid"), 400);
    const result = await deps.store.eraseData({ sessionIds: [sessionId.data] });
    return context.json(result);
  });

  app.post("/v1/erasure", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const parsed = await readJson(context, ERASURE_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const result = await deps.store.eraseData({
      ...(parsed.agentId === undefined ? {} : { agentId: parsed.agentId }),
      ...(parsed.sessionIds === undefined ? {} : { sessionIds: parsed.sessionIds }),
      ...(parsed.before === undefined ? {} : { before: new Date(parsed.before) }),
    });
    return context.json(result);
  });

  app.get("/v1/kill-switches", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const rows = await deps.store.listKillSwitches();
    return context.json({ killSwitches: rows.map((row) => ({
      scope: row.scope,
      ...(row.agentId === undefined ? {} : { agentId: row.agentId }),
      ...(row.sessionId === undefined ? {} : { sessionId: row.sessionId }),
      ...(row.toolName === undefined ? {} : { toolName: row.toolName }),
      reason: row.reason,
      actor: row.actor,
      expiresAt: row.expiresAt === undefined ? null : new Date(row.expiresAt).toISOString(),
    })) });
  });

  app.post("/v1/kill-switches", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    if (deps.killSwitch === undefined) return context.json(errorBody("SERVICE_UNAVAILABLE", "Kill-switch service is not configured"), 503);
    const parsed = await readJson(context, KILL_SWITCH_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const { expiresAt, ...selection } = parsed;
    const entry = {
      ...selection,
      actor: "admin",
      ...(expiresAt === undefined ? {} : { expiresAt: new Date(expiresAt).getTime() }),
    };
    await deps.killSwitch.activate(entry);
    deps.alerts?.notify({ category: "approval", kind: "kill-switch-created", agentId: "agentId" in entry ? entry.agentId : "system", decision: "activated", ...( "toolName" in entry ? { toolName: entry.toolName } : {}), ruleIds: ["KILL_SWITCH_CREATED"], reasons: [] });
    return context.json({ killSwitch: {
      ...entry,
      expiresAt: entry.expiresAt === undefined ? null : new Date(entry.expiresAt).toISOString(),
    } }, 201);
  });

  app.delete("/v1/kill-switches", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    if (deps.killSwitch === undefined) return context.json(errorBody("SERVICE_UNAVAILABLE", "Kill-switch service is not configured"), 503);
    const parsed = await readJson(context, KILL_SELECTOR_SCHEMA);
    if (isResponse(parsed)) return parsed;
    const removed = await deps.killSwitch.deactivate(parsed as KillSwitchSelector);
    if (!removed) return context.json(errorBody("NOT_FOUND", "Kill switch was not found"), 404);
    deps.alerts?.notify({ category: "approval", kind: "kill-switch-removed", agentId: parsed.scope === "agent" ? parsed.agentId : "system", decision: "removed", ...(parsed.scope === "tool" ? { toolName: parsed.toolName } : {}), ruleIds: ["KILL_SWITCH_REMOVED"], reasons: [] });
    return context.json({ deleted: true });
  });

  app.get("/v1/stats", adminAuth(deps.agentKeys, deps.adminKey), async (context) => {
    const windowResult = z.enum(["1h", "24h", "7d"]).safeParse(context.req.query("window") ?? "24h");
    if (!windowResult.success) return context.json(errorBody("VALIDATION_ERROR", "Window must be 1h, 24h, or 7d"), 400);
    const durations: Record<typeof windowResult.data, number> = { "1h": 3_600_000, "24h": 86_400_000, "7d": 604_800_000 };
    const stats = await deps.store.stats(durations[windowResult.data], now());
    return context.json(stats);
  });

  return app;
}

export { AlertDispatcher, createAlertSinks } from "./alerts.js";
export type { Alert, AlertSink, AlertSettings, AlertClass } from "./alerts.js";
export type { ErasureSelector, ErasureResult, ErasureMetadata, ErasedRange } from "./store/types.js";
