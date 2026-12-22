import { index, jsonb, pgEnum, pgTable, real, text, timestamp, uuid } from "drizzle-orm/pg-core";

export const eventKind = pgEnum("event_kind", ["tool_call", "tool_result"]);
export const eventDecision = pgEnum("event_decision", ["allow", "redact", "block", "require_approval"]);
export const approvalStatus = pgEnum("approval_status", ["pending", "approved", "rejected", "consumed", "expired"]);

export const events = pgTable("events", {
  id: uuid("id").defaultRandom().primaryKey(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  agentId: text("agent_id").notNull(),
  sessionId: text("session_id").notNull(),
  kind: eventKind("kind").notNull(),
  toolName: text("tool_name").notNull(),
  decision: eventDecision("decision").notNull(),
  score: real("score").notNull(),
  ruleIds: text("rule_ids").array().notNull().$type<string[]>(),
  reasons: jsonb("reasons").notNull().$type<string[]>(),
  findings: jsonb("findings").notNull().$type<unknown[]>(),
  latencyMs: real("latency_ms").notNull(),
  approvalId: uuid("approval_id"),
}, (table) => [
  index("events_created_at_id_idx").on(table.createdAt.desc(), table.id),
  index("events_agent_created_at_idx").on(table.agentId, table.createdAt.desc()),
  index("events_decision_created_at_idx").on(table.decision, table.createdAt.desc()),
]);

export const approvals = pgTable("approvals", {
  id: uuid("id").defaultRandom().primaryKey(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  agentId: text("agent_id").notNull(),
  sessionId: text("session_id").notNull(),
  toolName: text("tool_name").notNull(),
  argsRedacted: jsonb("args_redacted").notNull(),
  argsHash: text("args_hash").notNull(),
  status: approvalStatus("status").notNull().default("pending"),
  reviewer: text("reviewer"),
  decidedAt: timestamp("decided_at", { withTimezone: true }),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
});

export const schema = { events, approvals };
