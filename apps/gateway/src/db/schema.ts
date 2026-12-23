import { index, integer, jsonb, pgEnum, pgTable, real, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";

export const eventKind = pgEnum("event_kind", ["tool_call", "tool_result", "input", "output", "memory", "erasure"]);
export const eventDecision = pgEnum("event_decision", ["allow", "redact", "block", "require_approval"]);
export const approvalStatus = pgEnum("approval_status", ["pending", "approved", "rejected", "consumed", "expired"]);
export const killSwitchScope = pgEnum("kill_switch_scope", ["global", "agent", "session", "tool"]);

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
  seq: integer("seq"),
  prevHash: text("prev_hash"),
  hash: text("hash"),
  erasure: jsonb("erasure").$type<import("../store/types.js").ErasureMetadata | null>(),
}, (table) => [
  index("events_created_at_id_idx").on(table.createdAt.desc(), table.id),
  index("events_agent_created_at_idx").on(table.agentId, table.createdAt.desc()),
  index("events_decision_created_at_idx").on(table.decision, table.createdAt.desc()),
  uniqueIndex("events_seq_idx").on(table.seq),
]);

export const eventChainHead = pgTable("event_chain_head", {
  id: text("id").primaryKey(),
  seq: integer("seq").notNull(),
  hash: text("hash").notNull(),
});

export const killSwitches = pgTable("kill_switches", {
  id: text("id").primaryKey(),
  scope: killSwitchScope("scope").notNull(),
  agentId: text("agent_id"),
  sessionId: text("session_id"),
  toolName: text("tool_name"),
  reason: text("reason").notNull(),
  actor: text("actor").notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }),
});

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

export const schema = { events, approvals, eventChainHead, killSwitches };
