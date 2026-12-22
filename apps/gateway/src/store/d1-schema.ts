import { desc } from "drizzle-orm";
import { index, integer, real, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const d1Events = sqliteTable("events", {
  id: text("id").primaryKey(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  agentId: text("agent_id").notNull(),
  sessionId: text("session_id").notNull(),
  kind: text("kind", { enum: ["tool_call", "tool_result"] }).notNull(),
  toolName: text("tool_name").notNull(),
  decision: text("decision", { enum: ["allow", "redact", "block", "require_approval"] }).notNull(),
  score: real("score").notNull(),
  ruleIds: text("rule_ids", { mode: "json" }).notNull().$type<string[]>(),
  reasons: text("reasons", { mode: "json" }).notNull().$type<string[]>(),
  findings: text("findings", { mode: "json" }).notNull().$type<unknown[]>(),
  latencyMs: real("latency_ms").notNull(),
  approvalId: text("approval_id"),
}, (table) => [
  index("events_created_at_id_idx").on(desc(table.createdAt), table.id),
  index("events_agent_created_at_idx").on(table.agentId, desc(table.createdAt)),
  index("events_decision_created_at_idx").on(table.decision, desc(table.createdAt)),
]);

export const d1Approvals = sqliteTable("approvals", {
  id: text("id").primaryKey(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  agentId: text("agent_id").notNull(),
  sessionId: text("session_id").notNull(),
  toolName: text("tool_name").notNull(),
  argsRedacted: text("args_redacted", { mode: "json" }).notNull().$type<unknown>(),
  argsHash: text("args_hash").notNull(),
  status: text("status", { enum: ["pending", "approved", "rejected", "consumed", "expired"] }).notNull().default("pending"),
  reviewer: text("reviewer"),
  decidedAt: integer("decided_at", { mode: "timestamp_ms" }),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
}, (table) => [index("approvals_status_created_at_idx").on(table.status, desc(table.createdAt))]);

export const d1Counters = sqliteTable("counters", {
  key: text("key").primaryKey(),
  n: integer("n").notNull(),
  expiresAt: integer("expires_at").notNull(),
});

export const d1Taints = sqliteTable("taints", {
  sessionId: text("session_id").primaryKey(),
  expiresAt: integer("expires_at").notNull(),
});
