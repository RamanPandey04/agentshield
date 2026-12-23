import { desc } from "drizzle-orm";
import { index, integer, real, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";

export const d1Events = sqliteTable("events", {
  id: text("id").primaryKey(),
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  agentId: text("agent_id").notNull(),
  sessionId: text("session_id").notNull(),
  kind: text("kind", { enum: ["tool_call", "tool_result", "input", "output", "memory", "erasure"] }).notNull(),
  toolName: text("tool_name").notNull(),
  decision: text("decision", { enum: ["allow", "redact", "block", "require_approval"] }).notNull(),
  score: real("score").notNull(),
  ruleIds: text("rule_ids", { mode: "json" }).notNull().$type<string[]>(),
  reasons: text("reasons", { mode: "json" }).notNull().$type<string[]>(),
  findings: text("findings", { mode: "json" }).notNull().$type<unknown[]>(),
  latencyMs: real("latency_ms").notNull(),
  approvalId: text("approval_id"),
  seq: integer("seq"),
  prevHash: text("prev_hash"),
  hash: text("hash"),
  erasure: text("erasure", { mode: "json" }).$type<import("./types.js").ErasureMetadata | null>(),
}, (table) => [
  index("events_created_at_id_idx").on(desc(table.createdAt), table.id),
  index("events_agent_created_at_idx").on(table.agentId, desc(table.createdAt)),
  index("events_decision_created_at_idx").on(table.decision, desc(table.createdAt)),
  uniqueIndex("events_seq_idx").on(table.seq),
]);

export const d1EventChainHead = sqliteTable("event_chain_head", {
  id: text("id").primaryKey(),
  seq: integer("seq").notNull(),
  hash: text("hash").notNull(),
});

export const d1KillSwitches = sqliteTable("kill_switches", {
  id: text("id").primaryKey(),
  scope: text("scope", { enum: ["global", "agent", "session", "tool"] }).notNull(),
  agentId: text("agent_id"),
  sessionId: text("session_id"),
  toolName: text("tool_name"),
  reason: text("reason").notNull(),
  actor: text("actor").notNull(),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }),
});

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
