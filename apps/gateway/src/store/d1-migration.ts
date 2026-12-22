import type { D1Database } from "@cloudflare/workers-types";

export const D1_MIGRATION_SQL = `CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('tool_call', 'tool_result')),
  tool_name TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'block', 'require_approval')),
  score REAL NOT NULL,
  rule_ids TEXT NOT NULL,
  reasons TEXT NOT NULL,
  findings TEXT NOT NULL,
  latency_ms REAL NOT NULL,
  approval_id TEXT
);

CREATE INDEX IF NOT EXISTS events_created_at_id_idx ON events (created_at DESC, id);
CREATE INDEX IF NOT EXISTS events_agent_created_at_idx ON events (agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS events_decision_created_at_idx ON events (decision, created_at DESC);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  args_redacted TEXT NOT NULL,
  args_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'consumed', 'expired')),
  reviewer TEXT,
  decided_at INTEGER,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS approvals_status_created_at_idx ON approvals (status, created_at DESC);

CREATE TABLE IF NOT EXISTS counters (
  key TEXT PRIMARY KEY NOT NULL,
  n INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS taints (
  session_id TEXT PRIMARY KEY NOT NULL,
  expires_at INTEGER NOT NULL
);
`;

export async function applyD1Migration(db: D1Database): Promise<void> {
  const statements = D1_MIGRATION_SQL.split(";").map((statement) => statement.trim()).filter(Boolean);
  await db.batch(statements.map((statement) => db.prepare(statement)));
}
