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

export const D1_V03_MIGRATION_SQL = `CREATE TABLE events_v03 (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('tool_call', 'tool_result', 'input', 'output', 'memory', 'erasure')),
  tool_name TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'block', 'require_approval')),
  score REAL NOT NULL,
  rule_ids TEXT NOT NULL,
  reasons TEXT NOT NULL,
  findings TEXT NOT NULL,
  latency_ms REAL NOT NULL,
  approval_id TEXT,
  seq INTEGER,
  prev_hash TEXT,
  hash TEXT,
  erasure TEXT
);
INSERT INTO events_v03 (id, created_at, agent_id, session_id, kind, tool_name, decision, score, rule_ids, reasons, findings, latency_ms, approval_id)
SELECT id, created_at, agent_id, session_id, kind, tool_name, decision, score, rule_ids, reasons, findings, latency_ms, approval_id FROM events;
DROP TABLE events;
ALTER TABLE events_v03 RENAME TO events;
CREATE INDEX events_created_at_id_idx ON events (created_at DESC, id);
CREATE INDEX events_agent_created_at_idx ON events (agent_id, created_at DESC);
CREATE INDEX events_decision_created_at_idx ON events (decision, created_at DESC);
CREATE UNIQUE INDEX events_seq_idx ON events (seq);
CREATE TABLE IF NOT EXISTS event_chain_head (id TEXT PRIMARY KEY NOT NULL, seq INTEGER NOT NULL, hash TEXT NOT NULL);
INSERT OR IGNORE INTO event_chain_head (id, seq, hash) VALUES ('events', 0, '0000000000000000000000000000000000000000000000000000000000000000');
CREATE TABLE IF NOT EXISTS kill_switches (
  id TEXT PRIMARY KEY NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('global', 'agent', 'session', 'tool')),
  agent_id TEXT,
  session_id TEXT,
  tool_name TEXT,
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,
  expires_at INTEGER
);
`;

export const D1_V04_MIGRATION_SQL = `CREATE TABLE events_v04 (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('tool_call', 'tool_result', 'input', 'output', 'memory', 'erasure')),
  tool_name TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'block', 'require_approval')),
  score REAL NOT NULL,
  rule_ids TEXT NOT NULL,
  reasons TEXT NOT NULL,
  findings TEXT NOT NULL,
  latency_ms REAL NOT NULL,
  approval_id TEXT,
  seq INTEGER,
  prev_hash TEXT,
  hash TEXT,
  erasure TEXT
);
INSERT INTO events_v04 (id, created_at, agent_id, session_id, kind, tool_name, decision, score, rule_ids, reasons, findings, latency_ms, approval_id, seq, prev_hash, hash)
SELECT id, created_at, agent_id, session_id, kind, tool_name, decision, score, rule_ids, reasons, findings, latency_ms, approval_id, seq, prev_hash, hash FROM events;
DROP TABLE events;
ALTER TABLE events_v04 RENAME TO events;
CREATE INDEX events_created_at_id_idx ON events (created_at DESC, id);
CREATE INDEX events_agent_created_at_idx ON events (agent_id, created_at DESC);
CREATE INDEX events_decision_created_at_idx ON events (decision, created_at DESC);
CREATE UNIQUE INDEX events_seq_idx ON events (seq);
`;

/** Apply the base D1 schema, then safely upgrade existing events to the v0.3 schema. */
export async function applyD1Migration(db: D1Database): Promise<void> {
  const statements = D1_MIGRATION_SQL.split(";").map((statement) => statement.trim()).filter(Boolean);
  await db.batch(statements.map((statement) => db.prepare(statement)));
  const eventTable = await db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'events'").first<{ sql: string }>();
  if (eventTable?.sql.includes("'input'") !== true) {
    const migration = D1_V03_MIGRATION_SQL.split(";").map((statement) => statement.trim()).filter(Boolean);
    await db.batch(migration.map((statement) => db.prepare(statement)));
  } else {
    const tables = (await db.prepare("PRAGMA table_info(events)").all<{ name: string }>()).results;
    const columnNames = new Set(tables.map((column) => column.name));
    const missing = [
      ...(!columnNames.has("seq") ? ["ALTER TABLE events ADD COLUMN seq INTEGER"] : []),
      ...(!columnNames.has("prev_hash") ? ["ALTER TABLE events ADD COLUMN prev_hash TEXT"] : []),
      ...(!columnNames.has("hash") ? ["ALTER TABLE events ADD COLUMN hash TEXT"] : []),
      ...(!columnNames.has("erasure") ? ["ALTER TABLE events ADD COLUMN erasure TEXT"] : []),
    ];
    if (missing.length > 0) await db.batch(missing.map((statement) => db.prepare(statement)));
    await db.batch([
      db.prepare("CREATE UNIQUE INDEX IF NOT EXISTS events_seq_idx ON events (seq)"),
      db.prepare("CREATE TABLE IF NOT EXISTS event_chain_head (id TEXT PRIMARY KEY NOT NULL, seq INTEGER NOT NULL, hash TEXT NOT NULL)"),
      db.prepare("INSERT OR IGNORE INTO event_chain_head (id, seq, hash) VALUES ('events', 0, '0000000000000000000000000000000000000000000000000000000000000000')"),
      db.prepare("CREATE TABLE IF NOT EXISTS kill_switches (id TEXT PRIMARY KEY NOT NULL, scope TEXT NOT NULL CHECK (scope IN ('global', 'agent', 'session', 'tool')), agent_id TEXT, session_id TEXT, tool_name TEXT, reason TEXT NOT NULL, actor TEXT NOT NULL, expires_at INTEGER)"),
    ]);
  }
  const latestEventTable = await db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'events'").first<{ sql: string }>();
  if (latestEventTable?.sql.includes("'erasure'") !== true) {
    const migration = D1_V04_MIGRATION_SQL.split(";").map((statement) => statement.trim()).filter(Boolean);
    await db.batch(migration.map((statement) => db.prepare(statement)));
  }
}
