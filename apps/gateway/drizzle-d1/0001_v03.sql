CREATE TABLE events_v03 (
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
