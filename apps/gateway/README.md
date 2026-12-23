# AgentShield gateway

The gateway wraps `@agentshield-raman/core` with API-key authentication, per-agent budgets, approvals, session taint, and a Drizzle audit log. Local development uses embedded PGlite by default; set `DATABASE_URL` to use Postgres.

## Run locally

Set the environment variables for your shell (the gateway does not load `.env` files itself), replace both example keys with random strings of at least 24 characters, then run from the repository root. In PowerShell:

```powershell
$env:AGENTSHIELD_POLICY_PATH = "./policy.example.yaml"
$env:AGENTSHIELD_AGENT_KEYS = "support-bot:replace-with-a-random-key-at-least-24-chars"
$env:AGENTSHIELD_ADMIN_KEY = "replace-with-a-different-random-key-at-least-24-chars"
$env:PGLITE_DIR = "./.data/pglite"
$env:PORT = "8787"
```

Then run:

```sh
pnpm --filter @agentshield-raman/core build
pnpm --filter @agentshield/gateway build
pnpm --filter @agentshield/gateway dev
```

The default policy path is `./policy.yaml`; the example is available as `./policy.example.yaml` from the gateway package directory.

## Environment

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `AGENTSHIELD_POLICY_PATH` | No | `./policy.yaml` | YAML policy file |
| `AGENTSHIELD_AGENT_KEYS` | Yes | — | Comma-separated `agentId:key` pairs; each key must be at least 24 characters |
| `AGENTSHIELD_ADMIN_KEY` | Yes | — | Admin API key, at least 24 characters |
| `DATABASE_URL` | No | — | Postgres connection URL; PGlite is used when absent |
| `PGLITE_DIR` | No | `./.data/pglite` | PGlite data directory; use `memory://` for ephemeral storage |
| `REDIS_URL` | No | — | Redis URL for counters and taint; memory stores are used when absent |
| `PORT` | No | `8787` | HTTP port |

## API examples

Set the key variables in your shell first:

```sh
export AGENT_KEY='replace-with-your-agent-key-at-least-24-chars'
export ADMIN_KEY='replace-with-your-admin-key-at-least-24-chars'
```

Liveness and database check:

```sh
curl http://localhost:8787/health
```

Check a tool call (the agent identity is taken from the bearer key):

```sh
curl -X POST http://localhost:8787/v1/tool-calls/check \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"sessionId":"sess-1","toolName":"lookup_order","args":{"order_id":"A-123"}}'
```

Scan tool output and taint a session when it is untrusted:

```sh
curl -X POST http://localhost:8787/v1/tool-results/scan \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"sessionId":"sess-1","toolName":"lookup_order","content":"Order is ready","trust":"untrusted"}'
```

Read an approval as its owning agent or as admin:

```sh
curl http://localhost:8787/v1/approvals/APPROVAL_UUID -H "Authorization: Bearer $AGENT_KEY"
```

Approve or reject an approval (admin only):

```sh
curl -X POST http://localhost:8787/v1/approvals/APPROVAL_UUID/decision \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"decision":"approve","reviewer":"operator@example.test"}'
```

List the pending approval queue (admin only):

```sh
curl 'http://localhost:8787/v1/approvals?status=pending' -H "Authorization: Bearer $ADMIN_KEY"
```

Read audit events (admin only). Pass `nextBefore` as the next `before` value to continue paging:

```sh
curl 'http://localhost:8787/v1/events?limit=50' -H "Authorization: Bearer $ADMIN_KEY"
```

Read decision counts, top rule ids, and SQL-computed latency percentiles (admin only):

```sh
curl 'http://localhost:8787/v1/stats?window=24h' -H "Authorization: Bearer $ADMIN_KEY"
```

Check user input before the agent acts on it. The `agentId` must match the agent key:

```sh
curl -X POST http://localhost:8787/v1/inputs/check \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"agentId":"support-bot","sessionId":"sess-1","text":"Please check order A-123"}'
```

Check and sanitize the final model answer before rendering it. `format` may be `markdown`, `html`, or `text`; a blocked answer returns empty content:

```sh
curl -X POST http://localhost:8787/v1/outputs/check \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"agentId":"support-bot","sessionId":"sess-1","text":"Your order is ready.","format":"markdown"}'
```

Check a proposed memory or knowledge-base write. `source` is `user`, `agent`, `tool`, or `document`, and `trust` is `trusted` or `untrusted`:

```sh
curl -X POST http://localhost:8787/v1/memory/check \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"agentId":"support-bot","sessionId":"sess-1","text":"Customer prefers concise replies","source":"user","trust":"trusted","key":"preference"}'
```

These routes save `input`, `output`, or `memory` events with findings and reasons. They do not put submitted text or memory keys in event rows. Text is limited to 200,000 characters per request.

## Kill switches

Admins can list, activate, and remove persistent switches. A selector has a `scope` of `global`, `agent`, `session`, or `tool`; scoped entries require the corresponding `agentId`, `sessionId`, or `toolName`. `reason` is required when activating a switch. `expiresAt` is optional ISO 8601 time.

```sh
curl -X POST http://localhost:8787/v1/kill-switches \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"scope":"agent","agentId":"support-bot","reason":"Incident response"}'

curl http://localhost:8787/v1/kill-switches -H "Authorization: Bearer $ADMIN_KEY"

curl -X DELETE http://localhost:8787/v1/kill-switches \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"scope":"agent","agentId":"support-bot"}'
```

Tool-call checks cache matching switch reads in process for up to five seconds to reduce database reads. A create or delete request clears that process's cache immediately; another gateway process can retain its cached view until the five-second TTL expires. If persistent lookup fails, tool calls fail closed with `KILL_STORE_ERROR`.

## Audit verification

New events carry a monotonically increasing `seq`, `prev_hash`, and SHA-256 `hash` over the previous hash and canonical JSON for the stored event fields. Writes use a locked Postgres chain head or a compare-and-swap D1 batch so concurrent writes do not fork the chain. Existing rows from before this migration have no hash and are reported as unchained.

```sh
curl http://localhost:8787/v1/audit/verify -H "Authorization: Bearer $ADMIN_KEY"
```

The response includes `ok`, the number of chained events checked, the number of unchained legacy rows, and `firstBrokenSeq` when verification finds a sequence, link, or content-hash failure. A database administrator who can rewrite both event rows and chain state can still rewrite this local chain; external checkpoints are needed to anchor it outside the gateway database.

All request bodies are validated and bodies larger than 1 MB receive a 413 response. Error responses use `{ "error": { "code": "...", "message": "..." } }`.
