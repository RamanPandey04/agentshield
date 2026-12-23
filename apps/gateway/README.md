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
| `ALERT_WEBHOOK_URL` | No | — | Generic JSON webhook destination |
| `ALERT_WEBHOOK_SECRET` | No | — | Optional HMAC-SHA256 signing secret for the generic webhook |
| `ALERT_SLACK_WEBHOOK_URL` | No | — | Slack incoming webhook destination |
| `ALERT_TELEGRAM_BOT_TOKEN` | No | — | Telegram bot token (used with `ALERT_TELEGRAM_CHAT_ID`) |
| `ALERT_TELEGRAM_CHAT_ID` | No | — | Telegram destination chat id |
| `ALERT_MIN_SEVERITY` | No | `approval` | `block`, `approval`, or `all` alert threshold |
| `DASHBOARD_URL` | No | — | Dashboard base URL used to build approval links |
| `RETENTION_DAYS` | No | — | Delete AgentShield events and approvals older than this many days |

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

## Alerts

Set one or more alert destinations above. Alerts are sent asynchronously and retried once; delivery failures do not change a policy decision or HTTP response. The generic webhook receives JSON and, when `ALERT_WEBHOOK_SECRET` is set, the body has an `X-AgentShield-Signature: sha256=<hex>` HMAC-SHA256 header. Slack receives Block Kit sections; Telegram receives a `sendMessage` request.

Alerts cover new approvals, critical blocks, honeytoken and canary triggers, kill-switch changes, and failed audit verification. `ALERT_MIN_SEVERITY=block` sends critical threat alerts, `approval` also sends approval and other security-operation alerts, and `all` includes informational events. Delivery is limited to one alert per agent and rule per minute in each gateway process. Edge workers apply a best-effort in-memory limit.

Payloads contain event type, decision, agent and tool identifiers, rule ids, counts, and redacted event reasons. Tool arguments, message content, approval argument snapshots, secrets, and request text are not sent. Configure `DASHBOARD_URL` to include a direct approval link in Slack, Telegram, and generic webhook payloads.

## Approval review

`GET /v1/approvals/:id` returns the policy `risk` and a one-line `summary` derived from rule ids, in addition to the redacted approval record. Approve a single approval with the existing `/decision` route. Admins can decide a batch of up to 100 ids:

| Rule prefix | Summary shown |
| --- | --- |
| `CMD_` | Command needs review |
| `URL_` | External URL access needs review |
| `PKG_` | Package change needs review |
| `SQL_` | Database query needs review |
| `FS_` | File system change needs review |
| `PAY_` | Payment needs review (new payee rules say “New payee for a payment”) |
| `MSG_` | Message needs review |
| `POLICY_` | Policy requires review |
| `LOOP_` | Repeated action needs review |
| `MANIFEST_` | Manifest change needs review |

```sh
curl -X POST http://localhost:8787/v1/approvals/decisions \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"ids":["LOW_RISK_APPROVAL_UUID","HIGH_RISK_APPROVAL_UUID"],"decision":"approve","reviewer":"operator"}'
```

The response separates `decided` ids from `skipped` ids. High-risk approvals are skipped during batch approval and must be reviewed individually. Batch rejection can include high-risk approvals.

## Erasure and retention

Admins can remove one session's AgentShield event and approval records or apply a bulk selector by agent, session ids, and/or creation time:

```sh
curl -X DELETE http://localhost:8787/v1/sessions/sess-1/data -H "Authorization: Bearer $ADMIN_KEY"

curl -X POST http://localhost:8787/v1/erasure \
  -H "Authorization: Bearer $ADMIN_KEY" -H 'Content-Type: application/json' \
  -d '{"agentId":"support-bot","before":"2026-01-01T00:00:00Z"}'
```

An erasure appends a hash-chain `erasure` event with the selector, deletion counts, and hash bridges for removed event ranges. `/v1/audit/verify` reports those ranges in `erased` and still checks the remaining chain for tampering. Erasure removes AgentShield's own event and approval records only; it does not remove data from an agent, customer, tool, or other connected system.

Set `RETENTION_DAYS` to enable scheduled deletion. Node gateways run a purge daily. The edge worker exports a `scheduled` handler but this repository does not enable a cron trigger by default. To enable it, add a Cloudflare Worker cron trigger under `triggers.crons` in your deployment configuration, for example `"0 3 * * *"`, and set `RETENTION_DAYS` as a Worker binding.

All request bodies are validated and bodies larger than 1 MB receive a 413 response. Error responses use `{ "error": { "code": "...", "message": "..." } }`.
