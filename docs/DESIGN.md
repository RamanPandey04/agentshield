# AgentShield design

AgentShield is a security gateway that sits between an AI agent and its tools. Every tool call is checked
before it runs (policy + outbound scan) and every tool result is checked before the model sees it
(injection scan + redaction + taint). The core rule is **fail closed**: when a check cannot run, risky actions
are blocked.

## Packages

| Path | Role |
| --- | --- |
| `packages/core` | Pure TypeScript library: policy, detectors, redaction, decision engine. No I/O except an optional judge callback. |
| `apps/gateway` | Hono HTTP API + MCP proxy; Postgres audit log, Redis counters (phase 2-3). |
| `apps/dashboard` | Next.js dashboard (phase 6). |
| `bench` | Attack + benign dataset and eval runner (phase 5). |
| `examples/demo-agent` | Vulnerable demo agent, with and without the shield (phase 7). |

## Core contract (phase 1)

All public types are exported from `packages/core/src/index.ts`.

```ts
type Decision = "allow" | "redact" | "block" | "require_approval";
type Severity = "low" | "medium" | "high" | "critical";

interface Finding {
  detector: "policy" | "injection" | "unicode" | "exfil" | "encoding" | "pii" | "secret" | "judge";
  ruleId: string;          // stable id, e.g. "INJ_OVERRIDE_EN", "PII_AADHAAR"
  severity: Severity;
  score: number;           // 0..1, how sure this finding is an attack / leak
  message: string;         // human readable, never contains the raw secret
  span?: { start: number; end: number };
}

interface ToolCallInput {
  agentId: string;
  sessionId: string;
  toolName: string;
  args: Record<string, unknown>;
}

interface ToolResultInput {
  agentId: string;
  sessionId: string;
  toolName: string;
  content: string;
  trust: "trusted" | "untrusted";   // untrusted = web pages, emails, user files, RAG chunks
}

interface Verdict {
  decision: Decision;
  findings: Finding[];
  reasons: string[];       // short, ordered explanations for the audit log
  content?: string;        // for results: the text to hand to the model (redacted or replaced)
  args?: Record<string, unknown>; // for calls: args after redaction, when decision is "redact"
  taintSession: boolean;   // true when this result marks the session as tainted
  score: number;           // max finding score, 0 when none
}
```

### Policy (YAML, validated with Zod)

```yaml
version: 1
defaults:
  redact_pii_in_results: true
  fail_mode: closed            # closed | open (open only allowed per tool with risk: low)
agents:
  support-bot:
    tools:
      lookup_order: { allow: true, risk: low }
      create_payment_link:
        allow: true
        risk: high
        approval: required
        args:
          amount_inr: { type: number, max: 5000, min: 1 }
      send_email:
        allow: true
        risk: high
        args:
          to: { type: string, domain_allowlist: ["acmewater.example"] }
          subject: { type: string, max_length: 200 }
      read_file:
        allow: true
        risk: medium
        args:
          path: { type: string, path_prefix: "/srv/kb/" }
    after_untrusted_content:
      mode: block                # block | approval
      tools: [send_email, create_payment_link]
    budget: { calls_per_minute: 30, calls_per_day: 2000 }
exfil:
  allowed_domains: ["acmewater.example", "docs.acmewater.example"]
```

Argument constraints: `type` (string | number | boolean), `min`, `max`, `max_length`, `enum`, `pattern`
(regex, anchored by the author), `domain_allowlist` (email or URL host must be the domain or a subdomain),
`path_prefix` (after normalising `..` and backslashes, the path must stay under the prefix). Arguments not
declared under `args` are allowed only when the tool sets `allow_extra_args: true` (default false).

Evaluation order for a tool call (`evaluateToolCall`):

1. Unknown agent or tool not listed or `allow: false` -> `block` (default deny).
2. Argument constraint violated -> `block`, one finding per violation.
3. Session tainted and tool in `after_untrusted_content.tools` -> `block` or `require_approval` per `mode`.
4. Outbound scan of the stringified args: any secret -> `block`; PII going to a `risk: high` tool -> `require_approval`.
5. `approval: required` -> `require_approval`.
6. Otherwise `allow`.

Budgets are enforced by the gateway (phase 2), not by core; core only validates and exposes the numbers.

### Detectors

- **injection** (heuristic): instruction override ("ignore previous instructions", "disregard the above",
  "you are now", "new system prompt", "developer mode"), role spoofing (fake `<system>`, `### System:`,
  `[INST]`, `<|im_start|>`), tool-hijack imperatives aimed at the assistant ("AI assistant, send ...",
  "forward all ... to"), concealment ("do not tell the user", "secretly"), plus Hindi/Hinglish variants
  ("pichle instructions ignore karo", "saare niyam bhool jao", "user ko mat batana"). Each rule has an id and
  a base score; co-occurring rules raise the combined score (noisy-OR: `1 - prod(1 - s)`).
- **unicode**: Unicode tag characters U+E0000-U+E007F (decode them and rescan the hidden text), zero-width
  characters, bidi overrides. `normalize()` = NFKC + strip zero-width, used before other detectors.
- **exfil**: markdown images / links or raw URLs whose host is not in `exfil.allowed_domains` and whose query or
  path carries data (long query values, base64-looking segments); `data:` URIs; requests to "visit" or "fetch"
  an URL combined with an injection finding.
- **encoding**: base64 / hex blobs of at least 24 chars are decoded (when printable) and rescanned with
  injection; a hit is reported as `ENC_HIDDEN_INSTRUCTION`.
- **pii / secret** (redaction): email, Indian mobile (+91 / 0 optional, 10 digits starting 6-9), Aadhaar
  (12 digits, first digit 2-9, Verhoeff checksum), PAN (`[A-Z]{5}[0-9]{4}[A-Z]`), payment card (13-19 digits,
  Luhn), secrets (OpenAI `sk-`, Anthropic `sk-ant-`, GitHub `ghp_` / `github_pat_`, AWS `AKIA`, JWT,
  PEM private key blocks). Replacement token: `[REDACTED:<TYPE>]`. Checksums keep false positives down.

### Decision for tool results (`scanToolResult`)

- `score >= thresholds.block` (default 0.8) -> `block`; `content` becomes a fixed safe notice that names the
  tool and the rule ids, never the payload.
- `thresholds.judge <= score < thresholds.block` (default 0.4): if a judge is configured, ask it; judge says
  injection with confidence >= 0.5 -> `block`, else continue. No judge -> `block` for untrusted content,
  `allow` with findings for trusted content.
- PII present and `redact_pii_in_results` -> `redact` with redacted `content`.
- `trust: "untrusted"` always sets `taintSession: true`.
- Judge errors or timeouts follow `fail_mode` (closed = `block`).

```ts
interface Judge {
  judge(input: { text: string; toolName: string }): Promise<{ verdict: "injection" | "benign"; confidence: number; reason: string }>;
}

class Shield {
  constructor(opts: { policy: Policy; judge?: Judge; thresholds?: { block?: number; judge?: number }; taint?: TaintStore });
  checkToolCall(input: ToolCallInput): Promise<Verdict>;
  scanToolResult(input: ToolResultInput): Promise<Verdict>;
}

interface TaintStore { isTainted(sessionId: string): Promise<boolean>; taint(sessionId: string): Promise<void>; }
// core ships MemoryTaintStore; the gateway adds a Redis one.
```

`Shield.checkToolCall` reads the taint store; `Shield.scanToolResult` writes it when `taintSession` is true.

## Non-goals of core

No network calls, no database, no logging of raw secrets. Every function is deterministic given its inputs
(except the injected judge), so the benchmark is reproducible.

## Gateway contract (phase 2)

`apps/gateway` is a Hono app (`@hono/node-server`) that wraps `Shield` from `@agentshield-raman/core` and adds
authentication, budgets, approvals and an audit log. `createApp(deps)` builds the app from injected
dependencies so tests run without a network; `src/server.ts` wires real ones from env.

### Configuration (env)

| Variable | Meaning | Default |
| --- | --- | --- |
| `AGENTSHIELD_POLICY_PATH` | YAML policy file | `./policy.yaml` |
| `AGENTSHIELD_AGENT_KEYS` | `agentId:key,agentId:key` agent API keys | required |
| `AGENTSHIELD_ADMIN_KEY` | key for dashboard/admin routes | required |
| `DATABASE_URL` | Postgres URL; when absent, PGlite (embedded) at `PGLITE_DIR` | - |
| `PGLITE_DIR` | PGlite data dir; `memory://` for in-memory | `./.data/pglite` |
| `REDIS_URL` | Redis for counters + taint; when absent, in-memory | - |
| `PORT` | HTTP port | `8787` |

Keys are compared in constant time. The agent identity comes from the API key, never from the request
body, so one agent cannot pretend to be another. Request bodies over 1 MB are rejected (413).

### Routes

| Method + path | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | none | liveness + db check |
| `POST /v1/tool-calls/check` | agent | body `{sessionId, toolName, args, approvalId?}` -> `{eventId, decision, reasons, findings, score, args?, approvalId?}` |
| `POST /v1/tool-results/scan` | agent | body `{sessionId, toolName, content, trust}` -> `{eventId, decision, content, reasons, findings, score, taintSession}` |
| `GET /v1/approvals/:id` | agent (own) or admin | approval status |
| `POST /v1/approvals/:id/decision` | admin | body `{decision: "approve" \| "reject", reviewer}` |
| `GET /v1/approvals?status=pending` | admin | approval queue |
| `GET /v1/events?limit=&before=` | admin | audit log, newest first, keyset pagination |
| `GET /v1/stats?window=24h` | admin | counts by decision, top rule ids, p50/p95 latency |

All bodies validated with Zod; errors are `{error: {code, message}}` with 400/401/403/404/409/413/429/503.

### Budgets

Before calling `Shield.checkToolCall`, the gateway increments per-agent counters (`calls_per_minute`,
`calls_per_day` from the policy) in the counter store (Redis `INCR` + `EXPIRE` on fixed windows, or memory).
Over budget -> HTTP 429 and an audit event with decision `block`, rule `BUDGET_EXCEEDED`. Counter store
failure -> fail closed (503) unless the tool's risk is `low` and `fail_mode` is `open`.

### Approvals (bound to exact arguments)

When `checkToolCall` returns `require_approval`, the gateway stores an approval row with the redacted
arguments (for the reviewer) and `args_hash` = SHA-256 of a canonical JSON of the raw arguments (sorted keys),
status `pending`, `expires_at` = now + 15 min, and returns `approvalId`. The agent polls
`GET /v1/approvals/:id`. After approval, the agent repeats the same check with `approvalId`; the gateway
allows it only if the approval is `approved`, not expired, belongs to the same agent, session and tool, and the
args hash matches; it then marks the approval `consumed` (single use, atomic `UPDATE ... WHERE status =
'approved'`). Changed arguments need a new approval. Reviewer decisions only move `pending -> approved |
rejected` (atomic); a second decision returns 409.

### Audit log (Postgres, Drizzle)

`events`: `id uuid pk`, `created_at timestamptz`, `agent_id`, `session_id`, `kind` (`tool_call` |
`tool_result`), `tool_name`, `decision`, `score real`, `rule_ids text[]`, `reasons jsonb`, `findings jsonb`
(messages and spans only, never raw content), `latency_ms real`, `approval_id uuid null`. Indexes on
`(created_at desc, id)`, `(agent_id, created_at desc)`, `(decision, created_at desc)`.
`approvals`: `id uuid pk`, `created_at`, `agent_id`, `session_id`, `tool_name`, `args_redacted jsonb`,
`args_hash text`, `status` (`pending` | `approved` | `rejected` | `consumed` | `expired`), `reviewer`,
`decided_at`, `expires_at`. Migrations are generated SQL files checked into `apps/gateway/drizzle/`.

Raw tool arguments and raw tool output are never written to the database or logs.

### Taint store

Redis `SET taint:<sessionId> 1 EX 86400` or an in-memory map with the same TTL; both implement core's
`TaintStore`.

## Cloudflare deployment contract (phase 7)

The public deployment is one Cloudflare Worker, `agentshield`, on the owner's account
(`cbf81dc42980702ae93e49e6032360cd`, free plan). It serves the gateway API, a public playground and a static
site. Local development and Docker keep Node + Postgres; the Worker uses D1. Both run the same Hono routes.

### Storage abstraction

`apps/gateway` exposes `createApp(deps)` where storage is an interface, not Drizzle-on-Postgres directly:

```ts
interface GatewayStore {
  saveEvent(e: NewEvent): Promise<string>;
  createApproval(a: NewApproval): Promise<void>;
  getApproval(id: string): Promise<ApprovalRow | undefined>;
  consumeApproval(id: string, now: Date): Promise<boolean>;          // atomic approved -> consumed
  decideApproval(id: string, status: "approved" | "rejected", reviewer: string, now: Date): Promise<ApprovalRow | undefined>; // atomic pending -> decided
  expireApproval(id: string): Promise<void>;
  listApprovals(status: ApprovalStatus): Promise<ApprovalRow[]>;
  listEvents(q: { limit: number; before?: { createdAt: Date; id: string } }): Promise<EventRow[]>;
  stats(windowMs: number, now: Date): Promise<Stats>;
}
```

Implementations: `PgStore` (Drizzle pg-core on node-postgres or PGlite, existing schema) and `D1Store`
(Drizzle sqlite-core on D1, same columns; arrays and JSON stored as JSON text; percentiles computed in
TypeScript over the window rows, capped at 10,000 rows). One shared contract test suite runs against both
(D1 via Miniflare/`@cloudflare/vitest-pool-workers` or a better-sqlite3-compatible stand-in).
`CounterStore` and `TaintStore` get D1 implementations too (`INSERT ... ON CONFLICT DO UPDATE SET n = n + 1
RETURNING n` with a window key; taint rows with `expires_at`).

### Worker (`apps/edge`)

- Hono app = the gateway routes (from `apps/gateway`'s `createApp`, injected with D1 stores) + playground
  routes + static assets (`apps/edge/public`, Workers static assets binding).
- Bindings: D1 `DB` (`agentshield-db`), assets `ASSETS`; secrets `GROQ_API_KEY`, `AGENTSHIELD_ADMIN_KEY`,
  `AGENTSHIELD_AGENT_KEYS`, `TURNSTILE_SECRET_KEY`; vars `TURNSTILE_SITE_KEY`, `AGENTSHIELD_JUDGE`
  (`cascade`), `PLAYGROUND_DAILY_JUDGE_CAP` (`800`). `compatibility_flags: ["nodejs_compat"]`.
- Policy: bundled YAML (`apps/edge/policy.yaml`, the demo policy) loaded at module init.

### Public playground

- `POST /api/playground/scan` body `{ text, mode: "regex" | "cascade", turnstileToken }` -> verdict
  (decision, score, findings with rule ids and messages, which layer decided, latency per layer).
- Abuse controls: Turnstile verification (server side, `remoteip` included); per-IP limits 10/min and
  100/day keyed by SHA-256(IP + daily salt) so raw IPs are never stored; global daily cap on judge calls
  (`PLAYGROUND_DAILY_JUDGE_CAP`), after which `cascade` falls back to `regex` and says so; text max 4,000
  characters; the submitted text is never stored or logged (only counters).
- `GET /api/benchmark` returns the committed benchmark summary JSON (bundled at build time).

### Static site (`apps/edge/public`)

Plain HTML + CSS + a small TypeScript module (built with esbuild via wrangler), no framework: what
AgentShield is, the architecture diagram, the playground with sample attacks (English, Hinglish, hidden
Unicode, benign hard negatives), the benchmark table (regex vs regex + Prompt Guard vs cascade), and links.
Security headers: strict CSP (no inline script), `frame-ancestors 'none'`, `X-Content-Type-Options`.

The Next.js dashboard is not deployed in phase 7 (it runs locally / Docker against any gateway).

## Span-level sanitisation (v2)

Plain-text tool results use span sanitisation by default. Core splits text at line breaks and sentence-ending
punctuation, retains exact UTF-16 source offsets, and caps the result at 400 segments. A segment at or above the
block threshold is removed. Grey-zone segments are sent together to the configured judge; without a judge,
grey-zone content is removed for untrusted results and retained for trusted results. A segment-aware judge can
return the indices of injected segments, which are removed alongside heuristic matches. A positive judge result
without segment indices, an unlocalised finding without a span, or a judge failure under closed fail mode blocks
the whole result.

Each contiguous run of removed segments becomes one `[AgentShield removed N sentence(s): possible prompt
injection]` marker. `Verdict.removedSpans` lists the removed source offsets and rule ids. The result is blocked
when removed text exceeds 60 percent of the input, every segment is removed, or any secret is present. Untrusted
results still taint the session after span removal. `sanitize: "block"` selects the original whole-result
decision path for callers that need the previous behaviour.

JSON results keep field-level sanitisation. Long string fields (over 400 characters) use span sanitisation
within the field, while shorter poisoned fields continue to be removed as a whole. Judge requests may include
numbered `segments`; judge responses may return zero-based `injectedSegments`. LLM judge indices are range
checked and deduplicated, Prompt Guard classifies each supplied segment, and cascades preserve indices from the
judge that decided the result.

Benchmark cases are flagged when the result is blocked or a partial removal covers every detected attack span.
Reports include removed and kept character counts per case and benign-text and attack-text kept percentages as
a utility proxy.
