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
          to: { type: string, domain_allowlist: ["ecowell.example"] }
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
  allowed_domains: ["ecowell.example", "docs.ecowell.example"]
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
