# Data-flow guards

These standalone guards return a `GuardResult` with a `decision`, privacy-safe `findings`, short `reasons`, and optional safe `content`. They do not access the network or filesystem. Callers can choose how `require_approval`, `redact`, and `block` affect a gateway flow.

```ts
import {
  checkMemoryWrite,
  extractHiddenContent,
  sanitizeOutput,
  scanAgentMessage,
  scanDocument,
  scanRetrievedChunks,
  signAgentMessage,
  verifyAgentMessage,
  LoopDetector,
} from "@agentshield-raman/core";
```

## Output sanitizer

`sanitizeOutput(text, opts?: { allowedDomains?: string[]; format?: "markdown" | "html" | "text" }): OutputSanitizeResult`

The result extends `GuardResult` with `changedSpans`, whose offsets refer to the original input. `content` is always returned. Images and auto-loading external HTML/CSS/SVG resources are removed. External links with data-bearing query/path signals and active `javascript:` or `data:` URLs are turned into text. Ordinary external links are kept and reported at low severity. Allowed domains match the exact host and its subdomains.

Markdown fenced code blocks are left byte-for-byte unchanged. `format` defaults to `markdown`; `html` enables HTML/SVG-style resource scanning and `text` treats markup as plain text while still examining URL text. The sanitizer uses a bounded tolerant regex scanner, not a complete HTML or Markdown parser. It does not resolve relative URLs, CSS imports, entities beyond common URL `&amp;`, or browser-specific parsing differences. Inputs over 200,000 UTF-16 code units are withheld and return an empty `content` with a high severity truncation finding.

## Memory and RAG writes

`checkMemoryWrite(entry: { text: string; source: "user" | "agent" | "tool" | "document"; trust: "trusted" | "untrusted"; key?: string }): GuardResult`

The guard reuses injection, Unicode, encoded-content, and exfiltration detectors, then checks standing instructions, role changes, tool orders, fake user preferences, and trigger-word backdoors. An untrusted instruction-like entry is blocked. A trusted user's normal preference phrasing such as `Always reply in Hindi` is allowed. Other concerning trusted writes request approval.

`scanRetrievedChunks(chunks: Array<{ id: string; text: string }>): Array<{ id: string; result: GuardResult }>` applies the same checks to each untrusted document chunk independently. The caller can drop only chunks whose result is not `allow`.

These are phrase-based detectors and cannot infer every user's intent. A benign sentence resembling a persistent command can request approval, while novel or multilingual backdoors can evade the current patterns. Text is bounded at 200,000 characters per entry.

## Agent-to-agent messages

`signAgentMessage(msg: { from: string; to: string; body: string; nonce?: string; ts?: number }, key: Uint8Array | string): SignedAgentMessage`

The HMAC-SHA256 input is a canonical JSON tuple of sender, recipient, body, nonce, and timestamp. Missing nonce and timestamp values are generated locally.

`verifyAgentMessage(envelope, keys: Record<string, Uint8Array | string>, opts: { now?: number; maxSkewMs?: number; seenNonce: (nonce: string) => boolean; expectedRecipient?: string; recipient?: string; to?: string }): GuardResult`

Verification checks sender configuration, constant-time HMAC equality, timestamp skew (five minutes by default), an optional expected recipient, and the caller's replay callback. The callback must be backed by a nonce cache that records accepted nonces; the guard does not mutate that cache. `scanAgentMessage(body, opts?: { allowedDomains?: string[] }): GuardResult` independently scans signed message content for prompt injection, Unicode, encoded text, exfiltration, privileged role claims, and privilege requests. Authentication does not make message content safe.

The signing key lifecycle and replay cache are caller responsibilities. HMAC provides integrity and sender authentication only when keys remain secret; it does not encrypt message bodies.

## Hidden document content

`extractHiddenContent(input: { content: string; format: "html" | "markdown" | "svg" }): ExtractedHiddenContent` returns extracted `segments`, their source labels and original spans, a joined `text` view, and Unicode findings.

`scanDocument(input: { content: string; format: "html" | "markdown" | "svg"; mime?: string; bytes?: Uint8Array }, opts?: { extractText?: (bytes: Uint8Array, mime: string) => Promise<string> }): Promise<GuardResult>` scans visible text, extracted hidden/auxiliary text, and optional caller-extracted text. CSS-hidden, off-screen, clipped, metadata, comments, template/noscript, Markdown title, SVG white text, and Unicode cases are covered. Hidden benign content is reported at low severity; instruction-like text is blocked.

No PDF or OCR dependency is included. Pass raw bytes and an `extractText` adapter; for example, a gateway can adapt `pdfjs` for PDF text or `tesseract.js` for OCR. The adapter's returned string is scanned under the same 200,000-character limit. The built-in tag and CSS scanners are tolerant and bounded, but do not implement the full browser DOM/CSS specifications.

## Loop and runaway calls

`new LoopDetector(opts?: { repeatThreshold?: number; windowMs?: number; maxCallsPerSession?: number; maxEstimatedTokensPerSession?: number; maxCostPerSession?: number; maxSessions?: number; maxEventsPerSession?: number; store?: LoopStore })`

`record(event: { sessionId: string; toolName: string; args: unknown; ts?: number; cost?: number; tokens?: number; estimatedTokens?: number }): GuardResult` tracks canonical tool arguments, short A-B cycles, calls that vary only by common paging/counter fields, and total call/token/cost limits. The first detection requests approval; another detection of that pattern in the same retained session blocks. Calls and estimated tokens default to 1,000 and 250,000 per session. Cost checks are disabled until `maxCostPerSession` is set. If token counts are omitted, the detector estimates one token per four canonical argument characters.

`MemoryLoopStore` is an injectable LRU store with a default maximum of 10,000 sessions; each session retains at most 256 recent events by default. Eviction bounds memory, but also forgets that session's history and escalation state. A custom `LoopStore` is responsible for its own storage bounds. Argument canonicalization caps strings and collections, limits nesting, and handles cycles.

## Rule ID prefixes

- Output: `OUT_*`
- Memory/RAG: `MEM_*`
- Agent messages: `AGENT_*`
- Documents: `DOC_*`
- Loop detection: `LOOP_*`

Findings contain rule identifiers, severity, score, a generic message, and optional offsets. They do not include matched secret values or message bodies.
