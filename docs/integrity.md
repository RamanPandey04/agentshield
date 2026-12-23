# Integrity controls

These pure core modules let a gateway monitor prompt exposure, planted decoys, emergency stops, and audit history. They use injected stores where state must be retained; the gateway can supply Postgres or D1 implementations later.

## Canary tokens and prompt leakage

`createCanary(opts?)` returns a random `id`, a 256-bit random `marker`, and a sentence suitable for embedding in a system prompt. Keep the returned canary object in trusted gateway state and place its `sentence` in the prompt. Do not put the marker in user-visible documentation.

Call `detectCanaryLeak(text, canaries)` on model output and serialized outbound tool arguments or request bodies. It looks for the marker case-insensitively, with whitespace and common zero-width separators removed, and checks reversed, base64, base64url, hex, and URL-decoded forms. A match produces a critical `secret` finding with rule ID `CANARY_LEAK`. Findings do not include the marker. Work is capped at 200,000 input characters and 1,000 canaries per call.

Call `detectPromptLeak(text, systemPrompt, opts?)` alongside the marker detector. It compares normalized five-word shingles and emits `CANARY_PROMPT_LEAK` when the overlap covers at least 18% of the prompt shingles, with a four-shingle minimum. Prompts shorter than 20 words and output shorter than 8 words are ignored. This is a deterministic overlap signal for blocking or approval policy; it does not recognize semantic paraphrases and may miss copied material below the threshold.

## Honeytokens

`createHoneytokens(kinds)` creates fake, unique credentials for `aws`, `github`, `stripe`, `database`, and `email_password`. Every item includes a random `id`, its `kind`, its planted text in `value`, and `metadata.decoy: true`. Values are synthetic and must never be provisioned as real credentials.

Use `MemoryHoneytokenStore` for local use or provide a `HoneytokenStore` implementation to `HoneytokenRegistry`. Call `registry.detect(text)` for each tool argument, outbound request, and model output. A planted value creates a critical `secret` finding with rule ID `HONEY_TRIGGERED`; `onTrigger` is called once for the detection event with the unique token IDs and kinds, without passing token values.

Plant one decoy in a location a compromised agent could discover, such as a clearly named fake variable in a `.env` file, an internal setup document, or a seeded memory record. Keep registry IDs and values in trusted gateway configuration. When an agent returns or forwards a planted value, the trigger identifies that it accessed the decoy. The database URL and email/password examples include a scanner-recognized fake credential component so the existing `findSecrets` detector also recognizes them. This is an exposure signal, not proof of which tool or actor retrieved it; the caller should attach its own request context to the event.

## Kill switch

`KillSwitch` accepts a `KillSwitchStore` and an optional clock (milliseconds since the Unix epoch). `activate({ scope, reason, actor, ... })` stores a global, agent, session, or tool stop; scope-specific targets are `agentId`, `sessionId`, and `toolName`. `expiresAt` is an optional Unix timestamp in milliseconds. `deactivate(...)` removes that scope entry. `check({ agentId, sessionId, toolName })` returns no findings when clear, or a critical `policy` finding with rule ID `KILL_ACTIVE` and the stored reason. A store read error returns `KILL_STORE_ERROR` and blocks the call.

The store query is designed to return only global or context-matching entries, so a gateway store can index those scope columns and check every tool call cheaply. A gateway may cache the result briefly (for example, 1–5 seconds) to reduce database reads. A longer TTL reduces load but delays emergency stops; the gateway should invalidate local entries when it can and choose a TTL based on its stop-propagation requirement. The in-memory store is process-local and is intended for tests or single-process use.

## Tamper-evident audit chain

`AuditChain` appends `{ sequence, timestamp, prevHash, record, hash }` entries. The hash is SHA-256 of the previous hash concatenated with canonical JSON for sequence, timestamp, and record. Supplying `{ key }` uses HMAC-SHA-256 for entry hashes. `canonicalJSON` sorts object keys and rejects undefined values, cycles, accessors, non-finite numbers, and non-JSON objects.

`verifyChain(records, { key?, expectedCheckpoint? })` checks sequence, link, and record hashes and returns the first broken array index. A missing interior entry is found by the next sequence/link. No self-contained chain can prove that its final records were removed, so export `checkpoint()` to a separate trusted location and pass its sequence/hash as `expectedCheckpoint` when verifying. This is also the protection against truncation of a chain tail.

An unkeyed chain checkpoint is signed with a new Ed25519 key pair and includes its public key; a keyed chain checkpoint uses HMAC and is verified with the same key. `verifyCheckpoint` verifies the signature. Export checkpoints outside the audit store so an attacker who can rewrite the chain cannot replace its anchor as well. Stores shared across processes should serialize appends transactionally; each `AuditChain` instance serializes its own writes.

## Finding IDs

| Detector | Rule IDs | Severity |
| --- | --- | --- |
| `secret` | `CANARY_LEAK`, `CANARY_PROMPT_LEAK`, `HONEY_TRIGGERED` | critical for planted canaries and decoys; high for prompt overlap |
| `policy` | `KILL_ACTIVE`, `KILL_STORE_ERROR` | critical |

Messages avoid embedding credential or canary values. Prompt overlap findings report the policy signal only; they do not include copied prompt text.
