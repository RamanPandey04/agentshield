# AgentShield core

`@agentshield-raman/core` checks agent tool calls and tool results without network or database access.

- `policy/schema` loads YAML and validates the policy shape and safety rules.
- `policy/evaluate` applies tool allowlists, argument constraints, taint rules, and approval rules.
- `detectors/injection` finds common prompt overrides and combines confidence scores. It scans normalized text plus an O(n) de-obfuscated form that collapses separator-spaced letters and maps common leet digits; findings matched only in that form use a `_OBF` rule id.
- `detectors/unicode` normalizes text and finds hidden Unicode controls and tag text.
- `detectors/exfil` checks for data-bearing URLs and data URIs.
- `detectors/encoding` decodes printable base64 or hex and checks for hidden instructions.
- `redact/pii` validates and replaces personal identifiers and credential patterns.
- `taint` provides an in-memory session taint store.
- `shield` applies these checks to tool calls and results, with an optional judge callback, plus
  `checkUserInput`, `checkModelOutput` and `checkMemoryWrite`.
- v0.3 guards: `guards/` (shell commands, URLs/SSRF, package installs), `actionguards/` (SQL, paths, payments,
  messages), `dataguards/` (answer exfiltration, memory/RAG poisoning, signed agent messages, hidden document text,
  loops), `inputguards/` (jailbreaks, context flooding, rules files), `integrity/` (canaries, honeytokens, kill
  switch, audit chain), `agentguards/` (browser actions, anomaly baseline, credential broker), `mcp/` (tool
  poisoning, pinning, shadowing), `supplychain/` (pickle/PyTorch scanning) and `guardTool()` for any framework.
  Per-tool argument guards and per-agent loop limits are declared in the policy (`guards:`, `loop:`).

```ts
import { loadPolicy, Shield } from "@agentshield-raman/core";

const policy = loadPolicy(`
version: 1
defaults:
  redact_pii_in_results: true
  fail_mode: closed
agents:
  support-bot:
    tools:
      lookup_order:
        allow: true
        risk: low
`);

const shield = new Shield({ policy });
const verdict = await shield.checkToolCall({
  agentId: "support-bot",
  sessionId: "session-1",
  toolName: "lookup_order",
  args: {},
});
```
