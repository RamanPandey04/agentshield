# Input guards

AgentShield v0.3 adds three standalone guards. They return `GuardResult` with a decision, privacy-safe findings, reasons, and optional replacement content. The API takes plain JSON-compatible options so a gateway can wire these modules later.

```ts
detectJailbreak(text, { blockThreshold: 0.75, approvalThreshold: 0.4 });
checkContextBudget(text, { maxChars: 100_000, maxEstimatedTokens: 32_000, maxRepeatRatio: 0.9 });
scanRulesFile({ path: "AGENTS.md", content });
```

## Direct jailbreaks

`detectJailbreak` checks role-play overrides, fictional and emotional framing, refusal suppression, forced answer prefixes, prompt extraction, forged policy blocks, many-shot examples, split payloads, encodings, Unicode smuggling, and English, Hinglish, and Hindi patterns. It reuses the core injection detector, Unicode normalization, encoded-payload inspection, and noisy-OR score combination. Findings use detector `injection` and `JB_` rule IDs. The default decision thresholds are block at 0.75, require approval at 0.4, and allow below that.

## Context flooding

`checkContextBudget` estimates tokens from text length, with a higher per-character estimate for non-Latin scripts. Defaults are 100,000 characters and 32,000 estimated tokens. Content beyond either budget is replaced with a head-and-tail view separated by an AgentShield marker. A budget truncation by itself is allowed and has no attack finding. Highly compressible padding, long whitespace or zero-width runs, and a jailbreak at the end of a large padding block produce `policy` findings with `FLOOD_` IDs and a block decision.

Work is bounded to two million input characters. Repetition is estimated with Node's built-in DEFLATE implementation; this is a heuristic for padding and may flag unusually repetitive legitimate text. The token estimate is approximate and is not tied to a specific model tokenizer.

## Rules-file backdoors

`scanRulesFile` recognizes `.cursorrules`, `.cursor/rules/*.mdc`, `CLAUDE.md`, `AGENTS.md`, `.github/copilot-instructions.md`, `.windsurfrules`, `GEMINI.md`, `SKILL.md`, `.clinerules`, and MCP JSON configs. It checks hidden Unicode, remote or obfuscated code, weakened checks, secret exposure, concealed actions, remote instruction following, encoded payloads, and risky MCP launch commands. Findings use detector `injection` and `RULES_` IDs. Strong backdoor evidence blocks; a large file that only received a bounded partial scan requires approval.

The CLI command `agentshield scan-rules [dir]` walks up to eight directory levels, skips `.git` and `node_modules`, and reads files up to one megabyte. It prints findings and exits with code 1 when a rules file is blocked or exceeds the scan size cap.

These are heuristic guards. Obfuscated attacks can evade pattern matching, and unusual legitimate policy wording can require review. MCP package recognition is a small allowlist, so new legitimate packages may be flagged until explicitly added.
