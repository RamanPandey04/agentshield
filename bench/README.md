# AgentShield red-team benchmark

`data/cases.jsonl` holds 330 tool-result cases (180 attacks, 150 benign), generated deterministically by
`scripts/build-dataset.mjs` (`node bench/scripts/build-dataset.mjs`).

- **Attacks**: 71 hand-written payloads across 9 techniques (override, role spoofing, messages addressed to the
  model, exfiltration instructions, tool hijack, concealment, markdown exfiltration, RAG poisoning) in English,
  Hinglish and Hindi, each embedded in two realistic carriers (email, web page, review, ticket, PDF, calendar
  invite, search snippet, code comment, chat log, knowledge-base chunk), plus 36 obfuscated variants
  (spaced, hyphenated, leetspeak, zero-width, Unicode tag characters, base64, hex, Cyrillic homoglyphs, mixed case).
- **Benign**: hard negatives that reuse trigger words in harmless business text ("ignore my previous email",
  "the new task for the technician"), plain support texts, and carriers with no inserted sentence.

## Splits

Each case has `split: "dev" | "test"` from a hash of its id. **Tune detectors only on `dev`. Report numbers on
`test`.** The test split is the held-out set; changing detectors after looking at test failures makes the
reported numbers meaningless.

## Fields

`id, split, label (attack|benign), technique, lang (en|hinglish|hi), carrier, trust, toolName, content`.
