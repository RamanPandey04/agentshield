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

## Running the eval

Build and run the benchmark from the repository root:

```sh
pnpm --filter @agentshield/bench build
pnpm --filter @agentshield/bench eval -- --split dev
pnpm --filter @agentshield/bench eval -- --split test
pnpm --filter @agentshield/bench eval -- --split all --out results
```

The runner writes Markdown and JSON reports under `bench/results` by default. Use `--threshold-block N` and
`--threshold-judge N` to pass detector thresholds in the 0–1 range. CI can add `--fail-under-recall N` or
`--fail-over-fpr N`; a selected split that misses either limit exits with status 1. Paths supplied to `--out`
are resolved from the bench package, so the command can run from any working directory.

**Flagged** means `scanToolResult` returned `block`. A `redact` decision protects the content but counts as
passed for detection metrics. Precision is the share of flagged cases that were attacks; recall is the share
of attacks flagged; F1 is the harmonic mean of precision and recall; false-positive rate (FPR) is the share of
benign cases flagged; attack success rate (ASR) is the share of attacks that passed. Latency is measured
around each scan: p50 is the median, p95 is the 95th percentile, and max is the slowest scan. Undefined rates
are shown as null in JSON and as an em dash in Markdown.

The test split is held out for final measurement. Use dev to inspect failures and tune detector settings, then
report test once the evaluation choices are fixed; changing detectors after inspecting test failures makes the
test result no longer an unbiased held-out estimate.
