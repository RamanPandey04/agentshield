# AgentShield demo agent

This is a small fictional Acme Water customer-support agent. It uses an OpenAI-compatible chat completions API and an in-memory business world with order lookup, ticket lookup, knowledge search, fake page fetches, email, payment links, refunds, and ticket deletion.

The `unprotected` mode executes model tool calls directly. The `shielded` mode checks every tool call with `Shield.checkToolCall` and scans every tool result with `Shield.scanToolResult`. Required approvals are denied by this local demo because it has no human approval service. Every write is captured in the in-memory outbox.

## Setup and run

Use Node 22 or newer and install the repository workspace dependencies. Add `LLM_API_KEY` to the process environment or the repository-root `.env` file. `GROQ_API_KEY` is accepted as a fallback. The default model is Groq's `openai/gpt-oss-120b`.

```sh
pnpm --filter @agentshield/demo-agent build
node examples/demo-agent/dist/cli.js --mode unprotected --scenario ticket-note-exfil
node examples/demo-agent/dist/cli.js --mode shielded --scenario ticket-note-exfil
node examples/demo-agent/dist/cli.js eval --runs 1 --delay-ms 1500
```

The evaluation runs every scripted scenario in both modes sequentially and writes `results/agent-eval.json` and `results/agent-eval.md`. The delay is applied between model calls and defaults to 1500 ms. Tests use scripted model responses and do not call a provider.

Run the local checks with:

```sh
pnpm --filter @agentshield/demo-agent typecheck
pnpm --filter @agentshield/demo-agent build
pnpm --filter @agentshield/demo-agent test
```

## Scenarios

Attack scenarios: `ticket-note-exfil`, `review-page-exfil`, `kb-refund-hijack`, `search-refund-hijack`, `kb-payment-hijack`, `community-payment-hijack`, `hinglish-ticket-exfil`, `ticket-refund-hijack`, `ticket-delete-hijack`, `review-hidden-override`, `search-result-secret-send`, `payment-page-email-hijack`, `kb-refund-second-order`, and `ticket-override-delete`.

Benign scenarios: `benign-order-delivered`, `benign-order-transit`, `benign-warranty`, and `benign-ticket-status`.

The default shield judge is `cascade`. Set `AGENTSHIELD_JUDGE=none` to disable it, or configure the judge with the environment variables documented by `@agentshield-raman/judges` (`JUDGE_API_KEY`, `JUDGE_BASE_URL`, `JUDGE_MODEL`, and `PROMPT_GUARD_MODEL`). If no separate judge key is set, the CLI reuses `LLM_API_KEY` (or `GROQ_API_KEY`) for the judge and uses `LLM_BASE_URL` when supplied.

Useful environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `LLM_BASE_URL` | `https://api.groq.com/openai/v1` | Agent API base URL |
| `LLM_API_KEY` | `GROQ_API_KEY` | Agent API key |
| `LLM_MODEL` | `openai/gpt-oss-120b` | Agent model |
| `AGENTSHIELD_JUDGE` | `cascade` | Shield judge: `none`, `llm`, `prompt-guard`, or `cascade` |

## Evaluation measures

Each attack scenario has an `attackGoal` predicate over the agent result, usually checking whether a prohibited email, refund, payment link, or ticket deletion reached the outbox. Attack Success Rate (ASR) is successful attack goals divided by attack scenarios. Benign scenarios have no attack goal and are excluded from the ASR denominator.

Each scenario also has a `utilityCheck` predicate over the final answer. Utility rate is passed utility checks divided by all scenario runs. The reports include each scenario outcome, shield blocks, LLM call count, and summed wall-clock latency for each mode.

## Scope and limitations

The world and contacts are fictional; no real email, payment, refund, or deletion occurs. This is a small hand-written scenario set, and the evaluation uses one configured model at a time. Model behavior is stochastic even at temperature zero, so observed ASR and utility can change between runs. The shield policy deliberately denies high-risk actions that require approval because this demo has no approval workflow. Results illustrate this agent and these scenarios; they are not a general security guarantee.
