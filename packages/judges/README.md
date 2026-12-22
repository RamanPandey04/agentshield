# `@agentshield/judges`

Provider-agnostic implementations of AgentShield's `Judge` interface. All providers are called with OpenAI-compatible chat completions over HTTP. Every client accepts an injected `fetchImpl`, so tests and callers can provide a fake transport without a key or network access.

## Judges

- **LLM judge** (`createLlmJudge`) asks a general language model to classify untrusted text and return a structured verdict. It uses JSON Schema output when supported and falls back to JSON object mode when the server rejects `response_format` / `json_schema`.
- **Prompt Guard** (`createPromptGuardJudge`) sends overlapping text chunks to Llama Prompt Guard 2 and maps each returned label or malicious probability to a verdict. Any malicious chunk makes the whole input an injection.
- **Cascade** (`createCascadeJudge`) runs a fast judge first. Confident results return immediately; an uncertain result is passed to the optional deep judge. A failed fast judge also falls through to the deep judge when one is configured.

All network failures throw. AgentShield core can then apply its configured fail-closed behavior. Each request has a timeout, and HTTP calls retry 429, 5xx, and network errors with bounded exponential backoff.

## Configuration

`judgeFromEnv(env)` reads these variables:

| Variable | Meaning | Default |
| --- | --- | --- |
| `AGENTSHIELD_JUDGE` | `none`, `llm`, `prompt-guard`, or `cascade` | `none` |
| `JUDGE_BASE_URL` | OpenAI-compatible API base URL | `https://api.groq.com/openai/v1` |
| `JUDGE_API_KEY` | API key (takes precedence) | — |
| `GROQ_API_KEY` | Fallback API key when `JUDGE_API_KEY` is unset | — |
| `JUDGE_MODEL` | General LLM model ID | `openai/gpt-oss-120b` |
| `PROMPT_GUARD_MODEL` | Prompt Guard model ID | `meta-llama/llama-prompt-guard-2-86m` |

Any enabled mode requires a key. `none` returns `undefined` without requiring one.

## Examples

### Groq (default)

```sh
export AGENTSHIELD_JUDGE=cascade
export GROQ_API_KEY=your-key
export JUDGE_MODEL=openai/gpt-oss-120b
export PROMPT_GUARD_MODEL=meta-llama/llama-prompt-guard-2-86m
```

### OpenAI

```sh
export AGENTSHIELD_JUDGE=llm
export JUDGE_BASE_URL=https://api.openai.com/v1
export JUDGE_API_KEY=your-key
export JUDGE_MODEL=gpt-4.1-mini
```

### Gemini OpenAI-compatible endpoint

```sh
export AGENTSHIELD_JUDGE=llm
export JUDGE_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
export JUDGE_API_KEY=your-gemini-api-key
export JUDGE_MODEL=gemini-2.5-flash
```

### Ollama

```sh
export AGENTSHIELD_JUDGE=llm
export JUDGE_BASE_URL=http://localhost:11434/v1
export JUDGE_API_KEY=ollama
export JUDGE_MODEL=your-local-model
```

The package can also be wired directly:

```ts
import { judgeFromEnv } from "@agentshield/judges";
import { Shield } from "@agentshield/core";

const judge = judgeFromEnv(process.env);
const shield = new Shield({ policy, ...(judge === undefined ? {} : { judge }) });
```

## Security notes

- The LLM judge wraps input text in fresh random boundary markers and neutralizes occurrences of the marker prefix in the text. The system instructions tell the model to treat the wrapped content as data.
- Judge requests contain no tools or tool definitions. The Prompt Guard client sends each chunk as a single user message.
- Errors are thrown rather than converted to benign results; configure the core shield to fail closed.
- The LLM judge keeps the head and tail when truncating long text so instructions near the end remain visible. Prompt Guard chunks overlap and retain the beginning and end when capped.
- Treat judge calls as external disclosure. Never send real customer data to free tiers that may train on prompts. Use a provider and account whose data handling terms fit your deployment.
