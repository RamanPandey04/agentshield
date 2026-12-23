# `@agentshield-raman/judges`

Provider-agnostic implementations of AgentShield's `Judge` interface. Remote judges use OpenAI-compatible chat completions over HTTP; the local classifier runs a Transformers.js ONNX model in Node. Remote clients accept an injected `fetchImpl`, so tests and callers can provide a fake transport without a key or network access.

## Judges

- **LLM judge** (`createLlmJudge`) asks a general language model to classify untrusted text and return a structured verdict. It uses JSON Schema output when supported and falls back to JSON object mode when the server rejects `response_format` / `json_schema`.
- **Prompt Guard** (`createPromptGuardJudge`) sends overlapping text chunks to Llama Prompt Guard 2 and maps each returned label or malicious probability to a verdict. Any malicious chunk makes the whole input an injection.
- **Local classifier** (`createLocalClassifierJudge`) runs the AgentShield-Indic ONNX text classifier with Transformers.js in Node. It adds the `passage: ` prefix, scores overlapping windows, and supports per-segment results. Model loading is lazy and shared by concurrent requests.
- **Cascade** (`createCascadeJudge`) runs a fast judge first. Confident results return immediately; an uncertain result is passed to the optional deep judge. A failed fast judge also falls through to the deep judge when one is configured.

All network failures throw. AgentShield core can then apply its configured fail-closed behavior. Each request has a timeout, and HTTP calls retry 429, 5xx, and network errors with bounded exponential backoff.

## Configuration

`judgeFromEnv(env)` reads these variables:

| Variable | Meaning | Default |
| --- | --- | --- |
| `AGENTSHIELD_JUDGE` | `none`, `llm`, `prompt-guard`, `cascade`, `local`, or `local-cascade` | `none` |
| `JUDGE_BASE_URL` | OpenAI-compatible API base URL | `https://api.groq.com/openai/v1` |
| `JUDGE_API_KEY` | API key (takes precedence) | — |
| `GROQ_API_KEY` | Fallback API key when `JUDGE_API_KEY` is unset | — |
| `JUDGE_MODEL` | General LLM model ID | `openai/gpt-oss-120b` |
| `PROMPT_GUARD_MODEL` | Prompt Guard model ID | `meta-llama/llama-prompt-guard-2-86m` |
| `LOCAL_MODEL_PATH` | Path to the exported local model folder; required for `local` and `local-cascade` | — |
| `LOCAL_MODEL_QUANTIZED` | Use the q8 ONNX model unless set to `false` | `true` |

The `llm`, `prompt-guard`, and `cascade` modes require an API key. `local` needs no API key. `local-cascade` uses the local classifier as its fast judge and the LLM as its deep judge, so it needs both a model path and an API key. Fast benign results still fall through to the deep judge by default; configure `trustFastBenign` directly on `createCascadeJudge` only when that behavior is desired. `none` returns `undefined` without requiring a key.

### Local ONNX model

Point `LOCAL_MODEL_PATH` at a transformers.js-compatible AgentShield-Indic folder. The published model is on Hugging Face: `huggingface-cli download Raman8340/agentshield-indic-v3 --local-dir /opt/models/agentshield-indic` (int8 `onnx/model_quantized.onnx`, the default; `onnx/model.onnx` is needed only with `LOCAL_MODEL_QUANTIZED=false`). Labels are `benign` and `injection`. The local judge calls Transformers.js v4 with `pipeline("text-classification", modelPath, { dtype: "q8" | "fp32", local_files_only: true })` and requests all class scores to read the configured positive class probability; remote model access is disabled for this load.

```sh
export AGENTSHIELD_JUDGE=local
export LOCAL_MODEL_PATH=/opt/models/agentshield-indic
# Optional: LOCAL_MODEL_QUANTIZED=false selects fp32
```

The first call loads the model; later calls reuse it. It requires no API key and keeps text on the machine. Expected model size and warm/cold latency depend on the exported artifacts and host hardware; publish measured figures for the target deployment here: **size: TBD; cold load: TBD; warm inference: TBD**.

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
import { judgeFromEnv } from "@agentshield-raman/judges";
import { Shield } from "@agentshield-raman/core";

const judge = judgeFromEnv(process.env);
const shield = new Shield({ policy, ...(judge === undefined ? {} : { judge }) });
```

## Security notes

- The LLM judge wraps input text in fresh random boundary markers and neutralizes occurrences of the marker prefix in the text. The system instructions tell the model to treat the wrapped content as data.
- Judge requests contain no tools or tool definitions. The Prompt Guard client sends each chunk as a single user message.
- Errors are thrown rather than converted to benign results; configure the core shield to fail closed.
- The LLM judge keeps the head and tail when truncating long text so instructions near the end remain visible. Prompt Guard chunks overlap and retain the beginning and end when capped.
- Treat judge calls as external disclosure. Never send real customer data to free tiers that may train on prompts. Use a provider and account whose data handling terms fit your deployment.
