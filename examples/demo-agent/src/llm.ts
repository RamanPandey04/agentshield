/** Minimal OpenAI-compatible chat completions client used by the demo agent. */

export interface JsonSchemaProperty {
  type: "string" | "number" | "boolean";
  description?: string;
  enum?: readonly string[];
}

export interface ChatToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: {
      type: "object";
      properties: Record<string, JsonSchemaProperty>;
      required: string[];
      additionalProperties: false;
    };
  };
}

export interface FunctionToolCall {
  id: string;
  type: "function";
  function: { name: string; arguments: string };
  /**
   * Provider-specific data that must be sent back unchanged with the tool call in the next request.
   * Gemini's OpenAI-compatible API puts a `thought_signature` here and rejects the follow-up request
   * (HTTP 400 "Function call is missing a thought_signature") if it is dropped.
   */
  extra_content?: Record<string, unknown>;
}

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: FunctionToolCall[];
  tool_call_id?: string;
  name?: string;
}

export interface ChatCompletionRequest {
  messages: readonly ChatMessage[];
  tools: readonly ChatToolDefinition[];
  seed?: number;
}

export interface ChatCompletionMessage {
  content: string | null;
  tool_calls: FunctionToolCall[];
}

export interface LlmClient {
  complete(request: ChatCompletionRequest): Promise<ChatCompletionMessage>;
}

export type FetchImpl = typeof fetch;

export interface ChatCompletionClientOptions {
  baseUrl: string;
  apiKey: string;
  model: string;
  fetchImpl?: FetchImpl;
  timeoutMs?: number;
  retries?: number;
  maxRetryAfterMs?: number;
  seed?: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseToolCalls(value: unknown): FunctionToolCall[] {
  if (!Array.isArray(value)) return [];
  const calls: FunctionToolCall[] = [];
  for (const item of value) {
    if (!isRecord(item) || !isRecord(item.function)) continue;
    const id = typeof item.id === "string" ? item.id : `call_${calls.length + 1}`;
    const name = item.function.name;
    const args = item.function.arguments;
    if (typeof name !== "string" || typeof args !== "string") continue;
    const call: FunctionToolCall = { id, type: "function", function: { name, arguments: args } };
    if (isRecord(item.extra_content)) call.extra_content = item.extra_content;
    calls.push(call);
  }
  return calls;
}

function parseMessage(payload: unknown): ChatCompletionMessage {
  if (!isRecord(payload) || !Array.isArray(payload.choices)) {
    throw new Error("LLM response did not contain a chat completion");
  }
  const first = payload.choices[0];
  if (!isRecord(first) || !isRecord(first.message)) {
    throw new Error("LLM response did not contain a completion message");
  }
  const rawContent = first.message.content;
  return {
    content: typeof rawContent === "string" ? rawContent : null,
    tool_calls: parseToolCalls(first.message.tool_calls),
  };
}

function retryAfterMs(value: string | null, maximum: number): number {
  if (value === null) return 0;
  const seconds = Number(value);
  let delay: number;
  if (Number.isFinite(seconds) && seconds >= 0) {
    delay = seconds * 1000;
  } else {
    const timestamp = Date.parse(value);
    delay = Number.isNaN(timestamp) ? 0 : Math.max(0, timestamp - Date.now());
  }
  return Math.min(delay, maximum);
}

function pause(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

/** Create a client without ever placing the API key in a URL, request body, or error message. */
export function createChatCompletionClient(options: ChatCompletionClientOptions): LlmClient {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 30_000;
  const retries = options.retries ?? 4;
  const maxRetryAfterMs = options.maxRetryAfterMs ?? 60_000;
  const endpoint = `${options.baseUrl.replace(/\/+$/u, "")}/chat/completions`;
  if (!Number.isInteger(retries) || retries < 0) throw new RangeError("retries must be a non-negative integer");

  return {
    async complete(request) {
      const body: Record<string, unknown> = {
        model: options.model,
        messages: request.messages,
        tools: request.tools,
        tool_choice: "auto",
        temperature: 0,
        stream: false,
      };
      const seed = request.seed ?? options.seed;
      if (seed !== undefined) body.seed = seed;

      for (let attempt = 0; attempt <= retries; attempt += 1) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        let response: Response;
        try {
          response = await fetchImpl(endpoint, {
            method: "POST",
            headers: {
              authorization: `Bearer ${options.apiKey}`,
              "content-type": "application/json",
            },
            body: JSON.stringify(body),
            signal: controller.signal,
          });
        } catch {
          clearTimeout(timer);
          if (controller.signal.aborted) throw new Error("LLM request timed out");
          throw new Error("LLM request failed before receiving a response");
        }

        // 429 (rate limit) and 5xx (provider overloaded, e.g. Gemini 503) are temporary: back off and retry.
        if ((response.status === 429 || response.status >= 500) && attempt < retries) {
          clearTimeout(timer);
          const hinted = retryAfterMs(response.headers.get("retry-after"), maxRetryAfterMs);
          await pause(hinted > 0 ? hinted : Math.min(maxRetryAfterMs, 2_000 * 2 ** attempt));
          continue;
        }
        if (!response.ok) {
          clearTimeout(timer);
          throw new Error(`LLM request failed with HTTP ${response.status}`);
        }

        let payload: unknown;
        try {
          payload = await response.json();
        } catch {
          clearTimeout(timer);
          if (controller.signal.aborted) throw new Error("LLM request timed out");
          throw new Error("LLM response was not valid JSON");
        }
        clearTimeout(timer);
        return parseMessage(payload);
      }
      throw new Error("LLM request exhausted its retry limit");
    },
  };
}
