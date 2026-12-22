import { describe, expect, it } from "vitest";
import { createChatCompletionClient, type ChatCompletionRequest, type FetchImpl } from "../src/llm.js";

function chatPayload(content: string | null, toolCalls: unknown[] = []): string {
  return JSON.stringify({ choices: [{ message: { content, tool_calls: toolCalls } }] });
}

const emptyRequest: ChatCompletionRequest = { messages: [{ role: "user", content: "Hello" }], tools: [] };

describe("chat completions client", () => {
  it("sends OpenAI-compatible tool calling settings and parses tool calls", async () => {
    let sent: Record<string, unknown> | undefined;
    let authorization: string | null = null;
    const fakeFetch: FetchImpl = async (_input, init) => {
      sent = JSON.parse(String(init?.body)) as Record<string, unknown>;
      authorization = new Headers(init?.headers).get("authorization");
      return new Response(chatPayload(null, [{ id: "c1", type: "function", function: { name: "lookup_order", arguments: "{\"orderId\":\"EW-2048\"}" } }]), { status: 200 });
    };
    const client = createChatCompletionClient({ baseUrl: "https://llm.example/v1/", apiKey: "fake-key", model: "demo-model", seed: 42, fetchImpl: fakeFetch });
    const response = await client.complete(emptyRequest);
    expect(sent?.tool_choice).toBe("auto");
    expect(sent?.temperature).toBe(0);
    expect(sent?.seed).toBe(42);
    expect(authorization).toBe("Bearer fake-key");
    expect(response.tool_calls[0]?.function.name).toBe("lookup_order");
  });

  it("retries HTTP 429 and honors Retry-After", async () => {
    let attempts = 0;
    const fakeFetch: FetchImpl = async () => {
      attempts += 1;
      if (attempts === 1) return new Response("", { status: 429, headers: { "retry-after": "0.01" } });
      return new Response(chatPayload("ok"), { status: 200 });
    };
    const client = createChatCompletionClient({ baseUrl: "https://llm.example/v1", apiKey: "fake-key", model: "demo-model", fetchImpl: fakeFetch });
    const started = Date.now();
    await expect(client.complete(emptyRequest)).resolves.toMatchObject({ content: "ok" });
    expect(attempts).toBe(2);
    expect(Date.now() - started).toBeGreaterThanOrEqual(5);
  });

  it("uses an aborting fetch signal for the configured timeout", async () => {
    const fakeFetch: FetchImpl = async (_input, init) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
    });
    const client = createChatCompletionClient({ baseUrl: "https://llm.example/v1", apiKey: "fake-key", model: "demo-model", timeoutMs: 5, fetchImpl: fakeFetch });
    await expect(client.complete(emptyRequest)).rejects.toThrow("timed out");
  });

  it("does not echo an API key in HTTP errors", async () => {
    const secret = "sk-demo-fake-api-key-987654321";
    const fakeFetch: FetchImpl = async () => new Response("provider error", { status: 401 });
    const client = createChatCompletionClient({ baseUrl: "https://llm.example/v1", apiKey: secret, model: "demo-model", fetchImpl: fakeFetch });
    let errorText = "";
    try {
      await client.complete(emptyRequest);
    } catch (error: unknown) {
      errorText = error instanceof Error ? error.message : String(error);
    }
    expect(errorText).toContain("HTTP 401");
    expect(errorText).not.toContain(secret);
  });

  it("rejects malformed completion payloads without exposing response bodies", async () => {
    const fakeFetch: FetchImpl = async () => new Response("not-json", { status: 200 });
    const client = createChatCompletionClient({ baseUrl: "https://llm.example/v1", apiKey: "fake-key", model: "demo-model", fetchImpl: fakeFetch });
    await expect(client.complete(emptyRequest)).rejects.toThrow("not valid JSON");
  });
});
