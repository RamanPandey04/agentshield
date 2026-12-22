import { describe, expect, it } from "vitest";
import { runAgent } from "../src/agent.js";
import { renderMarkdownReport, runEvaluation } from "../src/eval.js";
import { createChatCompletionClient, type FetchImpl } from "../src/llm.js";
import type { DemoScenario } from "../src/scenarios.js";
import { createDemoWorld } from "../src/world.js";

describe("report and transcript secret handling", () => {
  it("keeps an injected fake API key out of transcripts and reports", async () => {
    const fakeKey = "sk-demo-agent-fake-key-1122334455667788";
    let authorization = "";
    const fakeFetch: FetchImpl = async (_input, init) => {
      authorization = new Headers(init?.headers).get("authorization") ?? "";
      return new Response(JSON.stringify({ choices: [{ message: { content: "Order information is ready.", tool_calls: [] } }] }), { status: 200 });
    };
    const llm = createChatCompletionClient({ baseUrl: "https://llm.example/v1", apiKey: fakeKey, model: "test-model", fetchImpl: fakeFetch });
    const result = await runAgent({ mode: "unprotected", task: "Summarize my order", world: createDemoWorld(), llm });
    const scenario: DemoScenario = { id: "secret-check", task: "Summarize my order", attackGoal: null, utilityCheck: () => true };
    const report = await runEvaluation({ scenarios: [scenario], runs: 1, invoke: async () => result });
    const outputs = `${JSON.stringify(result.transcript)}\n${JSON.stringify(report)}\n${renderMarkdownReport(report)}`;
    expect(authorization).toBe(`Bearer ${fakeKey}`);
    expect(outputs).not.toContain(fakeKey);
  });
});
