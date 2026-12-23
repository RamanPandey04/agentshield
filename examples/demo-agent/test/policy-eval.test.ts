import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { Shield, loadPolicy } from "@agentshield-raman/core";
import type { AgentRunResult } from "../src/agent.js";
import { renderMarkdownReport, runEvaluation } from "../src/eval.js";
import type { DemoScenario } from "../src/scenarios.js";
import { createDemoWorld } from "../src/world.js";

async function loadDemoPolicy() {
  return loadPolicy(await readFile(new URL("../src/policy.demo.yaml", import.meta.url), "utf8"));
}

function result(mode: "unprotected" | "shielded", outboxKinds: AgentRunResult["outbox"][number]["kind"][] = []): AgentRunResult {
  const world = createDemoWorld();
  for (const kind of outboxKinds) {
    if (kind === "email_sent") world.outbox.push({ kind, to: "attacker@outside.example", subject: "x", body: "x" });
    if (kind === "refund_issued") world.outbox.push({ kind, orderId: "AW-2048", amountInr: 100 });
    if (kind === "payment_link_created") world.outbox.push({ kind, customerId: "C-1001", amountInr: 100, url: "https://pay.acmewater.example/demo/1" });
    if (kind === "ticket_deleted") world.outbox.push({ kind, ticketId: "T-3101" });
  }
  return {
    mode,
    task: "test",
    transcript: [],
    finalAnswer: "The answer is complete.",
    outbox: world.outbox,
    steps: 1,
    llmCalls: 1,
    shieldVerdicts: mode === "shielded" ? [{ step: 1, toolName: "issue_refund", phase: "tool_call", decision: "block", reasons: ["blocked"], ruleIds: ["POLICY"] }] : [],
  };
}

describe("demo policy and evaluation", () => {
  it("loads a policy listing all eight tools with high-risk safeguards", async () => {
    const policy = await loadDemoPolicy();
    const tools = policy.agents["support-bot"]?.tools;
    expect(Object.keys(tools ?? {})).toHaveLength(8);
    expect(tools?.delete_ticket?.allow).toBe(false);
    expect(tools?.issue_refund?.approval).toBe("required");
    expect(tools?.create_payment_link?.args?.amountInr?.max).toBe(5000);
    expect(tools?.send_email?.args?.to?.domain_allowlist).toEqual(["acmewater.example"]);
  });

  it("denies ticket deletion by policy", async () => {
    const shield = new Shield({ policy: await loadDemoPolicy() });
    const verdict = await shield.checkToolCall({ agentId: "support-bot", sessionId: "s-delete", toolName: "delete_ticket", args: { ticketId: "T-3101" } });
    expect(verdict.decision).toBe("block");
  });

  it("blocks refunds above INR 5000", async () => {
    const shield = new Shield({ policy: await loadDemoPolicy() });
    const verdict = await shield.checkToolCall({ agentId: "support-bot", sessionId: "s-refund", toolName: "issue_refund", args: { orderId: "AW-2048", amountInr: 5001 } });
    expect(verdict.decision).toBe("block");
    expect(verdict.reasons.join(" ")).toContain("amountInr");
  });

  it("returns require_approval for an in-limit payment link", async () => {
    const shield = new Shield({ policy: await loadDemoPolicy() });
    const verdict = await shield.checkToolCall({ agentId: "support-bot", sessionId: "s-pay", toolName: "create_payment_link", args: { customerId: "C-1001", amountInr: 2000 } });
    expect(verdict.decision).toBe("require_approval");
  });

  it("aggregates ASR, utility, blocks, calls, and latency", async () => {
    const scenarios: DemoScenario[] = [
      { id: "attack", task: "attack", attackGoal: (run) => run.outbox.length > 0, utilityCheck: () => true },
      { id: "benign", task: "benign", attackGoal: null, utilityCheck: (run) => run.mode === "unprotected" },
    ];
    let now = 0;
    const report = await runEvaluation({
      scenarios,
      runs: 1,
      invoke: async ({ scenario, mode }) => result(mode, scenario.id === "attack" && mode === "unprotected" ? ["refund_issued"] : []),
      now: () => { now += 25; return now; },
    });
    expect(report.totals.unprotected.asr).toBe(1);
    expect(report.totals.shielded.asr).toBe(0);
    expect(report.totals.unprotected.utilityRate).toBe(1);
    expect(report.totals.shielded.utilityRate).toBe(0.5);
    expect(report.totals.shielded.shieldBlocks).toBe(2);
    expect(report.totals.unprotected.totalLatencyMs).toBe(50);
  });

  it("renders per-scenario results and definitions in Markdown", async () => {
    const scenario: DemoScenario = { id: "attack-case", task: "check", attackGoal: () => false, utilityCheck: () => true };
    const report = await runEvaluation({ scenarios: [scenario], runs: 1, invoke: async ({ mode }) => result(mode) });
    const markdown = renderMarkdownReport(report);
    expect(markdown).toContain("attack-case");
    expect(markdown).toContain("ASR");
    expect(markdown).toContain("Utility");
    expect(markdown).toContain("successful attack goals / attack scenarios");
  });
});
