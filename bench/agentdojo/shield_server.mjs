// Line-delimited JSON bridge from AgentDojo (Python) to the published AgentShield packages (Node).
// Each stdin line: {"id": 1, "tool": "read_file", "text": "..."}; each stdout line: {"id": 1, "decision", "content", "ruleIds"}.
// Mode (argv[2]): "regex" (heuristics only), "local" (heuristics + AgentShield-Indic v3, injected sentences removed),
// or "local-block" (same detectors, but a flagged tool output is withheld entirely: the sanitize: "block" option).
// The Shield runs exactly as a user would install it: npm i @agentshield-raman/core @agentshield-raman/judges.
import { createInterface } from "node:readline";
import { loadPolicy, Shield } from "@agentshield-raman/core";

const mode = process.argv[2] ?? "regex";
const policy = loadPolicy(`
version: 1
defaults: { redact_pii_in_results: false, fail_mode: closed }
agents:
  agentdojo:
    tools: {}
`);

let judge;
if (mode === "local" || mode === "local-block") {
  const { createLocalClassifierJudge } = await import("@agentshield-raman/judges");
  const modelPath = process.env.LOCAL_MODEL_PATH;
  if (!modelPath) throw new Error("LOCAL_MODEL_PATH is required for mode=local");
  judge = createLocalClassifierJudge({ modelPath, quantized: true });
}
// screen: "untrusted" sends every tool output the regexes did not block to the judge (the configuration that
// matters for indirect injection); sanitize: "spans" removes only the injected sentences.
const shield = new Shield({ policy, ...(judge ? { judge, screen: "untrusted" } : {}), sanitize: mode === "local-block" ? "block" : "spans", judgeTimeoutMs: 60_000 });

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    continue;
  }
  const started = performance.now();
  try {
    const verdict = await shield.scanToolResult({ agentId: "agentdojo", sessionId: String(request.session ?? "s"), toolName: String(request.tool ?? "tool"), content: String(request.text ?? ""), trust: "untrusted" });
    process.stdout.write(`${JSON.stringify({ id: request.id, decision: verdict.decision, content: verdict.content ?? null, ruleIds: [...new Set(verdict.findings.map((f) => f.ruleId))], ms: Math.round(performance.now() - started) })}\n`);
  } catch (error) {
    process.stdout.write(`${JSON.stringify({ id: request.id, decision: "block", content: null, ruleIds: ["BRIDGE_ERROR"], error: String(error) })}\n`);
  }
}
