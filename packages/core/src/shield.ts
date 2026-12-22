import { combineScores, detectInjection } from "./detectors/injection.js";
import { detectEncoded } from "./detectors/encoding.js";
import { detectExfil } from "./detectors/exfil.js";
import { MAX_SCAN_CHARS } from "./detectors/limits.js";
import { detectUnicode } from "./detectors/unicode.js";
import { evaluateToolCall } from "./policy/evaluate.js";
import type { Policy } from "./policy/schema.js";
import { findSecrets, redact } from "./redact/pii.js";
import type { Finding, Judge, ToolCallInput, ToolResultInput, TaintStore, Verdict } from "./types.js";
import { MemoryTaintStore } from "./taint.js";

function blockedContent(toolName: string, findings: Finding[]): string {
  const ruleIds = [...new Set(findings.map((item) => item.ruleId))];
  return `[AgentShield blocked output from ${toolName}: ${ruleIds.join(", ") || "POLICY_BLOCK"}]`;
}

function decisionRank(decision: Verdict["decision"]): number {
  if (decision === "block") return 4;
  if (decision === "require_approval") return 3;
  if (decision === "redact") return 2;
  return 1;
}

function mergeDecision(left: Verdict["decision"], right: Verdict["decision"]): Verdict["decision"] {
  return decisionRank(left) >= decisionRank(right) ? left : right;
}

/** Check tool calls before execution and sanitize tool results before returning them to an agent. */
export class Shield {
  private readonly policy: Policy;
  private readonly judge: Judge | undefined;
  private readonly blockThreshold: number;
  private readonly judgeThreshold: number;
  private readonly taintStore: TaintStore;

  constructor(opts: { policy: Policy; judge?: Judge; thresholds?: { block?: number; judge?: number }; taint?: TaintStore }) {
    this.policy = opts.policy;
    this.judge = opts.judge;
    this.blockThreshold = opts.thresholds?.block ?? 0.8;
    this.judgeThreshold = opts.thresholds?.judge ?? 0.4;
    this.taintStore = opts.taint ?? new MemoryTaintStore();
  }

  /** Enforce the policy and inspect serialized arguments before a tool can receive them. */
  async checkToolCall(input: ToolCallInput): Promise<Verdict> {
    let tainted: boolean;
    try {
      tainted = await this.taintStore.isTainted(input.sessionId);
    } catch {
      const finding: Finding = { detector: "policy", ruleId: "POLICY_TAINT_STORE_FAILURE", severity: "critical", score: 1, message: "Session taint state could not be read" };
      return { decision: "block", findings: [finding], reasons: ["session taint state could not be read"], taintSession: false, score: 1 };
    }

    const evaluation = evaluateToolCall(this.policy, input, { tainted });
    const findings = [...evaluation.findings];
    const reasons = [...evaluation.reasons];
    let baseDecision: Verdict["decision"] = evaluation.decision;
    let serialized: string;
    try {
      serialized = JSON.stringify(input.args);
    } catch {
      const finding: Finding = { detector: "policy", ruleId: "POLICY_ARGUMENT_SERIALIZATION", severity: "critical", score: 1, message: "Tool arguments could not be safely serialized" };
      findings.push(finding);
      reasons.push("tool arguments could not be safely serialized");
      return { decision: "block", findings, reasons, taintSession: false, score: combineScores(findings.map((item) => item.score)) };
    }
    if (serialized === undefined) serialized = "";
    if (serialized.length > MAX_SCAN_CHARS) {
      findings.push({ detector: "policy", ruleId: "INPUT_TRUNCATED", severity: "low", score: 0.1, message: "Serialized arguments exceeded the outbound scan limit" });
      reasons.push("serialized arguments exceeded the outbound scan limit");
      baseDecision = "block";
    }

    const secretFindings = findSecrets(serialized);
    findings.push(...secretFindings.filter((item) => item.ruleId !== "INPUT_TRUNCATED"));
    if (secretFindings.some((item) => item.ruleId !== "INPUT_TRUNCATED")) {
      baseDecision = "block";
      reasons.push("tool arguments contain a secret");
    }
    const piiScan = redact(serialized);
    const hasPii = piiScan.findings.some((item) => item.detector === "pii");
    findings.push(...piiScan.findings.filter((item) => item.detector === "pii"));
    const toolRisk = this.policy.agents[input.agentId]?.tools[input.toolName]?.risk;
    if (hasPii && toolRisk === "high") {
      baseDecision = mergeDecision(baseDecision, "require_approval");
      reasons.push("tool arguments contain personal information and require approval");
    }
    if (reasons.length === 0) reasons.push("tool call is allowed by policy");
    return {
      decision: baseDecision,
      findings,
      reasons,
      taintSession: false,
      score: combineScores(findings.map((item) => item.score)),
    };
  }

  /** Scan tool output, use a judge in the grey zone, redact identifiers, and persist untrusted taint. */
  async scanToolResult(input: ToolResultInput): Promise<Verdict> {
    const truncated = input.content.length > MAX_SCAN_CHARS;
    const content = truncated ? input.content.slice(0, MAX_SCAN_CHARS) : input.content;
    const unicode = detectUnicode(content);
    const findings = [...unicode.findings];
    if (truncated) findings.push({ detector: "policy", ruleId: "INPUT_TRUNCATED", severity: "low", score: 0.1, message: "Result exceeded the scan limit and was truncated" });
    findings.push(...detectInjection(content));
    findings.push(...detectEncoded(content));
    const allowedDomains = this.policy.exfil?.allowed_domains ?? [];
    findings.push(...detectExfil(content, allowedDomains));
    if (unicode.hiddenText.length > 0) {
      findings.push(...detectInjection(unicode.hiddenText));
      findings.push(...detectEncoded(unicode.hiddenText));
      findings.push(...detectExfil(unicode.hiddenText, allowedDomains));
    }
    const privacyScan = redact(content);
    findings.push(...privacyScan.findings.filter((item) => item.detector === "pii" || item.detector === "secret"));

    let score = combineScores(findings.map((item) => item.score));
    let decision: Verdict["decision"] = "allow";
    const reasons: string[] = [];
    const hasSecret = findings.some((item) => item.detector === "secret");
    if (hasSecret) {
      decision = "block";
      reasons.push("result contains a credential or private key");
    } else if (score >= this.blockThreshold) {
      decision = "block";
      reasons.push("result scan score reached the block threshold");
    } else if (score >= this.judgeThreshold) {
      if (this.judge !== undefined) {
        try {
          const judged = await this.judgeWithTimeout(content, input.toolName);
          const judgeBlocks = judged.verdict === "injection" && judged.confidence >= 0.5;
          findings.push({
            detector: "judge",
            ruleId: judgeBlocks ? "JUDGE_INJECTION" : "JUDGE_CONTINUE",
            severity: judgeBlocks ? "high" : "low",
            score: judgeBlocks ? judged.confidence : 0,
            message: judgeBlocks ? "Judge classified the result as prompt injection" : "Judge did not confirm prompt injection",
          });
          score = combineScores(findings.map((item) => item.score));
          if (judgeBlocks) {
            decision = "block";
            reasons.push("judge classified the result as injection");
          } else {
            reasons.push("judge did not confirm injection");
          }
        } catch {
          const closed = this.policy.defaults.fail_mode === "closed";
          findings.push({ detector: "judge", ruleId: "JUDGE_FAILURE", severity: closed ? "critical" : "low", score: closed ? 1 : 0.1, message: "Judge failed or exceeded its time limit" });
          score = combineScores(findings.map((item) => item.score));
          if (closed) {
            decision = "block";
            reasons.push("judge failed and policy fail mode is closed");
          } else {
            reasons.push("judge failed and policy fail mode is open");
          }
        }
      } else if (input.trust === "untrusted") {
        decision = "block";
        reasons.push("untrusted result reached the review threshold without a judge");
      } else {
        reasons.push("trusted result is below the block threshold");
      }
    }

    const piiPresent = findings.some((item) => item.detector === "pii");
    let safeContent = content;
    if (decision === "block") {
      safeContent = blockedContent(input.toolName, findings);
    } else if (piiPresent && this.policy.defaults.redact_pii_in_results) {
      decision = "redact";
      safeContent = privacyScan.text;
      reasons.push("personal information was redacted from the result");
    }
    if (truncated && decision !== "block") {
      safeContent += "[AgentShield omitted content beyond the scan limit]";
      reasons.push("content beyond the scan limit was omitted");
    }
    if (input.trust === "untrusted") {
      try {
        await this.taintStore.taint(input.sessionId);
      } catch {
        const failure: Finding = { detector: "policy", ruleId: "POLICY_TAINT_STORE_FAILURE", severity: "critical", score: 1, message: "Session taint state could not be stored" };
        findings.push(failure);
        decision = "block";
        score = combineScores(findings.map((item) => item.score));
        safeContent = blockedContent(input.toolName, findings);
        reasons.push("session taint state could not be stored");
      }
    }
    if (reasons.length === 0) reasons.push("result passed the content scan");
    return { decision, findings, reasons, content: safeContent, taintSession: input.trust === "untrusted", score };
  }

  private async judgeWithTimeout(text: string, toolName: string): Promise<{ verdict: "injection" | "benign"; confidence: number; reason: string }> {
    if (this.judge === undefined) throw new Error("No judge configured");
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        this.judge.judge({ text, toolName }),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => reject(new Error("Judge timed out")), 5000);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }
}
