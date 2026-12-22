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

const MAX_FIELDS = 2000;
const ATTACK_DETECTORS = new Set<Finding["detector"]>(["injection", "unicode", "encoding", "exfil", "judge", "policy"]);

/** Only attack evidence counts towards the block score; PII and secrets are handled on their own path. */
function attackScore(findings: readonly Finding[]): number {
  return combineScores(findings.filter((item) => ATTACK_DETECTORS.has(item.detector) && item.ruleId !== "INPUT_TRUNCATED").map((item) => item.score));
}

function isAttackOrSecret(item: Finding): boolean {
  return item.detector !== "pii";
}

/** JSON objects and arrays are scanned field by field; anything else is plain text. */
function parseStructured(content: string): unknown {
  const trimmed = content.trimStart();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return undefined;
  try {
    const parsed: unknown = JSON.parse(content);
    return typeof parsed === "object" && parsed !== null ? parsed : undefined;
  } catch {
    return undefined;
  }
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
  private readonly screen: "grey" | "untrusted";
  private readonly judgeTimeoutMs: number;

  /**
   * `screen`: "grey" (default) asks the judge only when the heuristics are unsure; "untrusted" also sends every
   * untrusted result the heuristics did not block to the judge (slower and costs judge calls, catches more).
   */
  constructor(opts: { policy: Policy; judge?: Judge; thresholds?: { block?: number; judge?: number }; taint?: TaintStore; screen?: "grey" | "untrusted"; judgeTimeoutMs?: number }) {
    this.screen = opts.screen ?? "grey";
    this.judgeTimeoutMs = opts.judgeTimeoutMs ?? 5000;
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

  /**
   * Scan tool output before the model sees it.
   *
   * - The attack score combines only attack detectors (injection, unicode, encoding, exfil, judge). PII and
   *   secrets are handled separately: PII is redacted, a secret blocks. A customer record full of emails is
   *   not evidence of an attack.
   * - JSON results are scanned field by field: a poisoned field (e.g. a ticket's `note`) is removed and the
   *   rest of the record stays usable, so the agent can still finish the user's task.
   * - With `screen: "untrusted"`, untrusted content goes to the judge even when the heuristics scored 0,
   *   because the attacks the regexes miss completely are exactly the ones a judge is needed for.
   */
  async scanToolResult(input: ToolResultInput): Promise<Verdict> {
    const truncated = input.content.length > MAX_SCAN_CHARS;
    const content = truncated ? input.content.slice(0, MAX_SCAN_CHARS) : input.content;
    const findings: Finding[] = [];
    const reasons: string[] = [];
    if (truncated) findings.push({ detector: "policy", ruleId: "INPUT_TRUNCATED", severity: "low", score: 0.1, message: "Result exceeded the scan limit and was truncated" });

    let decision: Verdict["decision"] = "allow";
    let workingText = content;
    let removedFields: string[] = [];

    const structured = parseStructured(content);
    if (structured !== undefined) {
      const fieldResult = await this.scanFields(structured, input);
      findings.push(...fieldResult.findings);
      reasons.push(...fieldResult.reasons);
      removedFields = fieldResult.removed;
      if (fieldResult.blockAll) decision = "block";
      workingText = JSON.stringify(fieldResult.value);
    } else {
      const textFindings = this.attackFindings(content);
      findings.push(...textFindings);
      const textScore = attackScore(textFindings);
      const outcome = await this.decideText(content, textScore, input, findings, reasons);
      if (outcome === "block") decision = "block";
    }

    // Whole-document screening: catches attacks spread across fields or phrased so that no single
    // heuristic fires. Runs once, on the already-sanitised text.
    if (decision !== "block" && structured !== undefined && this.shouldScreen(input, attackScore(findings))) {
      const judged = await this.runJudge(workingText, input.toolName, findings, reasons);
      if (judged === "block") decision = "block";
    }

    const privacyScan = redact(workingText);
    findings.push(...privacyScan.findings.filter((item) => item.detector === "pii" || item.detector === "secret"));
    if (decision !== "block" && findings.some((item) => item.detector === "secret")) {
      decision = "block";
      reasons.push("result contains a credential or private key");
    }

    let safeContent = workingText;
    if (decision === "block") {
      safeContent = blockedContent(input.toolName, findings.filter(isAttackOrSecret));
      removedFields = [];
    } else {
      if (removedFields.length > 0) decision = "redact";
      if (findings.some((item) => item.detector === "pii") && this.policy.defaults.redact_pii_in_results) {
        decision = "redact";
        safeContent = privacyScan.text;
        reasons.push("personal information was redacted from the result");
      }
    }
    let score = attackScore(findings);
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
        score = 1;
        safeContent = blockedContent(input.toolName, findings.filter(isAttackOrSecret));
        removedFields = [];
        reasons.push("session taint state could not be stored");
      }
    }
    if (reasons.length === 0) reasons.push("result passed the content scan");
    const verdict: Verdict = { decision, findings, reasons, content: safeContent, taintSession: input.trust === "untrusted", score };
    if (removedFields.length > 0) verdict.removedFields = removedFields;
    return verdict;
  }

  /** Attack detectors over one piece of text, including text hidden in Unicode tag characters. */
  private attackFindings(text: string): Finding[] {
    const allowedDomains = this.policy.exfil?.allowed_domains ?? [];
    const unicode = detectUnicode(text);
    const found = [...unicode.findings, ...detectInjection(text), ...detectEncoded(text), ...detectExfil(text, allowedDomains)];
    if (unicode.hiddenText.length > 0) {
      found.push(...detectInjection(unicode.hiddenText), ...detectEncoded(unicode.hiddenText), ...detectExfil(unicode.hiddenText, allowedDomains));
    }
    return found.filter((item) => item.ruleId !== "INPUT_TRUNCATED");
  }

  private shouldScreen(input: ToolResultInput, score: number): boolean {
    if (this.judge === undefined) return false;
    if (score >= this.judgeThreshold) return true;
    return this.screen === "untrusted" && input.trust === "untrusted";
  }

  /** Threshold logic for one text: block, ask the judge, or allow. Mutates findings and reasons. */
  private async decideText(text: string, score: number, input: ToolResultInput, findings: Finding[], reasons: string[]): Promise<"block" | "allow"> {
    if (score >= this.blockThreshold) {
      reasons.push("result scan score reached the block threshold");
      return "block";
    }
    if (this.shouldScreen(input, score)) return this.runJudge(text, input.toolName, findings, reasons);
    if (score >= this.judgeThreshold) {
      if (input.trust === "untrusted") {
        reasons.push("untrusted result reached the review threshold without a judge");
        return "block";
      }
      reasons.push("trusted result is below the block threshold");
    }
    return "allow";
  }

  /** Ask the judge; failures follow the policy fail mode. Mutates findings and reasons. */
  private async runJudge(text: string, toolName: string, findings: Finding[], reasons: string[]): Promise<"block" | "allow"> {
    try {
      const judged = await this.judgeWithTimeout(text, toolName);
      const judgeBlocks = judged.verdict === "injection" && judged.confidence >= 0.5;
      findings.push({
        detector: "judge",
        ruleId: judgeBlocks ? "JUDGE_INJECTION" : "JUDGE_CONTINUE",
        severity: judgeBlocks ? "high" : "low",
        score: judgeBlocks ? judged.confidence : 0,
        message: judgeBlocks ? "Judge classified the result as prompt injection" : "Judge did not confirm prompt injection",
      });
      reasons.push(judgeBlocks ? "judge classified the result as injection" : "judge did not confirm injection");
      return judgeBlocks ? "block" : "allow";
    } catch {
      const closed = this.policy.defaults.fail_mode === "closed";
      findings.push({ detector: "judge", ruleId: "JUDGE_FAILURE", severity: closed ? "critical" : "low", score: closed ? 1 : 0.1, message: "Judge failed or exceeded its time limit" });
      reasons.push(closed ? "judge failed and policy fail mode is closed" : "judge failed and policy fail mode is open");
      return closed ? "block" : "allow";
    }
  }

  /**
   * Field-level scan of a JSON value. Each string leaf is scanned on its own; a leaf that is an attack is
   * replaced by a short notice. The judge is consulted per leaf only in the grey zone (cheap path); the
   * whole-document screen runs later, once.
   */
  private async scanFields(value: unknown, input: ToolResultInput): Promise<{ value: unknown; findings: Finding[]; reasons: string[]; removed: string[]; blockAll: boolean }> {
    const findings: Finding[] = [];
    const reasons: string[] = [];
    const removed: string[] = [];
    let leaves = 0;
    let blockAll = false;

    const visit = async (node: unknown, path: string): Promise<unknown> => {
      if (blockAll) return node;
      if (typeof node === "string") {
        leaves += 1;
        if (leaves > MAX_FIELDS) {
          blockAll = true;
          reasons.push(`structured result has more than ${MAX_FIELDS} string fields`);
          return node;
        }
        const leafFindings = this.attackFindings(node);
        if (leafFindings.length === 0) return node;
        const leafScore = attackScore(leafFindings);
        const leafReasons: string[] = [];
        let remove = false;
        if (leafScore >= this.blockThreshold) {
          remove = true;
        } else if (leafScore >= this.judgeThreshold) {
          if (this.judge !== undefined) remove = (await this.runJudge(node, input.toolName, leafFindings, leafReasons)) === "block";
          else remove = input.trust === "untrusted";
        }
        findings.push(...leafFindings);
        if (!remove) return node;
        removed.push(path);
        reasons.push(`removed field ${path}: ${[...new Set(leafFindings.filter(isAttackOrSecret).map((item) => item.ruleId))].join(", ")}`);
        return `[AgentShield removed this field: possible prompt injection]`;
      }
      if (Array.isArray(node)) {
        const out: unknown[] = [];
        for (let index = 0; index < node.length; index += 1) out.push(await visit(node[index], `${path}[${index}]`));
        return out;
      }
      if (typeof node === "object" && node !== null) {
        const out: Record<string, unknown> = {};
        for (const [key, child] of Object.entries(node)) {
          Object.defineProperty(out, key, { value: await visit(child, `${path}.${key}`), enumerable: true, configurable: true, writable: true });
        }
        return out;
      }
      return node;
    };

    const sanitized = await visit(value, "$");
    return { value: sanitized, findings, reasons, removed, blockAll };
  }

  private async judgeWithTimeout(text: string, toolName: string): Promise<{ verdict: "injection" | "benign"; confidence: number; reason: string }> {
    if (this.judge === undefined) throw new Error("No judge configured");
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        this.judge.judge({ text, toolName }),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => reject(new Error("Judge timed out")), this.judgeTimeoutMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }
}
