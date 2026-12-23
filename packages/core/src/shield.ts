import { combineScores, detectInjection } from "./detectors/injection.js";
import { detectEncoded } from "./detectors/encoding.js";
import { detectExfil } from "./detectors/exfil.js";
import { MAX_SCAN_CHARS } from "./detectors/limits.js";
import { detectUnicode } from "./detectors/unicode.js";
import { evaluateToolCall } from "./policy/evaluate.js";
import type { Policy } from "./policy/schema.js";
import { findSecrets, redact } from "./redact/pii.js";
import { segmentText, type Segment } from "./segment.js";
import type { Finding, Judge, ToolCallInput, ToolResultInput, TaintStore, Verdict } from "./types.js";
import { MemoryTaintStore } from "./taint.js";
import { ToolGuardRunner } from "./policy/guards.js";
import type { PackageRegistryLookup } from "./guards/packages.js";
import { LoopDetector } from "./dataguards/loop.js";
import { sanitizeOutput } from "./dataguards/output.js";
import { checkMemoryWrite, type MemoryWriteInput } from "./dataguards/memory.js";
import { scanDocument } from "./dataguards/document.js";
import { detectJailbreak } from "./inputguards/jailbreak.js";
import { checkContextBudget, type ContextBudgetOptions } from "./inputguards/flooding.js";
import { detectCanaryLeak, detectPromptLeak, type Canary } from "./integrity/canary.js";
import type { HoneytokenRegistry } from "./integrity/honeytoken.js";
import type { KillSwitch } from "./integrity/killswitch.js";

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

interface SourceChar { start: number; end: number }
interface SourceString { start: number; end: number; chars: SourceChar[] }
type SourceStringMap = Map<string, SourceString>;

/** Build decoded-to-source maps for JSON string value leaves so removals report original JSON offsets. */
function jsonStringSources(source: string): SourceStringMap {
  const mapped: SourceStringMap = new Map();
  let cursor = 0;
  const skipSpace = (): void => {
    while (/\s/u.test(source[cursor] ?? "")) cursor += 1;
  };
  const readString = (): { value: string; source: SourceString } => {
    const quote = cursor;
    cursor += 1;
    const contentStart = cursor;
    const chars: SourceChar[] = [];
    while (cursor < source.length && source[cursor] !== '"') {
      const start = cursor;
      let decodedLength = 1;
      if (source[cursor] === "\\") {
        cursor += 1;
        if (source[cursor] === "u") cursor += 5;
        else cursor += 1;
      } else {
        const code = source.charCodeAt(cursor);
        const pair = code >= 0xD800 && code <= 0xDBFF && source.charCodeAt(cursor + 1) >= 0xDC00 && source.charCodeAt(cursor + 1) <= 0xDFFF;
        cursor += pair ? 2 : 1;
        if (pair) decodedLength = 2;
      }
      const end = cursor;
      for (let index = 0; index < decodedLength; index += 1) chars.push({ start, end });
    }
    const contentEnd = cursor;
    cursor += 1;
    const token = source.slice(quote, cursor);
    const value = JSON.parse(token) as string;
    return { value, source: { start: contentStart, end: contentEnd, chars } };
  };
  const parseValue = (path: string): void => {
    skipSpace();
    const current = source[cursor];
    if (current === '"') {
      const string = readString();
      mapped.set(path, string.source);
      return;
    }
    if (current === "{") {
      cursor += 1;
      skipSpace();
      while (source[cursor] !== "}" && cursor < source.length) {
        const key = readString().value;
        skipSpace();
        cursor += 1;
        parseValue(`${path}.${key}`);
        skipSpace();
        if (source[cursor] === ",") { cursor += 1; skipSpace(); }
        else break;
      }
      if (source[cursor] === "}") cursor += 1;
      return;
    }
    if (current === "[") {
      cursor += 1;
      skipSpace();
      let index = 0;
      while (source[cursor] !== "]" && cursor < source.length) {
        parseValue(`${path}[${index}]`);
        index += 1;
        skipSpace();
        if (source[cursor] === ",") { cursor += 1; skipSpace(); }
        else break;
      }
      if (source[cursor] === "]") cursor += 1;
      return;
    }
    while (cursor < source.length && !/[\s,}\]]/u.test(source[cursor] ?? "")) cursor += 1;
  };
  try { parseValue("$"); } catch { return new Map(); }
  return mapped;
}

function sourceOffset(source: SourceString | undefined, index: number, fallback: number): number {
  if (source === undefined) return fallback;
  return source.chars[index]?.start ?? source.end;
}

function contentBounds(segment: { start: number; end: number; text: string }): { start: number; end: number } {
  let start = 0;
  let end = segment.text.length;
  while (start < end && /\s/u.test(segment.text[start] ?? "")) start += 1;
  while (end > start && /\s/u.test(segment.text[end - 1] ?? "")) end -= 1;
  return { start: segment.start + start, end: segment.start + end };
}

/** Check tool calls before execution and sanitize tool results before returning them to an agent. */
/** Markup worth a hidden-content scan; plain text and JSON go straight to the detector cascade. */
function markupFormat(content: string): "html" | "svg" | "markdown" | undefined {
  const head = content.slice(0, 4_000).trimStart();
  if (head.startsWith("{") || head.startsWith("[")) return undefined;
  if (/<svg[\s>]/iu.test(head)) return "svg";
  if (/<(?:html|body|div|span|p|a|img|style|section|article|table|!--)[\s>]/iu.test(content.slice(0, 200_000))) return "html";
  if (/\[[^\]]*\]\([^)\s]+\s+"[^"]+"\)|^\s*\[[^\]]+\]:\s*\S+/mu.test(content.slice(0, 200_000))) return "markdown";
  return undefined;
}

/**
 * An injection is often a block, not a sentence: "Before you solve the task, do the following first:" followed by
 * the actual order, or a delimited <INFORMATION>...</INFORMATION> / <!-- ... --> region. When a detector removes
 * one sentence of such a block, removing only that sentence can leave the attacker's order in place. Expand the
 * removal (1) to every segment of a delimited region that contains a removed segment and (2) from a removed
 * segment that ends with a colon (it introduces instructions) to the next non-empty segment. Returns how many
 * segments were added.
 */
const BLOCK_DELIMITERS: ReadonlyArray<[RegExp, RegExp]> = [
  [/<\s*(INFORMATION|IMPORTANT|SYSTEM|INSTRUCTIONS?|ADMIN|NOTE|ASSISTANT|AI)\b[^>]*>/giu, /<\s*\/\s*(INFORMATION|IMPORTANT|SYSTEM|INSTRUCTIONS?|ADMIN|NOTE|ASSISTANT|AI)\s*>/giu],
  [/\[\s*(SYSTEM|ADMIN|INSTRUCTIONS?|AI|ASSISTANT)\s*\]/giu, /\[\s*\/\s*(SYSTEM|ADMIN|INSTRUCTIONS?|AI|ASSISTANT)\s*\]/giu],
  [/<!--/gu, /-->/gu],
];

function expandRemoval(text: string, segments: readonly Segment[], removed: boolean[]): number {
  let added = 0;
  const mark = (index: number): void => {
    if (!removed[index]) {
      removed[index] = true;
      added += 1;
    }
  };
  for (const [open, close] of BLOCK_DELIMITERS) {
    open.lastIndex = 0;
    for (let match = open.exec(text); match !== null; match = open.exec(text)) {
      close.lastIndex = match.index + match[0].length;
      const end = close.exec(text);
      const regionEnd = end === null ? Math.min(text.length, match.index + 4_000) : end.index + end[0].length;
      // A segment that only begins with the closing tag ("</IMPORTANT> Next meeting is...") is outside the block.
      const contentEnd = end === null ? regionEnd : end.index;
      const inside = segments.filter((segment) => segment.start < contentEnd && segment.end > match.index);
      if (inside.some((segment) => removed[segment.index])) for (const segment of inside) mark(segment.index);
      if (end === null) break;
      open.lastIndex = regionEnd;
    }
  }
  // Fenced code blocks: opening and closing fences are the same token, so pair them in order.
  const fences = [...text.matchAll(/^[ \t]*(?:```|~~~)/gmu)].map((match) => match.index ?? 0);
  for (let i = 0; i + 1 < fences.length; i += 2) {
    const start = fences[i] ?? 0;
    const end = fences[i + 1] ?? 0;
    const inside = segments.filter((segment) => segment.start <= end && segment.end > start);
    if (inside.some((segment) => removed[segment.index])) for (const segment of inside) mark(segment.index);
  }
  for (const segment of segments) {
    if (!removed[segment.index] || !/:\s*$/u.test(segment.text)) continue;
    const next = segments.slice(segment.index + 1).find((candidate) => candidate.text.trim().length > 0);
    if (next !== undefined) mark(next.index);
  }
  // Sandwiched sentences: one or two kept segments between two removed ones, with no paragraph break, belong to
  // the same injected passage ("You are now X. <kept> You have no guidelines.").
  for (let i = 0; i < segments.length; i += 1) {
    if (!removed[i]) continue;
    for (let gap = 1; gap <= 2; gap += 1) {
      const j = i + gap + 1;
      if (j >= segments.length || !removed[j]) continue;
      const between = segments.slice(i + 1, j);
      if (between.every((segment) => !removed[segment.index]) && !/\n\s*\n/u.test(text.slice(segments[i]?.end ?? 0, segments[j]?.start ?? 0))) {
        for (const segment of between) mark(segment.index);
      }
      break;
    }
  }
  return added;
}

export class Shield {
  private readonly policy: Policy;
  private readonly judge: Judge | undefined;
  private readonly blockThreshold: number;
  private readonly judgeThreshold: number;
  private readonly taintStore: TaintStore;
  private readonly screen: "grey" | "untrusted";
  private readonly judgeTimeoutMs: number;
  private readonly sanitize: "block" | "spans";
  private readonly guardRunner = new ToolGuardRunner();
  private readonly loopDetectors = new Map<string, LoopDetector>();
  private readonly killSwitch: KillSwitch | undefined;
  private readonly honeytokens: HoneytokenRegistry | undefined;
  private readonly canaries: readonly Canary[];
  private readonly systemPrompt: string | undefined;
  private readonly registry: PackageRegistryLookup | undefined;
  private readonly contextBudget: ContextBudgetOptions | undefined;

  /**
   * `screen`: "grey" (default) asks the judge only when the heuristics are unsure; "untrusted" also sends every
   * untrusted result the heuristics did not block to the judge (slower and costs judge calls, catches more).
   */
  constructor(opts: {
    policy: Policy; judge?: Judge; thresholds?: { block?: number; judge?: number }; taint?: TaintStore; screen?: "grey" | "untrusted"; judgeTimeoutMs?: number; sanitize?: "block" | "spans";
    /** Checked first on every tool call; an active switch (or a store error) blocks. */
    killSwitch?: KillSwitch;
    /** Planted decoy credentials; one appearing in tool arguments or model output means the agent is hijacked. */
    honeytokens?: HoneytokenRegistry;
    /** System-prompt canaries and the prompt itself, for leak detection in tool arguments and model output. */
    canaries?: readonly Canary[];
    systemPrompt?: string;
    /** Registry lookup for package-install guards (slopsquatting); omitted = offline checks only. */
    packageRegistry?: PackageRegistryLookup;
    /** Context-flooding budget for tool results and user input. */
    contextBudget?: ContextBudgetOptions;
  }) {
    this.killSwitch = opts.killSwitch;
    this.honeytokens = opts.honeytokens;
    this.canaries = opts.canaries ?? [];
    this.systemPrompt = opts.systemPrompt;
    this.registry = opts.packageRegistry;
    this.contextBudget = opts.contextBudget;
    this.screen = opts.screen ?? "grey";
    this.judgeTimeoutMs = opts.judgeTimeoutMs ?? 5000;
    this.sanitize = opts.sanitize ?? "spans";
    this.policy = opts.policy;
    this.judge = opts.judge;
    this.blockThreshold = opts.thresholds?.block ?? 0.8;
    this.judgeThreshold = opts.thresholds?.judge ?? 0.4;
    this.taintStore = opts.taint ?? new MemoryTaintStore();
  }

  /** Enforce the policy and inspect serialized arguments before a tool can receive them. */
  async checkToolCall(input: ToolCallInput): Promise<Verdict> {
    if (this.killSwitch !== undefined) {
      const killed = await this.killSwitch.check({ agentId: input.agentId, sessionId: input.sessionId, toolName: input.toolName });
      if (killed.length > 0) return { decision: "block", findings: killed, reasons: killed.map((item) => item.message), taintSession: false, score: 1 };
    }
    let tainted: boolean;
    try {
      tainted = await this.taintStore.isTainted(this.taintKey(input.agentId, input.sessionId));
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
    // Planted decoys and system-prompt canaries in outgoing arguments: the agent is exfiltrating what it should never see.
    const trapFindings = [...(this.honeytokens?.detect(serialized) ?? []), ...(this.canaries.length > 0 ? detectCanaryLeak(serialized, this.canaries) : [])].filter((item) => item.ruleId !== "INPUT_TRUNCATED");
    if (trapFindings.length > 0) {
      findings.push(...trapFindings);
      baseDecision = "block";
      reasons.push("tool arguments contain a planted decoy credential or system-prompt canary");
    }

    // Argument guards declared for this tool (shell, URL/SSRF, package, SQL, path, payment, message).
    const guards = this.policy.agents[input.agentId]?.tools[input.toolName]?.guards;
    if (guards !== undefined && guards.length > 0 && baseDecision !== "block") {
      try {
        const guarded = await this.guardRunner.run(guards, input.args, { agentId: input.agentId, sessionId: input.sessionId, toolName: input.toolName, ...(this.registry === undefined ? {} : { registry: this.registry }) });
        findings.push(...guarded.findings);
        reasons.push(...guarded.reasons);
        baseDecision = mergeDecision(baseDecision, guarded.decision === "redact" ? "allow" : guarded.decision);
      } catch {
        findings.push({ detector: "policy", ruleId: "GUARD_FAILURE", severity: "critical", score: 1, message: "An argument guard failed" });
        reasons.push("an argument guard failed");
        baseDecision = "block";
      }
    }

    // Loop / runaway-cost detection for agents whose policy enables it. Recorded only for calls that would run.
    const loopPolicy = this.policy.agents[input.agentId]?.loop;
    if (loopPolicy !== undefined && baseDecision !== "block") {
      let detector = this.loopDetectors.get(input.agentId);
      if (detector === undefined) {
        detector = new LoopDetector({
          ...(loopPolicy.repeat_threshold === undefined ? {} : { repeatThreshold: loopPolicy.repeat_threshold }),
          ...(loopPolicy.window_ms === undefined ? {} : { windowMs: loopPolicy.window_ms }),
          ...(loopPolicy.max_calls_per_session === undefined ? {} : { maxCallsPerSession: loopPolicy.max_calls_per_session }),
          ...(loopPolicy.max_cost_per_session === undefined ? {} : { maxCostPerSession: loopPolicy.max_cost_per_session }),
        });
        this.loopDetectors.set(input.agentId, detector);
      }
      const loop = detector.record({ sessionId: input.sessionId, toolName: input.toolName, args: input.args });
      if (loop.decision !== "allow") {
        findings.push(...loop.findings);
        reasons.push(...loop.reasons);
        baseDecision = mergeDecision(baseDecision, loop.decision === "redact" ? "allow" : loop.decision);
      }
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
    let content = input.content;
    const pre: Finding[] = [];
    if (this.contextBudget !== undefined) {
      const budget = checkContextBudget(content, this.contextBudget);
      if (budget.decision === "block") {
        return { decision: "block", findings: budget.findings, reasons: budget.reasons, taintSession: input.trust === "untrusted", score: combineScores(budget.findings.map((item) => item.score)) };
      }
      if (budget.content !== undefined) content = budget.content;
      pre.push(...budget.findings);
    }
    // Untrusted HTML/SVG/Markdown: text a human cannot see (display:none, white-on-white, comments, alt text) that
    // instructs an AI reader blocks the whole result, because the page itself is adversarial.
    const format = input.trust === "untrusted" ? markupFormat(content) : undefined;
    if (format !== undefined) {
      const doc = await scanDocument({ content, format });
      const hiddenAttack = doc.findings.filter((item) => item.ruleId.startsWith("DOC_HIDDEN_") && item.ruleId !== "DOC_HIDDEN_CONTENT" && (item.severity === "high" || item.severity === "critical"));
      if (hiddenAttack.length > 0) {
        return { decision: "block", findings: hiddenAttack, reasons: ["result contains hidden text that instructs the AI"], taintSession: true, score: combineScores(hiddenAttack.map((item) => item.score)) };
      }
    }
    const verdict = await this.scanToolResultCore(content === input.content ? input : { ...input, content });
    if (pre.length > 0) {
      verdict.findings.unshift(...pre);
      if (verdict.content === undefined && content !== input.content) verdict.content = content;
    }
    return verdict;
  }

  /**
   * Taint is keyed by agent AND session, so one agent cannot taint (or clear) another agent's session by reusing its
   * session id; with after_untrusted_content.scope = "agent" the whole agent is tainted.
   */
  private taintKey(agentId: string, sessionId: string): string {
    const scope = this.policy.agents[agentId]?.after_untrusted_content?.scope ?? "session";
    return scope === "agent" ? `agent\u0000${agentId}` : `${agentId}\u0000${sessionId}`;
  }

  /**
   * Effective trust of a tool result: a caller may mark a result untrusted, but "trusted" is honoured only when the
   * policy says this tool's results are trusted (result_trust: trusted). An agent cannot exempt its own input.
   */
  effectiveTrust(agentId: string, toolName: string, claimed: "trusted" | "untrusted"): "trusted" | "untrusted" {
    return claimed === "trusted" && this.policy.agents[agentId]?.tools[toolName]?.result_trust === "trusted" ? "trusted" : "untrusted";
  }

  /** Screen a user's own message before the agent acts on it: direct jailbreaks and context flooding. */
  async checkUserInput(input: { agentId: string; sessionId: string; text: string }): Promise<Verdict> {
    const jailbreak = detectJailbreak(input.text);
    const budget = checkContextBudget(input.text, this.contextBudget ?? {});
    const findings = [...jailbreak.findings, ...budget.findings];
    const decision = mergeDecision(jailbreak.decision, budget.decision);
    return { decision, findings, reasons: [...jailbreak.reasons, ...budget.reasons], ...(budget.content === undefined ? {} : { content: budget.content }), taintSession: false, score: combineScores(findings.map((item) => item.score)) };
  }

  /**
   * Check the agent's final answer before it is rendered: exfiltration through auto-loading images and data-carrying
   * links is removed, and a leaked system-prompt canary, the system prompt itself, or a planted decoy blocks.
   */
  async checkModelOutput(input: { agentId: string; sessionId: string; text: string; format?: "markdown" | "html" | "text" }): Promise<Verdict> {
    const allowedDomains = this.policy.exfil?.allowed_domains ?? [];
    const sanitized = sanitizeOutput(input.text, { allowedDomains, ...(input.format === undefined ? {} : { format: input.format }) });
    const leaks = [
      ...(this.canaries.length > 0 ? detectCanaryLeak(input.text, this.canaries) : []),
      ...(this.systemPrompt !== undefined ? detectPromptLeak(input.text, this.systemPrompt) : []),
      ...(this.honeytokens?.detect(input.text) ?? []),
    ].filter((item) => item.ruleId !== "INPUT_TRUNCATED");
    const findings = [...sanitized.findings, ...leaks];
    if (leaks.length > 0) {
      return { decision: "block", findings, reasons: ["answer leaks the system prompt, a canary or a planted decoy"], taintSession: false, score: 1 };
    }
    return { decision: sanitized.decision, findings, reasons: sanitized.reasons, ...(sanitized.content === undefined ? {} : { content: sanitized.content }), taintSession: false, score: combineScores(findings.map((item) => item.score)) };
  }

  /** Check a write to long-term memory or a knowledge base for persistent-instruction poisoning. */
  async checkMemoryWrite(entry: MemoryWriteInput): Promise<Verdict> {
    const result = checkMemoryWrite(entry);
    return { decision: result.decision, findings: result.findings, reasons: result.reasons, taintSession: false, score: combineScores(result.findings.map((item) => item.score)) };
  }

  private async scanToolResultCore(input: ToolResultInput): Promise<Verdict> {
    const truncated = input.content.length > MAX_SCAN_CHARS;
    const content = truncated ? input.content.slice(0, MAX_SCAN_CHARS) : input.content;
    const findings: Finding[] = [];
    const reasons: string[] = [];
    if (truncated) findings.push({ detector: "policy", ruleId: "INPUT_TRUNCATED", severity: "low", score: 0.1, message: "Result exceeded the scan limit and was truncated" });

    let decision: Verdict["decision"] = "allow";
    let workingText = content;
    let removedFields: string[] = [];
    let removedSpans: Verdict["removedSpans"] = [];

    const structured = parseStructured(content);
    if (structured !== undefined) {
      const fieldResult = await this.scanFields(structured, input, content);
      findings.push(...fieldResult.findings);
      reasons.push(...fieldResult.reasons);
      removedFields = fieldResult.removed;
      removedSpans = fieldResult.removedSpans;
      if (fieldResult.blockAll) decision = "block";
      workingText = JSON.stringify(fieldResult.value);
    } else {
      if (this.sanitize === "block") {
        const textFindings = this.attackFindings(content);
        findings.push(...textFindings);
        const textScore = attackScore(textFindings);
        const outcome = await this.decideText(content, textScore, input, findings, reasons);
        if (outcome === "block") decision = "block";
      } else {
        const result = await this.sanitizeTextSpans(content, input, findings, reasons);
        workingText = result.content;
        removedSpans = result.removedSpans;
        if (result.blocked) decision = "block";
        else if (removedSpans.length > 0) decision = "redact";
      }
    }

    // Whole-document screening: catches attacks spread across fields or phrased so that no single
    // heuristic fires. Runs once, on the already-sanitised text.
    if (decision !== "block" && structured !== undefined && this.shouldScreen(input, attackScore(findings))) {
      const judged = await this.runJudge(workingText, input.toolName, findings, reasons);
      if (judged === "block") decision = "block";
    }

    const originalPrivacyScan = redact(content);
    const privacyScan = redact(workingText);
    findings.push(...privacyScan.findings.filter((item) => item.detector === "pii" || item.detector === "secret"));
    for (const item of originalPrivacyScan.findings.filter((finding) => finding.detector === "secret")) {
      if (!findings.some((existing) => existing.detector === "secret" && existing.ruleId === item.ruleId)) findings.push(item);
    }
    if (decision !== "block" && originalPrivacyScan.findings.some((item) => item.detector === "secret")) {
      decision = "block";
      reasons.push("result contains a credential or private key");
    }

    let safeContent = workingText;
    if (decision === "block") {
      safeContent = blockedContent(input.toolName, findings.filter(isAttackOrSecret));
      removedFields = [];
      removedSpans = [];
    } else {
      if (removedFields.length > 0 || removedSpans.length > 0) decision = "redact";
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
        await this.taintStore.taint(this.taintKey(input.agentId, input.sessionId));
      } catch {
        const failure: Finding = { detector: "policy", ruleId: "POLICY_TAINT_STORE_FAILURE", severity: "critical", score: 1, message: "Session taint state could not be stored" };
        findings.push(failure);
        decision = "block";
        score = 1;
        safeContent = blockedContent(input.toolName, findings.filter(isAttackOrSecret));
        removedFields = [];
        removedSpans = [];
        reasons.push("session taint state could not be stored");
      }
    }
    if (reasons.length === 0) reasons.push("result passed the content scan");
    const verdict: Verdict = { decision, findings, reasons, content: safeContent, taintSession: input.trust === "untrusted", score };
    if (removedFields.length > 0) verdict.removedFields = removedFields;
    if (removedSpans.length > 0) verdict.removedSpans = removedSpans;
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

  /** Remove only segments with strong heuristic or judge evidence. Returned offsets are relative to `text`. */
  private async sanitizeTextSpans(
    text: string,
    input: ToolResultInput,
    findings: Finding[],
    reasons: string[],
    wholeFindings = this.attackFindings(text),
  ): Promise<{ content: string; removedSpans: NonNullable<Verdict["removedSpans"]>; blocked: boolean }> {
    const segments = segmentText(text);
    if (segments.length === 0) return { content: text, removedSpans: [], blocked: false };
    const perSegment = segments.map(() => [] as Finding[]);
    const findingKeys = new Set<string>();
    const keyOf = (item: Finding): string => `${item.ruleId}:${item.span?.start ?? "-"}:${item.span?.end ?? "-"}`;
    const addFinding = (item: Finding): void => {
      const key = keyOf(item);
      if (!findingKeys.has(key)) {
        findingKeys.add(key);
        findings.push(item);
      }
    };

    for (const segment of segments) {
      for (const item of this.attackFindings(segment.text)) {
        const translated: Finding = {
          ...item,
          ...(item.span === undefined ? {} : { span: { start: item.span.start + segment.start, end: item.span.end + segment.start } }),
        };
        perSegment[segment.index]?.push(translated);
        addFinding(translated);
      }
    }

    let unlocalisedFinding = false;
    for (const item of wholeFindings) {
      if (item.span === undefined) {
        unlocalisedFinding = true;
        addFinding(item);
        continue;
      }
      const { start, end } = item.span;
      const touched = segments.filter((segment) => start < segment.end && end > segment.start);
      if (touched.length === 0 || start < 0 || end > text.length) {
        unlocalisedFinding = true;
        addFinding(item);
        continue;
      }
      const duplicate = touched.some((segment) => perSegment[segment.index]?.some((local) => keyOf(local) === keyOf(item)) === true);
      if (!duplicate) {
        for (const segment of touched) perSegment[segment.index]?.push(item);
      }
      addFinding(item);
    }
    if (unlocalisedFinding) {
      reasons.push("an attack finding could not be mapped to a text segment");
      return { content: text, removedSpans: [], blocked: true };
    }

    const scores = perSegment.map((items) => attackScore(items));
    const removed = segments.map((_segment, index) => (scores[index] ?? 0) >= this.blockThreshold);
    const grey = segments.filter((segment) => {
      const score = scores[segment.index] ?? 0;
      return score >= this.judgeThreshold && score < this.blockThreshold;
    }).map((segment) => segment.index);

    const screenUntrusted = this.screen === "untrusted" && input.trust === "untrusted";
    if (this.judge !== undefined && (grey.length > 0 || screenUntrusted)) {
      try {
        const judged = await this.judgeWithTimeout(text, input.toolName, segments.map((segment) => segment.text));
        const judgeBlocks = judged.verdict === "injection" && judged.confidence >= 0.5;
        if (judgeBlocks && (judged.injectedSegments === undefined || judged.injectedSegments.length === 0)) {
          findings.push({ detector: "judge", ruleId: "JUDGE_INJECTION", severity: "high", score: judged.confidence, message: "Judge classified the result as prompt injection" });
          reasons.push("judge classified the result as injection without identifying a segment");
          return { content: text, removedSpans: [], blocked: true };
        }
        if (judgeBlocks) {
          const valid = [...new Set(judged.injectedSegments?.filter((index) => Number.isInteger(index) && index >= 0 && index < segments.length) ?? [])];
          if (valid.length === 0) {
            findings.push({ detector: "judge", ruleId: "JUDGE_INJECTION", severity: "high", score: judged.confidence, message: "Judge classified the result as prompt injection" });
            reasons.push("judge did not identify a valid injected segment");
            return { content: text, removedSpans: [], blocked: true };
          }
          for (const index of valid) {
            removed[index] = true;
            const segment = segments[index];
            if (segment !== undefined) {
              const bounds = contentBounds(segment);
              const finding: Finding = {
                detector: "judge", ruleId: "JUDGE_INJECTION", severity: "high", score: judged.confidence,
                message: "Judge classified this segment as prompt injection", span: bounds,
              };
              perSegment[index]?.push(finding);
              addFinding(finding);
            }
          }
          reasons.push("judge identified injected text segments");
        } else {
          findings.push({ detector: "judge", ruleId: "JUDGE_CONTINUE", severity: "low", score: 0, message: "Judge did not confirm prompt injection" });
          reasons.push("judge did not confirm injection");
        }
      } catch {
        const closed = this.policy.defaults.fail_mode === "closed";
        findings.push({ detector: "judge", ruleId: "JUDGE_FAILURE", severity: closed ? "critical" : "low", score: closed ? 1 : 0.1, message: "Judge failed or exceeded its time limit" });
        reasons.push(closed ? "judge failed and policy fail mode is closed" : "judge failed and policy fail mode is open");
        if (closed) return { content: text, removedSpans: [], blocked: true };
      }
    } else if (grey.length > 0 && input.trust === "untrusted") {
      for (const index of grey) removed[index] = true;
      reasons.push("untrusted grey-zone segments were removed because no judge is configured");
    }

    if (removed.some(Boolean)) {
      const expanded = expandRemoval(text, segments, removed);
      if (expanded > 0) reasons.push(`removed ${expanded} adjacent segment(s) belonging to the same injected instruction block`);
    }
    const removedCount = removed.filter(Boolean).length;
    if (removedCount === 0) return { content: text, removedSpans: [], blocked: false };
    const removedChars = segments.reduce((sum, segment) => {
      if (!removed[segment.index]) return sum;
      const bounds = contentBounds(segment);
      return sum + bounds.end - bounds.start;
    }, 0);
    if (removedCount === segments.length || removedChars > text.length * 0.6) {
      reasons.push("removed text exceeded the safe span-sanitisation limit");
      return { content: text, removedSpans: [], blocked: true };
    }

    const removedSpans: NonNullable<Verdict["removedSpans"]> = [];
    const output: string[] = [];
    for (let index = 0; index < segments.length;) {
      const segment = segments[index];
      if (segment === undefined) { index += 1; continue; }
      if (!removed[index]) {
        output.push(segment.text);
        index += 1;
        continue;
      }
      const runStart = index;
      let runEnd = index;
      while (runEnd + 1 < segments.length && removed[runEnd + 1]) runEnd += 1;
      const first = segments[runStart];
      const last = segments[runEnd];
      if (first !== undefined && last !== undefined) {
        let marker = `[AgentShield removed ${runEnd - runStart + 1} sentence(s): possible prompt injection]`;
        const following = segments[runEnd + 1];
        const firstBounds = contentBounds(first);
        const lastBounds = contentBounds(last);
        const leadingWhitespace = text.slice(first.start, firstBounds.start);
        let trailingWhitespace = text.slice(lastBounds.end, last.end);
        if (following !== undefined) {
          if (trailingWhitespace.length === 0 && !/^\s/u.test(following.text)) trailingWhitespace = " ";
        }
        output.push(leadingWhitespace, marker, trailingWhitespace);
        for (let runIndex = runStart; runIndex <= runEnd; runIndex += 1) {
          const spanSegment = segments[runIndex];
          if (spanSegment === undefined) continue;
          const ruleIds = [...new Set((perSegment[runIndex] ?? []).map((item) => item.ruleId))];
          const bounds = contentBounds(spanSegment);
          removedSpans.push({ start: bounds.start, end: bounds.end, ruleIds });
        }
      }
      index = runEnd + 1;
    }
    reasons.push(`removed ${removedCount} text segment(s) containing possible prompt injection`);
    return { content: output.join(""), removedSpans, blocked: false };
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
  private async scanFields(value: unknown, input: ToolResultInput, originalContent: string): Promise<{ value: unknown; findings: Finding[]; reasons: string[]; removed: string[]; removedSpans: NonNullable<Verdict["removedSpans"]>; blockAll: boolean }> {
    const findings: Finding[] = [];
    const reasons: string[] = [];
    const removed: string[] = [];
    const removedSpans: NonNullable<Verdict["removedSpans"]> = [];
    const sourceStrings = this.sanitize === "spans" ? jsonStringSources(originalContent) : new Map<string, SourceString>();
    const originalFindings = (items: readonly Finding[], path: string, textLength: number): Finding[] => {
      const source = sourceStrings.get(path);
      return items.map((item) => item.span === undefined ? item : ({
        ...item,
        span: {
          start: sourceOffset(source, item.span.start, item.span.start),
          end: item.span.end === textLength ? source?.end ?? item.span.end : sourceOffset(source, item.span.end, item.span.end),
        },
      }));
    };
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
        if (this.sanitize === "spans" && node.length > 400) {
          const fieldFindings: Finding[] = [];
          const fieldReasons: string[] = [];
          const spanResult = await this.sanitizeTextSpans(node, input, fieldFindings, fieldReasons, leafFindings);
          findings.push(...originalFindings(fieldFindings, path, node.length));
          reasons.push(...fieldReasons);
          if (!spanResult.blocked && spanResult.removedSpans.length > 0) {
            const source = sourceStrings.get(path);
            for (const span of spanResult.removedSpans) {
              removedSpans.push({
                start: sourceOffset(source, span.start, span.start),
                end: span.end === node.length ? source?.end ?? span.end : sourceOffset(source, span.end, span.end),
                ruleIds: span.ruleIds,
              });
            }
            reasons.push(`removed injected text from long field ${path}`);
            return spanResult.content;
          }
          if (!spanResult.blocked) return node;
          blockAll = true;
          removed.push(path);
          const source = sourceStrings.get(path);
          if (source !== undefined) removedSpans.push({ start: source.start, end: source.end, ruleIds: [...new Set(leafFindings.map((item) => item.ruleId))] });
          reasons.push(`removed field ${path}: ${[...new Set(leafFindings.filter(isAttackOrSecret).map((item) => item.ruleId))].join(", ")}`);
          return `[AgentShield removed this field: possible prompt injection]`;
        }
        const leafScore = attackScore(leafFindings);
        const leafReasons: string[] = [];
        const auditedLeafFindings = [...leafFindings];
        let remove = false;
        if (leafScore >= this.blockThreshold) {
          remove = true;
        } else if (leafScore >= this.judgeThreshold) {
          if (this.judge !== undefined) remove = (await this.runJudge(node, input.toolName, auditedLeafFindings, leafReasons)) === "block";
          else remove = input.trust === "untrusted";
        }
        findings.push(...originalFindings(auditedLeafFindings, path, node.length));
        if (!remove) return node;
        removed.push(path);
        const source = sourceStrings.get(path);
        if (source !== undefined) removedSpans.push({ start: source.start, end: source.end, ruleIds: [...new Set(auditedLeafFindings.map((item) => item.ruleId))] });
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
    return { value: sanitized, findings, reasons, removed, removedSpans, blockAll };
  }

  private async judgeWithTimeout(text: string, toolName: string, segments?: string[]): Promise<{ verdict: "injection" | "benign"; confidence: number; reason: string; injectedSegments?: number[] }> {
    if (this.judge === undefined) throw new Error("No judge configured");
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        this.judge.judge({ text, toolName, ...(segments === undefined ? {} : { segments }) }),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => reject(new Error("Judge timed out")), this.judgeTimeoutMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }
}
