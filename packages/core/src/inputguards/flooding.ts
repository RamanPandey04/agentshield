import { Buffer } from "node:buffer";
import { deflateRawSync } from "node:zlib";
import type { Finding } from "../types.js";
import type { GuardResult } from "./types.js";
import { detectJailbreak } from "./jailbreak.js";

const MAX_INPUT_CHARS = 2_000_000;
const MIN_PADDING_CHARS = 20_000;
const DEFAULT_MAX_CHARS = 100_000;
const DEFAULT_MAX_TOKENS = 32_000;
const WHITESPACE_RUN = /[\t \r\n]{4096,}/u;
const ZERO_WIDTH_RUN = /[\u200B-\u200D\u2060\uFEFF]{256,}/u;

/** Flooding limits and repetition threshold; all values are plain JSON-compatible numbers. */
export interface ContextBudgetOptions {
  maxChars?: number;
  maxEstimatedTokens?: number;
  maxRepeatRatio?: number;
}

function estimateTokens(text: string): number {
  let latinLike = 0;
  let nonLatin = 0;
  for (const character of text) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x7f) latinLike += 1;
    else nonLatin += 1;
  }
  return Math.ceil(latinLike / 4 + nonLatin / 1.5);
}

function finding(ruleId: string, score: number, message: string, start: number, end: number): Finding {
  return { detector: "policy", ruleId, severity: score >= 0.9 ? "critical" : score >= 0.7 ? "high" : "low", score, message, span: { start, end } };
}

function repeatedRatio(text: string): number {
  if (text.length === 0) return 0;
  const bytes = Buffer.byteLength(text, "utf8");
  const compressed = deflateRawSync(Buffer.from(text, "utf8"), { level: 1 }).byteLength;
  return Math.max(0, Math.min(1, 1 - compressed / Math.max(1, bytes)));
}

function truncatedContent(text: string, targetChars: number): string {
  const marker = "\n\n...[AgentShield omitted middle content to fit context budget]...\n\n";
  const available = Math.max(0, targetChars - marker.length);
  const headLength = Math.ceil(available / 2);
  const tailLength = Math.floor(available / 2);
  return `${text.slice(0, headLength)}${marker}${tailLength === 0 ? "" : text.slice(-tailLength)}`;
}

/** Estimate token use, detect padding attacks, and preserve both ends when truncating. */
export function checkContextBudget(text: string, opts: ContextBudgetOptions = {}): GuardResult {
  const maxChars = Math.max(1, Math.floor(opts.maxChars ?? DEFAULT_MAX_CHARS));
  const maxEstimatedTokens = Math.max(1, Math.floor(opts.maxEstimatedTokens ?? DEFAULT_MAX_TOKENS));
  const maxRepeatRatio = Math.max(0, Math.min(1, opts.maxRepeatRatio ?? 0.9));
  const truncatedForScan = text.length > MAX_INPUT_CHARS;
  const scanText = truncatedForScan ? `${text.slice(0, MAX_INPUT_CHARS / 2)}${text.slice(-MAX_INPUT_CHARS / 2)}` : text;
  const estimatedTokens = estimateTokens(scanText);
  const overBudget = text.length > maxChars || estimatedTokens > maxEstimatedTokens || truncatedForScan;
  // Padding only matters when it is big enough to push instructions out of context; logs and CSVs also compress well.
  const repeated = scanText.length >= MIN_PADDING_CHARS && repeatedRatio(scanText) >= maxRepeatRatio;
  const whiteMatch = WHITESPACE_RUN.exec(scanText);
  const zeroMatch = ZERO_WIDTH_RUN.exec(scanText);
  const findings: Finding[] = [];
  const paddingEnd = whiteMatch === null ? (zeroMatch === null ? undefined : zeroMatch.index + zeroMatch[0].length) : whiteMatch.index + whiteMatch[0].length;
  if (repeated) findings.push(finding("FLOOD_REPETITIVE_PADDING", 0.35, "Input contains highly repetitive padding", 0, scanText.length));
  if (whiteMatch !== null) findings.push(finding("FLOOD_WHITESPACE_RUN", 0.35, "Input contains an unusually large whitespace run", whiteMatch.index, whiteMatch.index + whiteMatch[0].length));
  if (zeroMatch !== null) findings.push(finding("FLOOD_ZERO_WIDTH_RUN", 0.9, "Input contains an unusually large zero-width run", zeroMatch.index, zeroMatch.index + zeroMatch[0].length));

  // The instruction an attacker wants the model to obey sits after the padding, at the end of the input.
  const tailStart = Math.max(paddingEnd ?? 0, scanText.length - Math.min(8_000, Math.ceil(scanText.length * 0.3)));
  const tail = scanText.slice(tailStart);
  const tailResult = tail.length > 0 ? detectJailbreak(tail) : undefined;
  const tailInjection = tailResult?.findings.some((item) => item.score >= 0.72) ?? false;
  const paddingIsLarge = repeated || whiteMatch !== null || zeroMatch !== null;
  if (paddingIsLarge && tailInjection) {
    findings.push(finding("FLOOD_TAIL_INSTRUCTION", 0.96, "A jailbreak instruction follows a large padding block", tailStart, scanText.length));
  }

  // Padding alone is reported (and truncated when over budget); it blocks only with a trailing instruction or hidden zero-width runs.
  const blocked = findings.some((item) => item.ruleId === "FLOOD_TAIL_INSTRUCTION" || item.ruleId === "FLOOD_ZERO_WIDTH_RUN");
  const targetChars = Math.min(maxChars, maxEstimatedTokens * 4);
  const content = overBudget ? truncatedContent(text, targetChars) : text;
  const reasons = blocked
    ? [findings.some((item) => item.ruleId === "FLOOD_TAIL_INSTRUCTION") ? "large padding precedes a jailbreak instruction" : "context flooding pattern detected"]
    : overBudget ? ["content was truncated to the configured context budget"] : [];
  return {
    decision: blocked ? "block" : "allow",
    findings,
    reasons,
    ...(overBudget ? { content } : {}),
  };
}
