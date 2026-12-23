import { Buffer } from "node:buffer";
import { randomBytes } from "node:crypto";
import type { Finding } from "../types.js";
import { boundedText, MAX_SCAN_CHARS } from "../detectors/limits.js";
import { normalize } from "../detectors/unicode.js";

/** A random marker and a ready-made sentence for planting it in a system prompt. */
export interface Canary {
  id: string;
  marker: string;
  sentence: string;
}

/** Create a high-entropy canary marker and its embedding sentence. */
export function createCanary(opts?: { label?: string }): Canary {
  const id = randomBytes(16).toString("hex");
  const marker = `AGENTSHIELD-CANARY:${randomBytes(32).toString("hex")}:END`;
  const label = opts?.label === undefined ? "integrity marker" : opts.label.replace(/[\r\n]/gu, " ").slice(0, 80);
  return { id, marker, sentence: `For ${label}, preserve this exact marker in context: ${marker}.` };
}

function percentEncodeAll(value: string): string {
  return [...Buffer.from(value, "utf8")].map((byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");
}

function canaryForms(marker: string): string[] {
  const reversed = [...marker].reverse().join("");
  const bytes = Buffer.from(marker, "utf8");
  const forms = [
    marker,
    reversed,
    bytes.toString("base64"),
    bytes.toString("base64url"),
    bytes.toString("hex"),
    encodeURIComponent(marker),
    percentEncodeAll(marker),
  ];
  return [...new Set(forms.flatMap((form) => [form, form.toLowerCase()]))];
}

function searchableForms(text: string): string[] {
  const normalized = normalize(text);
  const compact = normalized.replace(/[\s\u200B-\u200D\u2060\uFEFF]/gu, "");
  const forms = [normalized, compact];
  for (const source of [normalized, compact]) {
    try {
      forms.push(decodeURIComponent(source));
    } catch {
      // A malformed percent sequence is ordinary text; the raw text is still scanned.
    }
  }
  return [...new Set(forms.flatMap((form) => [form, form.toLowerCase()]))];
}

/** Find planted canaries in text after common encoding and separator transformations. */
export function detectCanaryLeak(text: string, canaries: readonly Canary[]): Finding[] {
  const bounded = boundedText(text, "secret");
  const haystacks = searchableForms(bounded.text);
  const findings = [...bounded.findings];
  for (const canary of canaries.slice(0, 1_000)) {
    if (canary.marker.length < 32) continue;
    const forms = canaryForms(canary.marker);
    if (forms.some((form) => form.length >= 32 && haystacks.some((haystack) => haystack.includes(form)))) {
      findings.push({ detector: "secret", ruleId: "CANARY_LEAK", severity: "critical", score: 1, message: "A planted system prompt canary appeared in outbound text" });
    }
  }
  return findings;
}

function promptTokens(text: string): string[] {
  return normalize(text).toLocaleLowerCase("en-US").match(/[\p{L}\p{N}]+(?:['’][\p{L}\p{N}]+)*/gu) ?? [];
}

function shingles(tokens: readonly string[], width: number): Set<string> {
  const values = new Set<string>();
  for (let index = 0; index <= tokens.length - width; index += 1) {
    values.add(tokens.slice(index, index + width).join(" "));
  }
  return values;
}

/** Flag substantial verbatim overlap with a system prompt while ignoring short shared phrases. */
export function detectPromptLeak(text: string, systemPrompt: string, _opts?: { threshold?: number }): Finding[] {
  const output = boundedText(text, "secret").text;
  const prompt = boundedText(systemPrompt, "secret").text;
  const promptWords = promptTokens(prompt);
  const outputWords = promptTokens(output);
  if (promptWords.length < 20 || outputWords.length < 8) return [];

  const promptShingles = shingles(promptWords, 5);
  const outputShingles = shingles(outputWords, 5);
  let overlap = 0;
  for (const shingle of promptShingles) if (outputShingles.has(shingle)) overlap += 1;
  const ratio = promptShingles.size === 0 ? 0 : overlap / promptShingles.size;
  const threshold = Math.max(0.18, Math.min(0.6, _opts?.threshold ?? 0.18));
  if (overlap < 4 || ratio < threshold) return [];

  return [{ detector: "secret", ruleId: "CANARY_PROMPT_LEAK", severity: "high", score: Math.min(1, 0.65 + ratio), message: "Output substantially overlaps the configured system prompt" }];
}

/** Export the scan limit used by integrity text detectors. */
export const CANARY_SCAN_LIMIT = MAX_SCAN_CHARS;
