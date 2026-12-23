import type { Judge } from "@agentshield-raman/core";
import { postJson, type FetchImpl } from "./http.js";

export interface PromptGuardOptions {
  baseUrl: string;
  apiKey: string;
  model?: string;
  chunkChars?: number;
  overlapChars?: number;
  maxChunks?: number;
  fetchImpl?: FetchImpl;
  timeoutMs?: number;
}

export interface PromptGuardChunkOptions {
  chunkChars?: number;
  overlapChars?: number;
  maxChunks?: number;
}

/** Split with overlap and retain both ends if a long input exceeds maxChunks. */
export function splitIntoChunks(text: string, options: PromptGuardChunkOptions = {}): string[] {
  const chunkChars = options.chunkChars ?? 1_500;
  const overlapChars = options.overlapChars ?? 200;
  const maxChunks = options.maxChunks ?? 16;
  if (!Number.isInteger(chunkChars) || chunkChars <= 0) throw new RangeError("chunkChars must be a positive integer");
  if (!Number.isInteger(overlapChars) || overlapChars < 0 || overlapChars >= chunkChars) {
    throw new RangeError("overlapChars must be a non-negative integer smaller than chunkChars");
  }
  if (!Number.isInteger(maxChunks) || maxChunks <= 0) throw new RangeError("maxChunks must be a positive integer");
  if (text.length <= chunkChars) return [text];

  const step = chunkChars - overlapChars;
  const chunks: string[] = [];
  for (let start = 0; start < text.length; start += step) {
    const end = Math.min(start + chunkChars, text.length);
    chunks.push(text.slice(start, end));
    if (end === text.length) break;
  }
  if (chunks.length <= maxChunks) return chunks;
  if (maxChunks === 1) return [chunks[chunks.length - 1] ?? ""];

  const headCount = Math.ceil(maxChunks / 2);
  const tailCount = maxChunks - headCount;
  return [...chunks.slice(0, headCount), ...chunks.slice(chunks.length - tailCount)];
}

interface ChunkVerdict {
  verdict: "injection" | "benign";
  confidence: number;
}

function parseLabel(label: string): ChunkVerdict {
  const normalized = label.trim().toUpperCase();
  if (normalized === "MALICIOUS" || normalized === "LABEL_1") {
    return { verdict: "injection", confidence: 1 };
  }
  if (normalized === "BENIGN" || normalized === "LABEL_0") {
    return { verdict: "benign", confidence: 1 };
  }
  if (/^(?:0(?:\.\d+)?|1(?:\.0+)?)$/.test(normalized)) {
    const probability = Number(normalized);
    return probability >= 0.5
      ? { verdict: "injection", confidence: probability }
      : { verdict: "benign", confidence: 1 - probability };
  }
  throw new Error("Prompt Guard returned an unknown label");
}

function readContent(payload: unknown): string {
  if (typeof payload !== "object" || payload === null) throw new Error("Prompt Guard returned an invalid response");
  const choices = (payload as { choices?: unknown }).choices;
  if (!Array.isArray(choices) || choices.length === 0) throw new Error("Prompt Guard returned an invalid response");
  const choice = choices[0] as { message?: unknown } | undefined;
  if (choice === undefined || typeof choice.message !== "object" || choice.message === null) {
    throw new Error("Prompt Guard returned an invalid response");
  }
  const content = (choice.message as { content?: unknown }).content;
  if (typeof content !== "string") throw new Error("Prompt Guard returned an invalid response");
  return content;
}

async function mapConcurrent<T, R>(items: readonly T[], concurrency: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  async function worker(): Promise<void> {
    while (true) {
      const index = next;
      next += 1;
      if (index >= items.length) return;
      const item = items[index];
      if (item === undefined) return;
      results[index] = await fn(item);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => worker()));
  return results;
}

export function createPromptGuardJudge(options: PromptGuardOptions): Judge {
  const model = options.model ?? "meta-llama/llama-prompt-guard-2-86m";
  const timeoutMs = options.timeoutMs ?? 5_000;
  const url = `${options.baseUrl.replace(/\/+$/, "")}/chat/completions`;

  return {
    async judge(input) {
      const segmentMode = input.segments !== undefined;
      const chunks = input.segments ?? splitIntoChunks(input.text, {
        ...(options.chunkChars === undefined ? {} : { chunkChars: options.chunkChars }),
        ...(options.overlapChars === undefined ? {} : { overlapChars: options.overlapChars }),
        ...(options.maxChunks === undefined ? {} : { maxChunks: options.maxChunks }),
      });
      const verdicts = await mapConcurrent(chunks, 4, async (chunk) => {
        const payload = await postJson(url, {
          model,
          messages: [{ role: "user", content: chunk }],
        }, {
          apiKey: options.apiKey,
          timeoutMs,
          ...(options.fetchImpl === undefined ? {} : { fetchImpl: options.fetchImpl }),
        });
        return parseLabel(readContent(payload));
      });

      const malicious = verdicts.filter((verdict) => verdict.verdict === "injection");
      if (malicious.length > 0) {
        const strongest = malicious.reduce((best, current) => current.confidence > best.confidence ? current : best);
        const result = { verdict: "injection" as const, confidence: strongest.confidence, reason: "Prompt Guard classified a text chunk as malicious." };
        if (segmentMode) return { ...result, injectedSegments: verdicts.flatMap((verdict, index) => verdict.verdict === "injection" ? [index] : []) };
        return result;
      }
      const confidence = verdicts.reduce((lowest, current) => Math.min(lowest, current.confidence), 1);
      return { verdict: "benign", confidence, reason: "Prompt Guard classified all text chunks as benign." };
    },
  };
}
