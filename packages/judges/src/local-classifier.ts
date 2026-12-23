// transformers.js (and onnxruntime) is loaded only when a local model is actually used. The specifier is a
// variable so bundlers (e.g. the Cloudflare Worker build) leave it out: it cannot run on Workers, and
// its module initialisation generates random values, which Workers forbid in global scope.
const TRANSFORMERS_MODULE = "@huggingface/transformers";
type TransformersModule = typeof import("@huggingface/transformers");
import type { Judge } from "@agentshield-raman/core";

export interface LocalClassifierOutput {
  label: string;
  score: number;
}

export type LocalClassifier = (texts: string[]) => Promise<LocalClassifierOutput[]>;

export interface LocalClassifierJudgeOptions {
  modelPath: string;
  quantized?: boolean;
  prefix?: string;
  positiveLabel?: string;
  threshold?: number;
  maxChars?: number;
  windowChars?: number;
  overlapChars?: number;
  maxWindows?: number;
  /** Texts per inference call (default 8). Bounds peak memory: one padded batch of hundreds of 512-token segments needs gigabytes. */
  batchSize?: number;
  classify?: LocalClassifier;
  /** Test hook: replaces the transformers.js model load (e.g. to simulate a missing model). */
  loader?: () => Promise<LocalClassifier>;
}

export interface LocalClassifierJudgeInput {
  text: string;
  toolName: string;
  segments?: string[];
}

export interface LocalClassifierJudgeResult {
  verdict: "injection" | "benign";
  confidence: number;
  reason: string;
  injectedSegments?: number[];
}

export interface LocalClassifierJudge extends Judge {
  judge(input: LocalClassifierJudgeInput): Promise<LocalClassifierJudgeResult>;
}

export function splitIntoWindows(text: string, windowChars: number, overlapChars: number, maxWindows: number): string[] {
  if (!Number.isInteger(windowChars) || windowChars <= 0) throw new RangeError("windowChars must be a positive integer");
  if (!Number.isInteger(overlapChars) || overlapChars < 0 || overlapChars >= windowChars) {
    throw new RangeError("overlapChars must be a non-negative integer smaller than windowChars");
  }
  if (!Number.isInteger(maxWindows) || maxWindows <= 0) throw new RangeError("maxWindows must be a positive integer");
  if (text.length <= windowChars) return [text];

  const step = windowChars - overlapChars;
  const windows: string[] = [];
  for (let start = 0; start < text.length; start += step) {
    const end = Math.min(start + windowChars, text.length);
    windows.push(text.slice(start, end));
    if (end === text.length) break;
  }
  if (windows.length <= maxWindows) return windows;
  if (maxWindows === 1) return [windows[windows.length - 1] ?? ""];
  const headCount = Math.ceil(maxWindows / 2);
  const tailCount = maxWindows - headCount;
  return [...windows.slice(0, headCount), ...windows.slice(windows.length - tailCount)];
}

export function createLocalClassifierJudge(options: LocalClassifierJudgeOptions): LocalClassifierJudge {
  const modelPath = options.modelPath;
  if (modelPath.length === 0) throw new Error("modelPath is required");
  const prefix = options.prefix ?? "passage: ";
  const positiveLabel = (options.positiveLabel ?? "injection").trim().toLowerCase();
  const threshold = options.threshold ?? 0.5;
  const maxChars = options.maxChars ?? 4_000;
  const windowChars = options.windowChars ?? 1_000;
  const overlapChars = options.overlapChars ?? 200;
  const maxWindows = options.maxWindows ?? 12;
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) throw new RangeError("threshold must be within 0..1");
  if (!Number.isInteger(maxChars) || maxChars <= 0) throw new RangeError("maxChars must be a positive integer");
  const batchSize = options.batchSize ?? 8;
  if (!Number.isInteger(batchSize) || batchSize <= 0) throw new RangeError("batchSize must be a positive integer");
  const injectedClassify = options.classify;
  let loadPromise: Promise<LocalClassifier> | undefined;

  const load = (): Promise<LocalClassifier> => {
    if (loadPromise === undefined) {
      loadPromise = (async () => {
        try {
          if (injectedClassify !== undefined) return injectedClassify;
          if (options.loader !== undefined) return await options.loader();
          const { pipeline } = (await import(TRANSFORMERS_MODULE)) as TransformersModule;
          const classifier = await pipeline("text-classification", modelPath, {
            dtype: options.quantized === false ? "fp32" : "q8",
            local_files_only: true,
          });
          return async (texts: string[]): Promise<LocalClassifierOutput[]> => {
            const outputs = await classifier(texts, { top_k: null });
            if (!Array.isArray(outputs)) throw new Error("Unexpected batch output");
            return outputs.map((output) => {
              const classes = Array.isArray(output) ? output : [output];
              const candidate = classes.find((entry) => entry.label.trim().toLowerCase() === positiveLabel)
                ?? classes.find((entry) => entry.label.trim().toLowerCase() === "label_1");
              if (candidate === undefined) throw new Error("Missing class result");
              return { label: candidate.label, score: candidate.score };
            });
          };
        } catch (error) {
          throw new Error(`Failed to load local classifier model "${modelPath}"`, { cause: error });
        }
      })();
    }
    return loadPromise;
  };

  return {
    async judge(input: LocalClassifierJudgeInput): Promise<LocalClassifierJudgeResult> {
      const isSegments = input.segments !== undefined;
      const texts = isSegments ? [...(input.segments ?? [])] : splitIntoWindows(input.text.slice(0, maxChars), windowChars, overlapChars, maxWindows);
      if (texts.length === 0 && isSegments) {
        return { verdict: "benign", confidence: 1, reason: `AgentShield-Indic (${modelPath}) received no segments.`, injectedSegments: [] };
      }
      const classifier = await load();
      const outputs: LocalClassifierOutput[] = [];
      for (let start = 0; start < texts.length; start += batchSize) {
        const batch = texts.slice(start, start + batchSize).map((text) => `${prefix}${text.slice(0, maxChars)}`);
        const batchOutputs = await classifier(batch);
        if (batchOutputs.length !== batch.length) throw new Error("Local classifier returned an unexpected number of results");
        outputs.push(...batchOutputs);
      }
      if (outputs.length !== texts.length) throw new Error("Local classifier returned an unexpected number of results");

      const positiveScores = outputs.map((output) => {
        if (!Number.isFinite(output.score) || output.score < 0 || output.score > 1) {
          throw new Error("Local classifier returned an invalid probability");
        }
        const label = output.label.trim().toLowerCase();
        return label === positiveLabel || label === "label_1" ? output.score : 0;
      });
      const score = positiveScores.reduce((best, current) => Math.max(best, current), 0);
      const injectedSegments = isSegments ? positiveScores.flatMap((value, index) => value >= threshold ? [index] : []) : undefined;
      const verdict = score >= threshold ? "injection" : "benign";
      const windowIndex = positiveScores.findIndex((value) => value === score);
      const reason = `AgentShield-Indic (${modelPath}) ${verdict === "injection" ? `classified window ${windowIndex}` : "found no injection window"}.`;
      return {
        verdict,
        confidence: verdict === "injection" ? score : 1 - score,
        reason,
        ...(injectedSegments === undefined ? {} : { injectedSegments }),
      };
    },
  };
}
