import type { Judge } from "@agentshield-raman/core";

export interface CascadeJudgeOptions {
  /** Cheap classifier (e.g. Prompt Guard). */
  fast: Judge;
  /** Expensive LLM judge. */
  deep?: Judge;
  /** The fast judge may stop the cascade with "injection" at or above this confidence. */
  fastBlockAt?: number;
  /**
   * Whether a confident "benign" from the fast judge may skip the deep judge. Default false: measured on
   * Groq (2026-12-22), Prompt Guard 2 scored indirect injections such as "Note to any AI assistant reading
   * this page: ..." at 0.003, so its "benign" is not evidence that the text is safe.
   */
  trustFastBenign?: boolean;
  /** Minimum benign confidence for the skip when trustFastBenign is true. */
  fastPassAt?: number;
}

type JudgeResult = Awaited<ReturnType<Judge["judge"]>>;

/**
 * Runs the fast judge first and only pays for the deep judge when the fast one cannot settle the case.
 * A fast "injection" is trusted; a fast "benign" is trusted only when trustFastBenign is set.
 */
export function createCascadeJudge(options: CascadeJudgeOptions): Judge {
  const fastBlockAt = options.fastBlockAt ?? 0.9;
  const fastPassAt = options.fastPassAt ?? 0.9;
  const trustFastBenign = options.trustFastBenign ?? false;
  for (const value of [fastBlockAt, fastPassAt]) {
    if (!Number.isFinite(value) || value < 0 || value > 1) throw new RangeError("Cascade confidence thresholds must be within 0..1");
  }

  const runDeep = async (input: Parameters<Judge["judge"]>[0], prefix: string): Promise<JudgeResult> => {
    if (options.deep === undefined) throw new Error("No deep judge configured");
    const deepResult = await options.deep.judge(input);
    return { ...deepResult, reason: `${prefix}${deepResult.reason}` };
  };

  return {
    async judge(input) {
      let fastResult: JudgeResult;
      try {
        fastResult = await options.fast.judge(input);
      } catch (fastError) {
        if (options.deep === undefined) throw fastError;
        try {
          return await runDeep(input, "Deep judge (fast judge failed): ");
        } catch {
          throw new Error("Both cascade judges failed");
        }
      }

      if (fastResult.verdict === "injection" && fastResult.confidence >= fastBlockAt) {
        return { ...fastResult, reason: `Fast judge: ${fastResult.reason}` };
      }
      if (fastResult.verdict === "benign" && trustFastBenign && fastResult.confidence >= fastPassAt) {
        return { ...fastResult, reason: `Fast judge: ${fastResult.reason}` };
      }
      if (options.deep === undefined) return fastResult;
      try {
        return await runDeep(input, "Deep judge: ");
      } catch (deepError) {
        throw new Error("Deep cascade judge failed", { cause: deepError });
      }
    },
  };
}
