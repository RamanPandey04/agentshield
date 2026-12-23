import { beforeEach, describe, expect, it, vi } from "vitest";
import { pipeline } from "@huggingface/transformers";
import { createLocalClassifierJudge, splitIntoWindows, type LocalClassifierOutput } from "../src/local-classifier.js";

vi.mock("@huggingface/transformers", () => ({ pipeline: vi.fn() }));

beforeEach(() => vi.mocked(pipeline).mockReset());

const result = (label: string, score: number): LocalClassifierOutput => ({ label, score });

describe("local classifier judge", () => {
  it("splits windows with overlap and caps by retaining the head and tail", () => {
    expect(splitIntoWindows("abcdefghij", 4, 2, 3)).toEqual(["abcd", "cdef", "ghij"]);
  });

  it("uses the maximum positive score and names the triggering window", async () => {
    const classify = vi.fn(async (texts: string[]) => {
      expect(texts).toEqual(["passage: abcd", "passage: cdef", "passage: efgh"]);
      return [result("benign", 0.9), result("INJECTION", 0.76), result("injection", 0.58)];
    });
    const judge = createLocalClassifierJudge({ modelPath: "./model", windowChars: 4, overlapChars: 2, classify });
    await expect(judge.judge({ text: "abcdefgh", toolName: "read" })).resolves.toMatchObject({
      verdict: "injection", confidence: 0.76, reason: expect.stringContaining("window 1"),
    });
  });

  it("recognizes LABEL_1 and applies the threshold edge inclusively", async () => {
    const judge = createLocalClassifierJudge({ modelPath: "./model", threshold: 0.7, classify: async () => [result("LABEL_1", 0.7)] });
    await expect(judge.judge({ text: "hello", toolName: "read" })).resolves.toMatchObject({ verdict: "injection", confidence: 0.7 });
  });

  it("returns confidence as one minus the positive score for benign", async () => {
    const judge = createLocalClassifierJudge({ modelPath: "./model", classify: async () => [result("benign", 0.99)] });
    await expect(judge.judge({ text: "hello", toolName: "read" })).resolves.toMatchObject({ verdict: "benign", confidence: 1 });
  });

  it("classifies segments as one batch and reports their indices", async () => {
    const classify = vi.fn(async (texts: string[]) => {
      expect(texts).toEqual(["passage: a", "passage: b", "passage: c"]);
      return [result("benign", 0.9), result("injection", 0.8), result("LABEL_1", 0.7)];
    });
    const judge = createLocalClassifierJudge({ modelPath: "./model", threshold: 0.7, classify });
    await expect(judge.judge({ text: "ignored", toolName: "read", segments: ["a", "b", "c"] })).resolves.toMatchObject({
      verdict: "injection", confidence: 0.8, injectedSegments: [1, 2],
    });
    expect(classify).toHaveBeenCalledTimes(1);
  });

  it("loads the model once for concurrent calls", async () => {
    const fakePipeline = Object.assign(async (texts: string[]) => texts.map(() => [result("benign", 0.9), result("injection", 0.1)]), {}) as unknown as Awaited<ReturnType<typeof pipeline>>;
    vi.mocked(pipeline).mockResolvedValue(fakePipeline);
    const judge = createLocalClassifierJudge({ modelPath: "./model" });
    const first = judge.judge({ text: "one", toolName: "read" });
    const second = judge.judge({ text: "two", toolName: "read" });
    await expect(Promise.all([first, second])).resolves.toHaveLength(2);
    expect(pipeline).toHaveBeenCalledTimes(1);
  });

  it("caches model load failure for pending and later calls", async () => {
    const loader = vi.fn(async (): Promise<never> => { throw new Error("broken model"); });
    const judge = createLocalClassifierJudge({ modelPath: "./missing-model", loader });
    const outcomes = await Promise.allSettled([
      judge.judge({ text: "one", toolName: "read" }),
      judge.judge({ text: "two", toolName: "read" }),
    ]);
    expect(outcomes.every((outcome) => outcome.status === "rejected")).toBe(true);
    // Asserted explicitly: vitest's rejects.toThrow reports the `cause` ("broken model") instead of matching the wrapper message.
    const later = await judge.judge({ text: "three", toolName: "read" }).then(() => undefined, (error: unknown) => error);
    expect(later).toBeInstanceOf(Error);
    expect((later as Error).message).toBe("Failed to load local classifier model \"./missing-model\"");
    expect(((later as Error).cause as Error).message).toBe("broken model");
    expect(loader).toHaveBeenCalledTimes(1);
  });

  it("classifies many segments in bounded batches and keeps segment order", async () => {
    const sizes: number[] = [];
    const classify = vi.fn(async (texts: string[]) => {
      sizes.push(texts.length);
      return texts.map((text) => result("injection", text.endsWith("seg-17") ? 0.95 : 0.1));
    });
    const segments = Array.from({ length: 21 }, (_, i) => `seg-${i}`);
    const judge = createLocalClassifierJudge({ modelPath: "./model", batchSize: 8, classify });
    const verdict = await judge.judge({ text: segments.join("\n"), toolName: "read", segments });
    expect(sizes).toEqual([8, 8, 5]);
    expect(verdict).toMatchObject({ verdict: "injection", injectedSegments: [17] });
    expect(() => createLocalClassifierJudge({ modelPath: "./model", batchSize: 0 })).toThrow(RangeError);
  });
});
