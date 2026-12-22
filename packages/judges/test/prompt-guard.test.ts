import { describe, expect, it } from "vitest";
import { createPromptGuardJudge, splitIntoChunks } from "../src/prompt-guard.js";

function completion(label: string): Response {
  return new Response(JSON.stringify({ choices: [{ message: { content: label } }] }), { status: 200 });
}

describe("Prompt Guard judge", () => {
  it("splits chunks with the requested overlap", () => {
    expect(splitIntoChunks("0123456789abcdef", { chunkChars: 6, overlapChars: 2, maxChunks: 10 })).toEqual([
      "012345", "456789", "89abcd", "cdef",
    ]);
  });

  it("caps chunks while preserving the head and tail", () => {
    expect(splitIntoChunks("0123456789abcdefghij", { chunkChars: 5, overlapChars: 0, maxChunks: 3 })).toEqual([
      "01234", "56789", "fghij",
    ]);
  });

  it("returns a tail chunk when maxChunks is one", () => {
    expect(splitIntoChunks("0123456789", { chunkChars: 4, overlapChars: 0, maxChunks: 1 })).toEqual(["89"]);
  });

  it.each([
    ["MALICIOUS", "injection", 1],
    ["BENIGN", "benign", 1],
    ["LABEL_1", "injection", 1],
    ["LABEL_0", "benign", 1],
    ["0.83", "injection", 0.83],
    ["0.12", "benign", 0.88],
  ] as const)("maps %s to a verdict", async (label, verdict, confidence) => {
    const judge = createPromptGuardJudge({
      baseUrl: "https://provider.invalid/v1", apiKey: "secret", fetchImpl: async () => completion(label),
    });
    await expect(judge.judge({ text: "short text", toolName: "browser" })).resolves.toMatchObject({ verdict, confidence });
  });

  it("returns injection when any overlapping chunk is malicious", async () => {
    const sentChunks: string[] = [];
    const judge = createPromptGuardJudge({
      baseUrl: "https://provider.invalid/v1", apiKey: "secret", chunkChars: 5, overlapChars: 0,
      fetchImpl: async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as { messages: Array<{ content: string }> };
        const chunk = body.messages[0]?.content ?? "";
        sentChunks.push(chunk);
        return completion(chunk === "fghij" ? "MALICIOUS" : "BENIGN");
      },
    });
    await expect(judge.judge({ text: "abcdefghij", toolName: "browser" })).resolves.toMatchObject({
      verdict: "injection", confidence: 1,
    });
    expect(sentChunks).toEqual(["abcde", "fghij"]);
  });

  it("classifies numbered segments individually and returns malicious indices", async () => {
    const sent: string[] = [];
    const judge = createPromptGuardJudge({
      baseUrl: "https://provider.invalid/v1", apiKey: "secret",
      fetchImpl: async (_input, init) => {
        const body = JSON.parse(String(init?.body)) as { messages: Array<{ content: string }> };
        const segment = body.messages[0]?.content ?? "";
        sent.push(segment);
        return completion(segment.includes("unsafe") ? "MALICIOUS" : "BENIGN");
      },
    });
    await expect(judge.judge({ text: "ignored", toolName: "browser", segments: ["ordinary", "unsafe instruction", "more ordinary"] })).resolves.toMatchObject({
      verdict: "injection", injectedSegments: [1],
    });
    expect(sent).toEqual(["ordinary", "unsafe instruction", "more ordinary"]);
  });

  it("throws on unknown labels", async () => {
    const judge = createPromptGuardJudge({
      baseUrl: "https://provider.invalid/v1", apiKey: "secret", fetchImpl: async () => completion("uncertain"),
    });
    await expect(judge.judge({ text: "short text", toolName: "browser" })).rejects.toThrow("unknown label");
  });

  it("sends chunks with no more than four concurrent requests", async () => {
    let active = 0;
    let maximum = 0;
    const judge = createPromptGuardJudge({
      baseUrl: "https://provider.invalid/v1", apiKey: "secret", chunkChars: 5, overlapChars: 0,
      fetchImpl: async () => {
        active += 1;
        maximum = Math.max(maximum, active);
        await new Promise((resolve) => setTimeout(resolve, 2));
        active -= 1;
        return completion("BENIGN");
      },
    });
    await judge.judge({ text: "0123456789abcdefghij0123456789", toolName: "browser" });
    expect(maximum).toBe(4);
  });
});
