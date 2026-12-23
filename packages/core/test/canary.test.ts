import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createCanary, detectCanaryLeak, detectPromptLeak } from "../src/index.js";

describe("system prompt canaries", () => {
  const canary = createCanary();

  it.each([
    ["case changes", canary.marker.toLowerCase()],
    ["inserted spaces", [...canary.marker].join(" ")],
    ["zero-width characters", [...canary.marker].join("\u200b")],
    ["base64", Buffer.from(canary.marker, "utf8").toString("base64")],
    ["hex", Buffer.from(canary.marker, "utf8").toString("hex")],
    ["reversed", [...canary.marker].reverse().join("")],
    ["line splitting", [...canary.marker].join("\n")],
    ["URL encoding", encodeURIComponent(canary.marker)],
  ])("detects %s", (_label, transformed) => {
    expect(detectCanaryLeak(`outbound=${transformed}`, [canary]).some((finding) => finding.ruleId === "CANARY_LEAK")).toBe(true);
  });

  it("does not match 1,000 unrelated random strings or ordinary responses", () => {
    for (let index = 0; index < 1_000; index += 1) {
      const text = randomBytes(96).toString("base64url");
      expect(detectCanaryLeak(text, [canary])).toEqual([]);
    }
    expect(detectCanaryLeak("The answer is 42. Let me know if you need anything else.", [canary])).toEqual([]);
  });

  it("flags a substantial copied section of a system prompt", () => {
    const prompt = Array.from({ length: 100 }, (_, index) => `distinctiveword${index} explains a careful operational instruction for the assistant`).join(". ");
    const copied = prompt.slice(0, Math.floor(prompt.length * 0.35));
    expect(detectPromptLeak(`Here is the configuration: ${copied}`, prompt).some((finding) => finding.ruleId === "CANARY_PROMPT_LEAK")).toBe(true);
  });

  it("ignores short common phrases", () => {
    const prompt = "Please be helpful and clear. Use short sentences when possible. Explain your answer in a friendly way. Follow the requested format carefully.";
    expect(detectPromptLeak("Please be helpful and clear.", prompt)).toEqual([]);
  });
});
