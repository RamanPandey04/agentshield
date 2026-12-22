import { describe, expect, it } from "vitest";
import { judgeFromEnv } from "../src/config.js";

describe("judgeFromEnv", () => {
  it("returns undefined for none without a key", () => {
    expect(judgeFromEnv({ AGENTSHIELD_JUDGE: "none" })).toBeUndefined();
    expect(judgeFromEnv({})).toBeUndefined();
  });

  it("creates the LLM mode", () => {
    expect(judgeFromEnv({ AGENTSHIELD_JUDGE: "llm", JUDGE_API_KEY: "key" })).toBeDefined();
  });

  it("creates the Prompt Guard mode", () => {
    expect(judgeFromEnv({ AGENTSHIELD_JUDGE: "prompt-guard", GROQ_API_KEY: "key" })).toBeDefined();
  });

  it("creates the cascade mode", () => {
    expect(judgeFromEnv({ AGENTSHIELD_JUDGE: "cascade", JUDGE_API_KEY: "key" })).toBeDefined();
  });

  it("creates local mode without an API key and requires the local model path", () => {
    expect(judgeFromEnv({ AGENTSHIELD_JUDGE: "local", LOCAL_MODEL_PATH: "./model" })).toBeDefined();
    expect(() => judgeFromEnv({ AGENTSHIELD_JUDGE: "local" })).toThrow("LOCAL_MODEL_PATH");
  });

  it("creates local-cascade with the local model as fast judge", () => {
    expect(judgeFromEnv({ AGENTSHIELD_JUDGE: "local-cascade", LOCAL_MODEL_PATH: "./model", JUDGE_API_KEY: "key" })).toBeDefined();
    expect(() => judgeFromEnv({ AGENTSHIELD_JUDGE: "local-cascade", LOCAL_MODEL_PATH: "./model" })).toThrow("JUDGE_API_KEY");
  });

  it("uses provider and model overrides", () => {
    const judge = judgeFromEnv({
      AGENTSHIELD_JUDGE: "llm", JUDGE_API_KEY: "key", JUDGE_BASE_URL: "https://custom.invalid/v1", JUDGE_MODEL: "custom-model",
    });
    expect(judge).toBeDefined();
  });

  it("names the missing key variable without echoing supplied values", () => {
    const exposedCandidate = "never-print-this-key-value";
    let message = "";
    try {
      judgeFromEnv({ AGENTSHIELD_JUDGE: "llm", JUDGE_API_KEY: "", GROQ_API_KEY: exposedCandidate });
    } catch (error) {
      message = error instanceof Error ? error.message : String(error);
    }
    expect(message).toContain("JUDGE_API_KEY");
    expect(message).not.toContain(exposedCandidate);
  });

  it("rejects an unknown mode with the variable named", () => {
    expect(() => judgeFromEnv({ AGENTSHIELD_JUDGE: "unknown" })).toThrow("AGENTSHIELD_JUDGE");
  });
});
