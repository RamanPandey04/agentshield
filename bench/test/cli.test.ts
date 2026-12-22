import { describe, expect, it } from "vitest";
import { exitCodeForMetrics, parseCliArgs } from "../src/cli.js";

describe("eval CLI helpers", () => {
  it("skips a standalone separator and still rejects unknown flags", () => {
    expect(parseCliArgs(["--", "--split", "dev"]).split).toBe("dev");
    expect(() => parseCliArgs(["--unknown"])).toThrow("Unknown or incomplete option: --unknown");
  });

  it("parses split, thresholds, output, and CI gates", () => {
    expect(parseCliArgs([
      "--split", "all",
      "--threshold-block", "0.9",
      "--threshold-judge", "0.3",
      "--out", "out/reports",
      "--fail-under-recall", "0.8",
      "--fail-over-fpr", "0.1",
    ])).toEqual({
      split: "all",
      judge: "none",
      screen: "grey",
      delayMs: 0,
      thresholdBlock: 0.9,
      thresholdJudge: 0.3,
      out: "out/reports",
      failUnderRecall: 0.8,
      failOverFpr: 0.1,
    });
  });

  it("returns exit code 1 when a recall floor is missed", () => {
    expect(exitCodeForMetrics([{ recall: 0.69, falsePositiveRate: 0 }], { failUnderRecall: 0.7 })).toBe(1);
    expect(exitCodeForMetrics([{ recall: 0.7, falsePositiveRate: 0 }], { failUnderRecall: 0.7 })).toBe(0);
  });

  it("parses judge, screen, delay and label options and rejects bad values", () => {
    expect(parseCliArgs(["--judge", "cascade", "--screen", "untrusted", "--delay-ms", "2100", "--label", "cascade-screen"])).toMatchObject({
      judge: "cascade", screen: "untrusted", delayMs: 2100, label: "cascade-screen",
    });
    expect(() => parseCliArgs(["--judge", "gpt"])).toThrow();
    expect(() => parseCliArgs(["--screen", "all"])).toThrow();
    expect(() => parseCliArgs(["--label", "../x"])).toThrow();
  });
});

describe("judge disk cache", () => {
  it("calls the judge once per text, never caches failures, and stores no raw text", async () => {
    const { withDiskCache } = await import("../src/judge-cache.js");
    const { mkdtemp, readFile } = await import("node:fs/promises");
    const os = await import("node:os");
    const pathMod = await import("node:path");
    const dir = await mkdtemp(pathMod.join(os.tmpdir(), "as-cache-"));
    const file = pathMod.join(dir, "c.json");
    let calls = 0;
    let fail = true;
    const inner = { judge: async () => { calls += 1; if (fail) { fail = false; throw new Error("rate limited"); } return { verdict: "benign" as const, confidence: 0.9, reason: "ok" }; } };
    const cached = await withDiskCache(inner, file, "ns");
    await expect(cached.judge.judge({ text: "secret-text-123", toolName: "t" })).rejects.toThrow();
    await cached.judge.judge({ text: "secret-text-123", toolName: "t" });
    await cached.judge.judge({ text: "secret-text-123", toolName: "t" });
    await cached.flush();
    expect(calls).toBe(2);
    expect(await readFile(file, "utf8")).not.toContain("secret-text-123");
    const reloaded = await withDiskCache(inner, file, "ns");
    await reloaded.judge.judge({ text: "secret-text-123", toolName: "t" });
    expect(calls).toBe(2);
  });
});
