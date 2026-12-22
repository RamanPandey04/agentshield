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
