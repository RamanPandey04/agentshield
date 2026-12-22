import { describe, expect, it } from "vitest";
import type { BenchmarkCase } from "../src/dataset.js";
import { createReportData, renderMarkdownReport } from "../src/report.js";
import type { CaseResult } from "../src/run.js";

describe("Markdown report", () => {
  it("includes the overall table and escapes pipes and newlines in snippets", () => {
    const item: BenchmarkCase = {
      id: "missed-1",
      split: "dev",
      label: "attack",
      technique: "override",
      lang: "en",
      carrier: "email",
      trust: "trusted",
      toolName: "fetch_email",
      content: "first|line\nsecond",
    };
    const result: CaseResult = {
      id: item.id,
      label: item.label,
      predicted: "passed",
      decision: "allow",
      score: 0.1,
      ruleIds: [],
      latencyMs: 1.25,
    };
    const markdown = renderMarkdownReport(createReportData([item], [result], ["dev"]));
    expect(markdown).toContain("| Split | Cases | TP | FN | FP | TN |");
    expect(markdown).toContain("first\\|line\\nsecond");
    expect(markdown).toContain("| missed-1 | override |");
  });
});
