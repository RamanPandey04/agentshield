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
      removedChars: 0,
      keptChars: item.content.length,
    };
    const markdown = renderMarkdownReport(createReportData([item], [result], ["dev"]));
    expect(markdown).toContain("| Split | Cases | TP | FN | FP | TN |");
    expect(markdown).toContain("first\\|line\\nsecond");
    expect(markdown).toContain("| missed-1 | override |");
  });

  it("reports weighted benign and attack text kept percentages", () => {
    const benign: BenchmarkCase = {
      id: "benign", split: "dev", label: "benign", technique: "none", lang: "en", carrier: "text", trust: "trusted", toolName: "fetch_text", content: "0123456789",
    };
    const attack: BenchmarkCase = { ...benign, id: "attack", label: "attack", content: "abcdefghij" };
    const results: CaseResult[] = [
      { id: "benign", label: "benign", predicted: "passed", decision: "allow", score: 0, ruleIds: [], latencyMs: 1, removedChars: 2, keptChars: 8 },
      { id: "attack", label: "attack", predicted: "flagged", decision: "redact", score: 0.9, ruleIds: ["INJ_OVERRIDE_EN"], latencyMs: 1, removedChars: 6, keptChars: 4 },
    ];
    const report = createReportData([benign, attack], results, ["dev"]);
    expect(report.reports[0]).toMatchObject({ benignTextKeptPercent: 80, attackTextKeptPercent: 40 });
    expect(renderMarkdownReport(report)).toContain("| dev | 2 | 1 | 0 | 0 | 1 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 80.0 | 40.0 |");
  });
});
