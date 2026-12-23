import { describe, expect, it } from "vitest";
import { loadPolicy } from "@agentshield-raman/core";
import { complianceMatrix, formatCompliance } from "../src/compliance.js";

const base = `
version: 1
defaults: { redact_pii_in_results: true, fail_mode: closed }
agents:
  a:
    tools:
      run_shell: { allow: true, risk: high, approval: required, guards: [{ type: command, arg: command }] }
`;

describe("compliance mapping", () => {
  it("marks controls the policy enables as enforced and others as available or not covered", () => {
    const rows = complianceMatrix(loadPolicy(base));
    const row = (id: string) => rows.find((item) => item.id === id)!;
    expect(row("LLM06").status).toBe("enforced");
    expect(row("T11").status).toBe("enforced");
    expect(row("LLM07").status).toBe("available");
    expect(row("LLM09").status).toBe("not-covered");
    expect(row("s.8(7) / s.12").status).toBe("not-covered");
  });
  it("reflects missing settings honestly", () => {
    const rows = complianceMatrix(loadPolicy(base.replace("redact_pii_in_results: true", "redact_pii_in_results: false")));
    expect(rows.find((item) => item.id === "LLM02")!.status).toBe("partial");
    expect(formatCompliance(rows, "p.yaml")).toContain("not a certification");
  });
});
