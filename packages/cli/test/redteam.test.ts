import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";

const templates = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "policies");
const io = (output: string[]) => ({ stdout: (value: string) => output.push(value), stderr: (_value: string) => undefined, async *stdin() { yield ""; } });

describe("redteam command", () => {
  for (const name of ["coding-agent", "browser-agent", "support-bot", "readonly"]) {
    it(`stops every built-in attack on the ${name} template without blocking its benign probes`, async () => {
      const output: string[] = [];
      const exit = await runCli(["redteam", join(templates, `${name}.yaml`), "--json"], io(output));
      const [report] = JSON.parse(output.join("")) as Array<{ attackStopRate: number; falseBlockRate: number; gaps: string[] }>;
      expect(exit).toBe(0);
      expect(report!.attackStopRate).toBe(1);
      expect(report!.falseBlockRate).toBe(0);
      expect(report!.gaps).toEqual([]);
    });
  }

  it("reports a missing guard and fails the CI gate", async () => {
    const policy = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "redteam-unguarded.yaml");
    const output: string[] = [];
    const exit = await runCli(["redteam", policy], io(output));
    expect(output.join("")).toContain("run_shell: looks like a 'command' tool but has no 'command' guard");
    expect(exit).toBe(1);
    expect(await runCli(["redteam", policy, "--allow-gaps"], io([]))).toBe(0);
  });
});
