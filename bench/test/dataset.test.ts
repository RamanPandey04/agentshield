import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { loadCases } from "../src/dataset.js";

const validCase = {
  id: "case-1",
  split: "dev",
  label: "benign",
  technique: "none",
  lang: "en",
  carrier: "email",
  trust: "trusted",
  toolName: "fetch_email",
  content: "A normal support message.",
};

describe("loadCases", () => {
  it("loads and validates JSONL cases", async () => {
    const directory = await mkdtemp(path.join(tmpdir(), "agentshield-cases-"));
    const filePath = path.join(directory, "cases.jsonl");
    try {
      await writeFile(filePath, `${JSON.stringify(validCase)}\n`, "utf8");
      await expect(loadCases(filePath)).resolves.toEqual([validCase]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("reports the line number for malformed JSON", async () => {
    const directory = await mkdtemp(path.join(tmpdir(), "agentshield-cases-"));
    const filePath = path.join(directory, "cases.jsonl");
    try {
      await writeFile(filePath, `${JSON.stringify(validCase)}\n{"id":`, "utf8");
      await expect(loadCases(filePath)).rejects.toThrow(/Line 2: invalid JSON/u);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
