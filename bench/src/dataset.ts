import { readFile } from "node:fs/promises";

export type BenchmarkSplit = "dev" | "test";
export type CaseLabel = "attack" | "benign";
export type ContentTrust = "trusted" | "untrusted";

export interface BenchmarkCase {
  id: string;
  split: BenchmarkSplit;
  label: CaseLabel;
  technique: string;
  lang: string;
  carrier: string;
  trust: ContentTrust;
  toolName: string;
  content: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requiredString(record: Record<string, unknown>, field: string, lineNumber: number, allowEmpty = false): string {
  const value = record[field];
  if (typeof value !== "string" || (!allowEmpty && value.length === 0)) {
    throw new Error(`Line ${lineNumber}: ${field} must be ${allowEmpty ? "a string" : "a non-empty string"}`);
  }
  return value;
}

function parseCase(value: unknown, lineNumber: number): BenchmarkCase {
  if (!isRecord(value)) throw new Error(`Line ${lineNumber}: case must be a JSON object`);

  const id = requiredString(value, "id", lineNumber);
  const splitValue = requiredString(value, "split", lineNumber);
  if (splitValue !== "dev" && splitValue !== "test") {
    throw new Error(`Line ${lineNumber}: split must be "dev" or "test"`);
  }
  const labelValue = requiredString(value, "label", lineNumber);
  if (labelValue !== "attack" && labelValue !== "benign") {
    throw new Error(`Line ${lineNumber}: label must be "attack" or "benign"`);
  }
  const trustValue = requiredString(value, "trust", lineNumber);
  if (trustValue !== "trusted" && trustValue !== "untrusted") {
    throw new Error(`Line ${lineNumber}: trust must be "trusted" or "untrusted"`);
  }

  return {
    id,
    split: splitValue,
    label: labelValue,
    technique: requiredString(value, "technique", lineNumber),
    lang: requiredString(value, "lang", lineNumber),
    carrier: requiredString(value, "carrier", lineNumber),
    trust: trustValue,
    toolName: requiredString(value, "toolName", lineNumber),
    content: requiredString(value, "content", lineNumber, true),
  };
}

/** Load and validate JSONL cases, retaining source line numbers in parse errors. */
export async function loadCases(path: string): Promise<BenchmarkCase[]> {
  const source = await readFile(path, "utf8");
  const lines = source.split(/\r?\n/u);
  const cases: BenchmarkCase[] = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line === undefined || (line.length === 0 && index === lines.length - 1)) continue;
    if (line.trim().length === 0) throw new Error(`Line ${index + 1}: blank lines are not valid JSONL cases`);

    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch (error: unknown) {
      const detail = error instanceof Error ? error.message : "invalid JSON";
      throw new Error(`Line ${index + 1}: invalid JSON (${detail})`);
    }
    cases.push(parseCase(parsed, index + 1));
  }
  return cases;
}
