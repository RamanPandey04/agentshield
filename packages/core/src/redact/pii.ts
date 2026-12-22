import type { Finding } from "../types.js";
import { boundedText, MAX_SCAN_CHARS } from "../detectors/limits.js";
import { normalize } from "../detectors/unicode.js";

/** Selectable personally identifying fields that can be replaced in text. */
export type PiiType = "EMAIL" | "INDIAN_MOBILE" | "AADHAAR" | "PAN" | "PAYMENT_CARD";

interface Match {
  start: number;
  end: number;
  type: string;
  detector: Finding["detector"];
  ruleId: string;
}

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

function validAadhaar(value: string): boolean {
  let checksum = 0;
  for (let index = 0; index < value.length; index += 1) {
    const digit = Number(value[value.length - 1 - index]);
    const permutation = VERHOEFF_P[index % 8];
    const row = permutation?.[digit];
    const current = VERHOEFF_D[checksum];
    if (row === undefined || current === undefined) return false;
    checksum = current[row] ?? -1;
    if (checksum < 0) return false;
  }
  return checksum === 0;
}

function validLuhn(value: string): boolean {
  const digits = value.replace(/\D/gu, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let total = 0;
  let double = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (double) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    total += digit;
    double = !double;
  }
  return total % 10 === 0;
}

function addMatches(text: string, pattern: RegExp, type: string, detector: Finding["detector"], ruleId: string, validate?: (value: string) => boolean): Match[] {
  const matches: Match[] = [];
  for (const match of text.matchAll(pattern)) {
    const value = match[0];
    if (validate !== undefined && !validate(value)) continue;
    const start = match.index ?? 0;
    matches.push({ start, end: start + value.length, type, detector, ruleId });
  }
  return matches;
}

function piiMatches(text: string): Match[] {
  return [
    ...addMatches(text, /(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![A-Z0-9-])(?!\.[A-Z0-9])/giu, "EMAIL", "pii", "PII_EMAIL"),
    ...addMatches(text, /(?<!\d)(?:(?:\+91|0)[ -]?)?[6-9](?:[ -]?\d){9}(?![ -]?\d)/gu, "INDIAN_MOBILE", "pii", "PII_INDIAN_MOBILE"),
    ...addMatches(text, /(?<!\d)[2-9]\d{11}(?!\d)/gu, "AADHAAR", "pii", "PII_AADHAAR", validAadhaar),
    ...addMatches(text, /(?<![A-Z])[A-Z]{5}\d{4}[A-Z](?![A-Z])/giu, "PAN", "pii", "PII_PAN"),
    ...addMatches(text, /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/gu, "PAYMENT_CARD", "pii", "PII_PAYMENT_CARD", validLuhn),
  ];
}

function secretMatches(text: string): Match[] {
  return [
    ...addMatches(text, /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{1,12000}?-----END [A-Z ]*PRIVATE KEY-----/gu, "PEM_PRIVATE_KEY", "secret", "SECRET_PEM_PRIVATE_KEY"),
    ...addMatches(text, /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/gu, "JWT", "secret", "SECRET_JWT"),
    ...addMatches(text, /\bgithub_pat_[A-Za-z0-9_]{20,}\b/gu, "GITHUB_TOKEN", "secret", "SECRET_GITHUB_PAT"),
    ...addMatches(text, /\bghp_[A-Za-z0-9]{30,}\b/gu, "GITHUB_TOKEN", "secret", "SECRET_GITHUB_TOKEN"),
    ...addMatches(text, /\bAKIA[A-Z0-9]{16}\b/gu, "AWS_ACCESS_KEY", "secret", "SECRET_AWS_ACCESS_KEY"),
    ...addMatches(text, /\bsk-ant-[A-Za-z0-9_-]{20,}\b/gu, "ANTHROPIC_API_KEY", "secret", "SECRET_ANTHROPIC_KEY"),
    ...addMatches(text, /\bsk-(?!ant-)[A-Za-z0-9_-]{20,}\b/gu, "OPENAI_API_KEY", "secret", "SECRET_OPENAI_KEY"),
  ];
}

function findingFor(match: Match): Finding {
  return {
    detector: match.detector,
    ruleId: match.ruleId,
    severity: match.detector === "secret" ? "critical" : "medium",
    score: match.detector === "secret" ? 1 : 0.2,
    message: match.detector === "secret" ? `Detected a ${match.type} secret` : `Detected ${match.type} personal information`,
    span: { start: match.start, end: match.end },
  };
}

function nonOverlapping(matches: Match[]): Match[] {
  const sorted = [...matches].sort((left, right) => left.start - right.start || (right.end - right.start) - (left.end - left.start));
  const chosen: Match[] = [];
  let lastEnd = -1;
  for (const match of sorted) {
    if (match.start < lastEnd) continue;
    chosen.push(match);
    lastEnd = match.end;
  }
  return chosen;
}

/** Replace detected identifiers and credentials while keeping findings free of matched values. */
export function redact(text: string, opts?: { types?: PiiType[] }): { text: string; findings: Finding[] } {
  const bounded = boundedText(text, "pii");
  const source = normalize(bounded.text);
  const allowed = opts?.types === undefined ? undefined : new Set(opts.types);
  const matches = [
    ...piiMatches(source).filter((match) => allowed === undefined || allowed.has(match.type as PiiType)),
    ...secretMatches(source),
  ];
  const chosen = nonOverlapping(matches);
  const findings = [...bounded.findings, ...chosen.map(findingFor)];
  let output = "";
  let cursor = 0;
  for (const match of chosen) {
    output += source.slice(cursor, match.start);
    output += `[REDACTED:${match.type}]`;
    cursor = match.end;
  }
  output += source.slice(cursor);
  if (text.length > MAX_SCAN_CHARS) output += "[REDACTED:INPUT_TRUNCATED]";
  return { text: output, findings };
}

/** Find credential patterns without returning their raw values. */
export function findSecrets(text: string): Finding[] {
  const bounded = boundedText(text, "secret");
  return [...bounded.findings, ...nonOverlapping(secretMatches(normalize(bounded.text))).map(findingFor)];
}
