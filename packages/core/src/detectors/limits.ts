import type { Finding } from "../types.js";

export const MAX_SCAN_CHARS = 200_000;

/** Bound detector work and mark the point where unseen input begins. */
export function boundedText(text: string, detector: Finding["detector"]): { text: string; findings: Finding[] } {
  if (text.length <= MAX_SCAN_CHARS) return { text, findings: [] };
  return {
    text: text.slice(0, MAX_SCAN_CHARS),
    findings: [{ detector, ruleId: "INPUT_TRUNCATED", severity: "low", score: 0.1, message: "Input exceeded the scan limit and was truncated" }],
  };
}
