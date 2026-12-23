import type { Decision, Finding } from "../types.js";

/** Common result returned by standalone data-flow guards. */
export interface GuardResult {
  decision: Decision;
  findings: Finding[];
  reasons: string[];
  content?: string;
}

/** A span in the original content changed by a sanitizer. */
export interface ChangedSpan {
  start: number;
  end: number;
  ruleIds: string[];
}

/** Convert findings into a compact result with a stable decision. */
export function makeResult(findings: Finding[], decision: GuardResult["decision"], content?: string): GuardResult {
  const result: GuardResult = {
    decision,
    findings,
    reasons: findings.map((finding) => finding.message),
  };
  if (content !== undefined) result.content = content;
  return result;
}
