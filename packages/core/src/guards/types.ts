import type { Finding } from "../types.js";

/** Result returned by a standalone argument guard. */
export interface GuardResult {
  decision: "allow" | "require_approval" | "block";
  findings: Finding[];
  reasons: string[];
}

/** Create a privacy-safe guard finding with a stable rule id. */
export function guardFinding(detector: Finding["detector"], ruleId: string, severity: Finding["severity"], message: string, score = 0.9): Finding {
  return { detector, ruleId, severity, score, message };
}

/** Reduce findings to the strongest guard decision. */
export function guardResult(findings: Finding[]): GuardResult {
  const decision = findings.some((finding) => finding.severity === "critical")
    ? "block"
    : findings.length > 0 ? "require_approval" : "allow";
  return { decision, findings, reasons: findings.map((finding) => finding.message) };
}
