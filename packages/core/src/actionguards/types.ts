import type { Finding } from "../types.js";

/** Result returned by a standalone action guard. */
export type GuardResult = { decision: "allow" | "require_approval" | "block"; findings: Finding[]; reasons: string[] };

/** Build a privacy-safe policy finding for an action guard rule. */
export function guardFinding(ruleId: string, message: string, severity: Finding["severity"] = "high"): Finding {
  return { detector: "policy", ruleId, severity, score: severity === "critical" ? 1 : severity === "high" ? 0.85 : 0.6, message };
}
