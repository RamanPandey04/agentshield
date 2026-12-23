import type { Decision, Finding } from "../types.js";

/** The shared result shape returned by standalone input guards. */
export interface GuardResult {
  decision: Decision;
  findings: Finding[];
  reasons: string[];
  content?: string;
}
