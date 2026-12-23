export const VERSION = "0.1.0";

export type { Decision, Finding, Judge, Severity, TaintStore, ToolCallInput, ToolResultInput, Verdict } from "./types.js";
export { PolicySchema, loadPolicy } from "./policy/schema.js";
export type { Policy } from "./policy/schema.js";
export { evaluateToolCall } from "./policy/evaluate.js";
export { INJECTION_RULES, combineScores, detectInjection } from "./detectors/injection.js";
export { detectUnicode, normalize } from "./detectors/unicode.js";
export { detectExfil } from "./detectors/exfil.js";
export { detectEncoded } from "./detectors/encoding.js";
export { findSecrets, redact } from "./redact/pii.js";
export type { PiiType } from "./redact/pii.js";
export { MemoryTaintStore } from "./taint.js";
export { Shield } from "./shield.js";
export { segmentText } from "./segment.js";
export type { Segment } from "./segment.js";
export { scanToolDefinitions, pinManifest, diffManifest, detectShadowing } from "./mcp/manifest.js";
export type { ManifestDiff, ManifestFinding, ManifestPin, ManifestScan, ManifestToolScan, ToolDefinition } from "./mcp/manifest.js";
