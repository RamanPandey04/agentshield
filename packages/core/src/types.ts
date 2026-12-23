/** A tool or result disposition the gateway can act on. */
export type Decision = "allow" | "redact" | "block" | "require_approval";

/** How strongly a finding should be treated in audit output. */
export type Severity = "low" | "medium" | "high" | "critical";

/** A privacy-safe detector observation; messages never include matched secrets. */
export interface Finding {
  detector:
    | "policy" | "injection" | "unicode" | "exfil" | "encoding" | "pii" | "secret" | "judge"
    // v0.3 agent-threat guards
    | "manifest" | "command" | "url" | "package" | "output" | "memory" | "loop" | "agent_message" | "document";
  ruleId: string;
  severity: Severity;
  score: number;
  message: string;
  span?: { start: number; end: number };
}

/** The complete request passed to a configured tool. */
export interface ToolCallInput {
  agentId: string;
  sessionId: string;
  toolName: string;
  args: Record<string, unknown>;
}

/** The text returned by a tool, including its trust boundary. */
export interface ToolResultInput {
  agentId: string;
  sessionId: string;
  toolName: string;
  content: string;
  trust: "trusted" | "untrusted";
}

/** A decision plus safe content or arguments when the caller needs them. */
export interface Verdict {
  decision: Decision;
  findings: Finding[];
  reasons: string[];
  content?: string;
  args?: Record<string, unknown>;
  taintSession: boolean;
  score: number;
  /**
   * JSON paths of string fields that were removed from a structured result because they carried an attack.
   * Present only when field-level scanning changed the content; the rest of the result stays usable.
   */
  removedFields?: string[];
  /** Original-content spans removed from plain text or long JSON string fields. */
  removedSpans?: Array<{ start: number; end: number; ruleIds: string[] }>;
}

/** Optional second-stage classifier used for medium-confidence result scans. */
export interface Judge {
  judge(input: { text: string; toolName: string; segments?: string[] }): Promise<{ verdict: "injection" | "benign"; confidence: number; reason: string; injectedSegments?: number[] }>;
}

/** Session taint storage; production gateways can replace the in-memory store. */
export interface TaintStore {
  isTainted(sessionId: string): Promise<boolean>;
  taint(sessionId: string): Promise<void>;
}
