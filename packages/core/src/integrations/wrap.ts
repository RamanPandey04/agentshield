import type { Shield } from "../shield.js";
import type { Verdict } from "../types.js";

/**
 * Wrap any async tool function so each call goes through the Shield in-process: policy and argument guards before,
 * injection/PII scan after. Framework-agnostic: use it as the `execute` of a Vercel AI SDK `tool()`, an OpenAI
 * Agents JS function tool, a LangChain.js tool, or a plain function an agent loop calls.
 *
 *   tool({ description, parameters, execute: guardTool(shield, { agentId: "support", sessionId, toolName: "send_email" }, sendEmail) })
 */
export class AgentShieldBlockedError extends Error {
  constructor(readonly verdict: Verdict, message: string) {
    super(message);
    this.name = "AgentShieldBlockedError";
  }
}

export interface GuardToolOptions {
  agentId: string;
  sessionId: string | (() => string);
  toolName: string;
  /** Results from external sources are untrusted (default); results from your own systems can be trusted. */
  trust?: "trusted" | "untrusted";
  /** Ask a human when the policy requires approval. Without it, approval-required calls are refused. */
  onApproval?: (verdict: Verdict, args: Record<string, unknown>) => Promise<boolean>;
}

function toText(value: unknown): string {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

function restore<R>(original: R, safe: string | undefined): R {
  if (safe === undefined) return original;
  if (typeof original === "string") return safe as R;
  try {
    return JSON.parse(safe) as R;
  } catch {
    return safe as R;
  }
}

/** Return a guarded version of `execute`. */
export function guardTool<A extends Record<string, unknown>, R>(shield: Shield, opts: GuardToolOptions, execute: (args: A) => Promise<R> | R): (args: A) => Promise<R> {
  return async (args: A): Promise<R> => {
    const sessionId = typeof opts.sessionId === "function" ? opts.sessionId() : opts.sessionId;
    const verdict = await shield.checkToolCall({ agentId: opts.agentId, sessionId, toolName: opts.toolName, args });
    if (verdict.decision === "require_approval") {
      const approved = opts.onApproval === undefined ? false : await opts.onApproval(verdict, args).catch(() => false);
      if (!approved) throw new AgentShieldBlockedError(verdict, `AgentShield: ${opts.toolName} needs approval (${verdict.reasons.join("; ")})`);
    } else if (verdict.decision === "block") {
      throw new AgentShieldBlockedError(verdict, `AgentShield blocked ${opts.toolName}: ${verdict.reasons.join("; ")}`);
    }
    const callArgs = (verdict.args as A | undefined) ?? args;
    const result = await execute(callArgs);
    const scanned = await shield.scanToolResult({ agentId: opts.agentId, sessionId, toolName: opts.toolName, content: toText(result), trust: opts.trust ?? "untrusted" });
    if (scanned.decision === "block") throw new AgentShieldBlockedError(scanned, `AgentShield blocked the result of ${opts.toolName}: ${scanned.reasons.join("; ")}`);
    return restore(result, scanned.content);
  };
}
