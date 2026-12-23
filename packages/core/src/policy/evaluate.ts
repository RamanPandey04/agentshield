import type { Finding } from "../types.js";
import type { Policy } from "./schema.js";

export interface ToolCallEvaluation {
  decision: "allow" | "block" | "require_approval";
  findings: Finding[];
  reasons: string[];
}

function finding(ruleId: string, message: string): Finding {
  return { detector: "policy", ruleId, severity: "high", score: 1, message };
}

function normalizedPath(value: string): string {
  const slash = value.replaceAll("\\", "/");
  const absolute = slash.startsWith("/");
  const parts: string[] = [];
  for (const part of slash.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      // Keep a leading ".." on relative paths: "../etc/passwd" must stay outside ".", not collapse to "etc/passwd".
      if (parts.length > 0 && parts[parts.length - 1] !== "..") parts.pop();
      else if (!absolute) parts.push("..");
    } else {
      parts.push(part);
    }
  }
  return `${absolute ? "/" : ""}${parts.join("/")}` || (absolute ? "/" : ".");
}

function domainOf(value: string): string | undefined {
  const trimmed = value.trim();
  const at = trimmed.lastIndexOf("@");
  if (at > 0 && at < trimmed.length - 1 && !/[\s/?#]/u.test(trimmed)) {
    return trimmed.slice(at + 1).replace(/\.$/u, "").toLowerCase();
  }
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//iu.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.replace(/\.$/u, "").toLowerCase();
  } catch {
    return undefined;
  }
}

function domainAllowed(value: string, allowed: string[]): boolean {
  const domain = domainOf(value);
  if (domain === undefined) return false;
  return allowed.some((entry) => {
    const candidate = entry.toLowerCase().replace(/^\.+|\.+$/gu, "");
    return domain === candidate || domain.endsWith(`.${candidate}`);
  });
}

function violates(value: unknown, constraint: NonNullable<NonNullable<Policy["agents"][string]["tools"][string]["args"]>[string]>): string | undefined {
  if (constraint.type === "string" && typeof value !== "string") return "must be a string";
  if (constraint.type === "number" && (typeof value !== "number" || !Number.isFinite(value))) return "must be a finite number";
  if (constraint.type === "boolean" && typeof value !== "boolean") return "must be a boolean";
  if (typeof value === "number") {
    if (constraint.min !== undefined && value < constraint.min) return `must be at least ${constraint.min}`;
    if (constraint.max !== undefined && value > constraint.max) return `must be at most ${constraint.max}`;
  }
  if (typeof value === "string") {
    if (constraint.max_length !== undefined && value.length > constraint.max_length) return `must be at most ${constraint.max_length} characters`;
    if (constraint.pattern !== undefined) {
      try {
        if (!new RegExp(constraint.pattern, "u").test(value)) return "does not match the required pattern";
      } catch {
        return "has an invalid configured pattern";
      }
    }
    if (constraint.domain_allowlist !== undefined && !domainAllowed(value, constraint.domain_allowlist)) return "domain is not allowed";
    if (constraint.path_prefix !== undefined) {
      const actual = normalizedPath(value);
      const prefix = normalizedPath(constraint.path_prefix).replace(/\/$/u, "");
      const escapes = actual === ".." || actual.startsWith("../");
      const inside = prefix === "."
        ? !escapes && !actual.startsWith("/") && !/^[A-Za-z]:/u.test(actual)
        : actual === prefix || actual.startsWith(`${prefix}/`);
      if (!inside) return "path is outside the allowed prefix";
    }
  }
  if (constraint.enum !== undefined && !constraint.enum.some((candidate) => candidate === value)) return "is not an allowed value";
  return undefined;
}

/** Apply the policy checks that precede outbound content scanning. */
export function evaluateToolCall(policy: Policy, input: { agentId: string; toolName: string; args: Record<string, unknown> }, opts: { tainted: boolean }): ToolCallEvaluation {
  const agent = policy.agents[input.agentId];
  const tool = agent?.tools[input.toolName];
  if (agent === undefined || tool === undefined || !tool.allow) {
    return { decision: "block", findings: [finding("POLICY_DENY", "Agent or tool is not allowed by policy")], reasons: ["tool is not allowed by policy"] };
  }

  const findings: Finding[] = [];
  const reasons: string[] = [];
  const constraints = tool.args ?? {};
  for (const key of Object.keys(input.args)) {
    const constraint = constraints[key];
    if (constraint === undefined) {
      if (tool.allow_extra_args !== true) {
        findings.push(finding("POLICY_EXTRA_ARG", `Argument ${key} is not declared`));
        reasons.push(`argument ${key} is not declared`);
      }
      continue;
    }
    const problem = violates(input.args[key], constraint);
    if (problem !== undefined) {
      findings.push(finding("POLICY_ARG_CONSTRAINT", `Argument ${key} ${problem}`));
      reasons.push(`argument ${key} ${problem}`);
    }
  }
  for (const key of Object.keys(constraints)) {
    if (!Object.hasOwn(input.args, key)) {
      findings.push(finding("POLICY_ARG_REQUIRED", `Required argument ${key} is missing`));
      reasons.push(`required argument ${key} is missing`);
    }
  }
  if (findings.length > 0) return { decision: "block", findings, reasons };

  const after = agent.after_untrusted_content;
  if (opts.tainted && after?.tools.includes(input.toolName) === true) {
    if (after.mode === "block") {
      return { decision: "block", findings: [finding("POLICY_TAINTED_SESSION", "Tool is blocked after untrusted content")], reasons: ["session is tainted and this tool is blocked"] };
    }
    return { decision: "require_approval", findings: [finding("POLICY_TAINTED_SESSION", "Tool requires approval after untrusted content")], reasons: ["session is tainted and this tool requires approval"] };
  }
  if (tool.approval === "required") {
    return { decision: "require_approval", findings: [finding("POLICY_APPROVAL_REQUIRED", "Policy requires approval for this tool")], reasons: ["tool requires approval by policy"] };
  }
  return { decision: "allow", findings, reasons: ["tool call is allowed by policy"] };
}
