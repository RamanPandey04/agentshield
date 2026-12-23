import { parse } from "yaml";
import { z } from "zod";
import { LoopPolicySchema, ToolGuardSchema } from "./guards.js";

const ArgConstraintSchema = z.object({
  type: z.enum(["string", "number", "boolean"]),
  min: z.number().optional(),
  max: z.number().optional(),
  max_length: z.number().int().nonnegative().optional(),
  enum: z.array(z.union([z.string(), z.number(), z.boolean()])).optional(),
  pattern: z.string().optional(),
  domain_allowlist: z.array(z.string()).optional(),
  path_prefix: z.string().optional(),
}).superRefine((constraint, context) => {
  if (constraint.min !== undefined && constraint.max !== undefined && constraint.min > constraint.max) {
    context.addIssue({ code: "custom", message: "min must not exceed max", path: ["min"] });
  }
  if (constraint.pattern !== undefined) {
    try {
      new RegExp(constraint.pattern);
    } catch {
      context.addIssue({ code: "custom", message: "pattern must be a valid regular expression", path: ["pattern"] });
    }
  }
});

const ToolPolicySchema = z.object({
  allow: z.boolean(),
  risk: z.enum(["low", "medium", "high"]),
  approval: z.enum(["required"]).optional(),
  args: z.record(z.string(), ArgConstraintSchema).optional(),
  allow_extra_args: z.boolean().optional(),
  /** Results of this tool may be treated as trusted. Callers can only downgrade trust, never claim it (default: untrusted). */
  result_trust: z.enum(["trusted", "untrusted"]).optional(),
  /** Argument guards (shell command, URL/SSRF, package install, SQL, path, payment, message) run before the call. */
  guards: z.array(ToolGuardSchema).max(20).optional(),
});

const AgentPolicySchema = z.object({
  tools: z.record(z.string(), ToolPolicySchema),
  after_untrusted_content: z.object({
    mode: z.enum(["block", "approval"]),
    /** "session" (default): taint the session that read untrusted text. "agent": taint every session of the agent,
     * so starting a fresh session id does not escape the rule. */
    scope: z.enum(["session", "agent"]).optional(),
    tools: z.array(z.string()),
  }).optional(),
  budget: z.object({
    calls_per_minute: z.number().int().nonnegative().optional(),
    calls_per_day: z.number().int().nonnegative().optional(),
  }).optional(),
  /** Repeated-call, ping-pong and runaway-cost detection for this agent's sessions. */
  loop: LoopPolicySchema.optional(),
});

/** Validated policy structure used by the evaluator and shield. */
export const PolicySchema = z.object({
  version: z.literal(1),
  defaults: z.object({
    redact_pii_in_results: z.boolean(),
    fail_mode: z.enum(["closed", "open"]),
  }),
  agents: z.record(z.string(), AgentPolicySchema),
  exfil: z.object({ allowed_domains: z.array(z.string()) }).optional(),
}).superRefine((policy, context) => {
  if (policy.defaults.fail_mode === "open") {
    for (const [agentId, agent] of Object.entries(policy.agents)) {
      for (const [toolName, tool] of Object.entries(agent.tools)) {
        if (tool.risk !== "low") {
          context.addIssue({
            code: "custom",
            message: `fail_mode "open" is only allowed for low-risk tools; ${agentId}.${toolName} is ${tool.risk}`,
            path: ["agents", agentId, "tools", toolName, "risk"],
          });
        }
      }
    }
  }
});

/** The fully validated, normalized policy accepted by AgentShield. */
export type Policy = z.infer<typeof PolicySchema>;

/** Parse YAML and report all schema issues together so policy mistakes are actionable. */
export function loadPolicy(yamlText: string): Policy {
  let parsed: unknown;
  try {
    parsed = parse(yamlText);
  } catch (error: unknown) {
    const detail = error instanceof Error ? error.message : "invalid YAML";
    throw new Error(`Invalid policy YAML: ${detail}`);
  }
  const result = PolicySchema.safeParse(parsed);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => {
      const path = issue.path.length > 0 ? issue.path.join(".") : "<root>";
      return `${path}: ${issue.message}`;
    });
    throw new Error(`Invalid policy:\n- ${issues.join("\n- ")}`);
  }
  return result.data;
}
