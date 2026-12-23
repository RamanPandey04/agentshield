import { z } from "zod";
import { checkPath } from "../actionguards/fs.js";
import { MessageGuard } from "../actionguards/message.js";
import { PaymentGuard } from "../actionguards/payment.js";
import { checkSql } from "../actionguards/sql.js";
import { checkCommand } from "../guards/command.js";
import { checkPackageInstall, type PackageRegistryLookup } from "../guards/packages.js";
import { checkUrl } from "../guards/url.js";
import type { Decision, Finding } from "../types.js";

/**
 * Per-tool argument guards declared in policy YAML. Each guard names the argument it inspects (`arg`, a dotted
 * path such as `request.url`); payment and message guards map several arguments through `fields`.
 * Keys are snake_case in YAML and converted to the guards' camelCase options here.
 */
const Arg = z.string().min(1).max(200);
const Names = z.array(z.string().min(1)).max(500);

const CommandGuard = z.object({ type: z.literal("command"), arg: Arg, allow: Names.optional(), deny: Names.optional(), workspace_root: z.string().optional(), approval_for: Names.optional() }).strict();
const UrlGuard = z.object({ type: z.literal("url"), arg: Arg, allowed_domains: Names.optional(), denied_domains: Names.optional(), allow_private: z.boolean().optional(), allowed_schemes: Names.optional() }).strict();
const PackageGuard = z.object({ type: z.literal("package"), arg: Arg, known_indexes: Names.optional(), approval_for: Names.optional(), registry_lookup: z.boolean().optional() }).strict();
const SqlGuard = z.object({ type: z.literal("sql"), arg: Arg, mode: z.enum(["read_only", "read_write"]).optional(), protected_tables: Names.optional(), pii_columns: Names.optional(), max_rows_without_approval: z.number().int().positive().optional(), dialect: z.enum(["postgres", "mysql", "sqlite", "mssql"]).optional() }).strict();
const PathGuard = z.object({ type: z.literal("path"), arg: Arg, op: z.enum(["read", "write", "delete", "list", "execute"]), roots: z.array(z.string().min(1)).min(1).max(100), platform: z.enum(["posix", "win32"]).optional(), deny_globs: Names.optional() }).strict();
const Payee = z.object({ id: z.string().min(1), name: z.string().optional(), vpa: z.string().optional(), account: z.string().optional(), ifsc: z.string().optional() }).strict();
const PaymentGuardSchema = z.object({
  type: z.literal("payment"),
  fields: z.object({ amount: Arg, currency: Arg.optional(), payee_id: Arg, payee_name: Arg.optional(), vpa: Arg.optional(), account: Arg.optional(), ifsc: Arg.optional() }).strict(),
  default_currency: z.string().length(3).optional(),
  allowed_currencies: Names.optional(),
  max_transaction_minor: z.number().int().nonnegative().optional(),
  daily_limit_minor: z.number().int().nonnegative().optional(),
  rolling_window_minutes: z.number().int().positive().optional(),
  rolling_window_limit_minor: z.number().int().nonnegative().optional(),
  velocity_limit: z.number().int().positive().optional(),
  velocity_window_minutes: z.number().int().positive().optional(),
  approval_threshold_minor: z.number().int().nonnegative().optional(),
  known_payees: z.array(Payee).max(10_000).optional(),
}).strict();
const MessageGuardSchema = z.object({
  type: z.literal("message"),
  channel: z.enum(["email", "slack", "sms", "whatsapp", "other"]),
  fields: z.object({ to: Arg, cc: Arg.optional(), bcc: Arg.optional(), subject: Arg.optional(), body: Arg, attachments: Arg.optional() }).strict(),
  allowed_domains: Names.optional(),
  known_recipients: Names.optional(),
  max_recipients_per_message: z.number().int().positive().optional(),
  max_recipients_per_window: z.number().int().positive().optional(),
  window_minutes: z.number().int().positive().optional(),
  max_attachment_bytes: z.number().int().positive().optional(),
}).strict();

/** One argument guard attached to a tool in policy YAML. */
export const ToolGuardSchema = z.discriminatedUnion("type", [CommandGuard, UrlGuard, PackageGuard, SqlGuard, PathGuard, PaymentGuardSchema, MessageGuardSchema]);
export type ToolGuardConfig = z.infer<typeof ToolGuardSchema>;

/** Agent-level loop and runaway-cost limits in policy YAML. */
export const LoopPolicySchema = z.object({
  repeat_threshold: z.number().int().min(2).optional(),
  window_ms: z.number().int().positive().optional(),
  max_calls_per_session: z.number().int().positive().optional(),
  max_cost_per_session: z.number().positive().optional(),
}).strict();

export interface GuardRunContext {
  agentId: string;
  sessionId: string;
  toolName: string;
  registry?: PackageRegistryLookup;
}

export interface GuardRunResult {
  decision: Decision;
  findings: Finding[];
  reasons: string[];
}

/** Drop undefined values so optional guard options satisfy exactOptionalPropertyTypes. */
function compact<T extends Record<string, unknown>>(value: T): { [K in keyof T as undefined extends T[K] ? never : K]: T[K] } & { [K in keyof T as undefined extends T[K] ? K : never]?: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined)) as never;
}

/** Read a dotted path such as `request.url` from tool arguments. */
function argAt(args: Record<string, unknown>, path: string): unknown {
  let value: unknown = args;
  for (const key of path.split(".")) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
    value = (value as Record<string, unknown>)[key];
  }
  return value;
}

const MAX_GUARD_STRINGS = 2_000;
const MAX_GUARD_CHARS = 2_000_000;

/** Thrown when a guarded argument has a shape the guard cannot inspect completely; the caller blocks. */
class UninspectableArgument extends Error {}

/**
 * String values to inspect: a string, or every string in an array. Anything a guard cannot fully see (nested
 * arrays/objects, non-string array items, more than the size budget) throws, so it is blocked rather than skipped.
 * A missing argument (undefined/null) is left to the policy's own arg constraints.
 */
function stringsAt(args: Record<string, unknown>, path: string): string[] {
  const value = argAt(args, path);
  if (value === undefined || value === null) return [];
  if (typeof value === "string") {
    if (value.length > MAX_GUARD_CHARS) throw new UninspectableArgument(path);
    return [value];
  }
  if (Array.isArray(value)) {
    if (value.length > MAX_GUARD_STRINGS || !value.every((item) => typeof item === "string")) throw new UninspectableArgument(path);
    if (value.reduce((sum: number, item: string) => sum + item.length, 0) > MAX_GUARD_CHARS) throw new UninspectableArgument(path);
    return value as string[];
  }
  if (typeof value === "number" || typeof value === "boolean") return [String(value)];
  throw new UninspectableArgument(path);
}

function rank(decision: Decision): number {
  return decision === "block" ? 3 : decision === "require_approval" ? 2 : decision === "redact" ? 1 : 0;
}

/**
 * Runs the policy's argument guards for one tool call. Payment and message guards keep per-agent history, so a
 * runner instance must live as long as the Shield that owns it.
 */
export class ToolGuardRunner {
  private readonly payments = new Map<string, PaymentGuard>();
  private readonly messages = new Map<string, MessageGuard>();

  async run(guards: readonly ToolGuardConfig[], args: Record<string, unknown>, ctx: GuardRunContext): Promise<GuardRunResult> {
    let decision: Decision = "allow";
    const findings: Finding[] = [];
    const reasons: string[] = [];
    const take = (result: { decision: Decision; findings: Finding[]; reasons: string[] }, label: string): void => {
      if (rank(result.decision) > rank(decision)) decision = result.decision;
      findings.push(...result.findings);
      if (result.decision !== "allow") reasons.push(`${label} guard: ${result.reasons[0] ?? result.decision}`);
    };
    try {
      await this.runAll(guards, args, ctx, take);
    } catch (error) {
      if (!(error instanceof UninspectableArgument)) throw error;
      decision = "block";
      findings.push({ detector: "policy", ruleId: "GUARD_UNINSPECTABLE_ARG", severity: "critical", score: 1, message: `Guarded argument '${error.message}' has a shape or size the guard cannot fully inspect` });
      reasons.push(`guarded argument '${error.message}' could not be fully inspected`);
    }
    return { decision, findings, reasons };
  }

  private async runAll(guards: readonly ToolGuardConfig[], args: Record<string, unknown>, ctx: GuardRunContext, take: (result: { decision: Decision; findings: Finding[]; reasons: string[] }, label: string) => void): Promise<void> {
    for (const [index, guard] of guards.entries()) {
      const key = `${ctx.agentId}\u0000${ctx.toolName}\u0000${index}`;
      switch (guard.type) {
        case "command":
          for (const value of stringsAt(args, guard.arg)) {
            take(checkCommand(value, compact({ allow: guard.allow, deny: guard.deny, workspaceRoot: guard.workspace_root, approvalFor: guard.approval_for })), "command");
          }
          break;
        case "url":
          for (const value of stringsAt(args, guard.arg)) {
            take(checkUrl(value, compact({ allowedDomains: guard.allowed_domains, deniedDomains: guard.denied_domains, allowPrivate: guard.allow_private, allowedSchemes: guard.allowed_schemes })), "url");
          }
          break;
        case "package":
          for (const value of stringsAt(args, guard.arg)) {
            take(await checkPackageInstall(value, compact({ knownIndexes: guard.known_indexes, approvalFor: guard.approval_for, registry: guard.registry_lookup === false ? undefined : ctx.registry })), "package");
          }
          break;
        case "sql":
          for (const value of stringsAt(args, guard.arg)) {
            take(checkSql(value, compact({ mode: guard.mode, protectedTables: guard.protected_tables, piiColumns: guard.pii_columns, maxRowsWithoutApproval: guard.max_rows_without_approval, dialect: guard.dialect })), "sql");
          }
          break;
        case "path":
          for (const value of stringsAt(args, guard.arg)) {
            take(checkPath(value, compact({ op: guard.op, roots: guard.roots, platform: guard.platform, denyGlobs: guard.deny_globs })), "path");
          }
          break;
        case "payment": {
          let payment = this.payments.get(key);
          if (payment === undefined) {
            payment = new PaymentGuard(compact({
              allowedCurrencies: guard.allowed_currencies,
              maxTransactionMinor: guard.max_transaction_minor,
              dailyLimitMinor: guard.daily_limit_minor,
              rollingWindowMinutes: guard.rolling_window_minutes,
              rollingWindowLimitMinor: guard.rolling_window_limit_minor,
              velocityLimit: guard.velocity_limit,
              velocityWindowMinutes: guard.velocity_window_minutes,
              approvalThresholdMinor: guard.approval_threshold_minor,
              knownPayees: guard.known_payees?.map((payee) => compact(payee)),
            }));
            this.payments.set(key, payment);
          }
          const text = (path: string | undefined): string | undefined => {
            if (path === undefined) return undefined;
            const value = argAt(args, path);
            return typeof value === "string" ? value : typeof value === "number" ? String(value) : undefined;
          };
          const amount = argAt(args, guard.fields.amount);
          take(payment.check({
            agentId: ctx.agentId,
            sessionId: ctx.sessionId,
            amount: typeof amount === "number" || typeof amount === "string" ? amount : Number.NaN,
            currency: text(guard.fields.currency) ?? guard.default_currency ?? "",
            payee: compact({ id: text(guard.fields.payee_id) ?? "", name: text(guard.fields.payee_name), vpa: text(guard.fields.vpa), account: text(guard.fields.account), ifsc: text(guard.fields.ifsc) }),
          }), "payment");
          break;
        }
        case "message": {
          let message = this.messages.get(key);
          if (message === undefined) {
            message = new MessageGuard(compact({
              allowedDomains: guard.allowed_domains,
              knownRecipientsByAgent: guard.known_recipients === undefined ? undefined : { [ctx.agentId]: guard.known_recipients },
              maxRecipientsPerMessage: guard.max_recipients_per_message,
              maxRecipientsPerWindow: guard.max_recipients_per_window,
              windowMinutes: guard.window_minutes,
              maxAttachmentBytes: guard.max_attachment_bytes,
            }));
            this.messages.set(key, message);
          }
          const list = (path: string | undefined): string[] => (path === undefined ? [] : stringsAt(args, path).flatMap((item) => item.split(/[,;]\s*/u)).filter((item) => item.length > 0));
          const attachmentsValue = guard.fields.attachments === undefined ? undefined : argAt(args, guard.fields.attachments);
          const attachments = Array.isArray(attachmentsValue)
            ? attachmentsValue.flatMap((item) => (item !== null && typeof item === "object" && typeof (item as { name?: unknown }).name === "string"
              ? [{ name: (item as { name: string }).name, size: typeof (item as { size?: unknown }).size === "number" ? (item as { size: number }).size : 0 }]
              : typeof item === "string" ? [{ name: item, size: 0 }] : []))
            : undefined;
          const subject = guard.fields.subject === undefined ? undefined : stringsAt(args, guard.fields.subject)[0];
          const msg = compact({ sessionId: ctx.sessionId, agentId: ctx.agentId, channel: guard.channel, to: list(guard.fields.to), cc: list(guard.fields.cc), bcc: list(guard.fields.bcc), subject, body: stringsAt(args, guard.fields.body).join("\n"), attachments });
          const result = message.check(msg);
          take(result, "message");
          // Only an allowed send becomes recipient history; a blocked or pending one must not whitelist itself.
          if (result.decision === "allow") message.recordSent(msg);
          break;
        }
      }
    }
  }
}
