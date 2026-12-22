import { and, asc, desc, eq, gt, gte, inArray, lt, or } from "drizzle-orm";
import { drizzle } from "drizzle-orm/d1";
import type { D1Database } from "@cloudflare/workers-types";
import { d1Approvals, d1Events } from "./d1-schema.js";
import { statsWindowForMs, type ApprovalRow, type ApprovalStatus, type EventRow, type GatewayStore, type NewApproval, type NewEvent, type Stats } from "./types.js";

const d1Schema = { events: d1Events, approvals: d1Approvals };
type D1StoreDb = ReturnType<typeof drizzle<typeof d1Schema>>;

function percentile(values: number[], fraction: number): number | null {
  if (values.length === 0) return null;
  const position = (values.length - 1) * fraction;
  const lower = Math.floor(position);
  const upper = Math.ceil(position);
  const lowerValue = values[lower];
  const upperValue = values[upper];
  if (lowerValue === undefined || upperValue === undefined) return null;
  return lowerValue + (upperValue - lowerValue) * (position - lower);
}

/** D1 implementation of the gateway storage contract. */
export class D1Store implements GatewayStore {
  private readonly db: D1StoreDb;

  constructor(private readonly database: D1Database, private readonly now: () => Date = () => new Date()) {
    this.db = drizzle(database, { schema: d1Schema });
  }

  async saveEvent(event: NewEvent): Promise<string> {
    const id = event.id ?? crypto.randomUUID();
    await this.db.insert(d1Events).values({
      id,
      createdAt: event.createdAt ?? this.now(),
      agentId: event.agentId,
      sessionId: event.sessionId,
      kind: event.kind,
      toolName: event.toolName,
      decision: event.decision,
      score: event.score,
      ruleIds: event.ruleIds,
      reasons: event.reasons,
      findings: event.findings,
      latencyMs: event.latencyMs,
      approvalId: event.approvalId ?? null,
    });
    return id;
  }

  async createApproval(approval: NewApproval): Promise<void> {
    await this.db.insert(d1Approvals).values({
      id: approval.id,
      createdAt: approval.createdAt ?? this.now(),
      agentId: approval.agentId,
      sessionId: approval.sessionId,
      toolName: approval.toolName,
      argsRedacted: approval.argsRedacted,
      argsHash: approval.argsHash,
      status: approval.status ?? "pending",
      reviewer: approval.reviewer ?? null,
      decidedAt: approval.decidedAt ?? null,
      expiresAt: approval.expiresAt,
    });
  }

  async getApproval(id: string): Promise<ApprovalRow | undefined> {
    const rows = await this.db.select().from(d1Approvals).where(eq(d1Approvals.id, id)).limit(1);
    return rows[0];
  }

  async consumeApproval(id: string, now: Date): Promise<boolean> {
    const rows = await this.db.update(d1Approvals).set({ status: "consumed" })
      .where(and(eq(d1Approvals.id, id), eq(d1Approvals.status, "approved"), gt(d1Approvals.expiresAt, now)))
      .returning({ id: d1Approvals.id });
    return rows.length > 0;
  }

  async decideApproval(id: string, status: "approved" | "rejected", reviewer: string, now: Date): Promise<ApprovalRow | undefined> {
    const rows = await this.db.update(d1Approvals).set({ status, reviewer, decidedAt: now })
      .where(and(eq(d1Approvals.id, id), eq(d1Approvals.status, "pending"))).returning();
    return rows[0];
  }

  async expireApproval(id: string): Promise<void> {
    await this.db.update(d1Approvals).set({ status: "expired" })
      .where(and(eq(d1Approvals.id, id), inArray(d1Approvals.status, ["pending", "approved"])));
  }

  async listApprovals(status: ApprovalStatus): Promise<ApprovalRow[]> {
    return this.db.select().from(d1Approvals).where(eq(d1Approvals.status, status))
      .orderBy(desc(d1Approvals.createdAt), desc(d1Approvals.id));
  }

  async listEvents(query: { limit: number; before?: { createdAt: Date; id: string } }): Promise<EventRow[]> {
    const base = this.db.select().from(d1Events).orderBy(desc(d1Events.createdAt), asc(d1Events.id)).limit(query.limit);
    if (query.before === undefined) return base;
    const predicate = or(
      lt(d1Events.createdAt, query.before.createdAt),
      and(eq(d1Events.createdAt, query.before.createdAt), gt(d1Events.id, query.before.id)),
    );
    return base.where(predicate);
  }

  async stats(windowMs: number, now: Date): Promise<Stats> {
    const cutoff = new Date(now.getTime() - windowMs);
    const counts: Stats["counts"] = { allow: 0, redact: 0, block: 0, require_approval: 0 };
    const decisionRows = (await this.database.prepare(
      "SELECT decision, COUNT(*) AS count FROM events WHERE created_at >= ? GROUP BY decision",
    ).bind(cutoff.getTime()).all<{ decision: string; count: number }>()).results;
    for (const row of decisionRows) {
      if (row.decision === "allow" || row.decision === "redact" || row.decision === "block" || row.decision === "require_approval") {
        counts[row.decision] = row.count;
      }
    }
    const topRuleIds = (await this.database.prepare(
      "SELECT rule.value AS rule_id, COUNT(*) AS count FROM events, json_each(events.rule_ids) AS rule " +
      "WHERE events.created_at >= ? GROUP BY rule.value ORDER BY count DESC, rule_id ASC LIMIT 10",
    ).bind(cutoff.getTime()).all<{ rule_id: string; count: number }>()).results
      .map((row) => ({ ruleId: row.rule_id, count: row.count }));
    const latencyRows = await this.db.select({ latencyMs: d1Events.latencyMs }).from(d1Events)
      .where(gte(d1Events.createdAt, cutoff)).orderBy(desc(d1Events.createdAt), asc(d1Events.id)).limit(10_000);
    const orderedLatencies = latencyRows.map((row) => row.latencyMs).sort((left, right) => left - right);
    return {
      window: statsWindowForMs(windowMs),
      counts,
      topRuleIds,
      latencyMs: { p50: percentile(orderedLatencies, 0.5), p95: percentile(orderedLatencies, 0.95) },
    };
  }
}
