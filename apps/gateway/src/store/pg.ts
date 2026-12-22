import { and, asc, desc, eq, gt, gte, inArray, lt, or, sql } from "drizzle-orm";
import type { GatewayDb } from "../db/client.js";
import { approvals, events } from "../db/schema.js";
import { statsWindowForMs, type ApprovalRow, type ApprovalStatus, type EventRow, type GatewayStore, type NewApproval, type NewEvent, type Stats } from "./types.js";

/** PostgreSQL and PGlite implementation of the gateway storage contract. */
export class PgStore implements GatewayStore {
  constructor(private readonly db: GatewayDb) {}

  async saveEvent(event: NewEvent): Promise<string> {
    const inserted = await this.db.insert(events).values({
      ...(event.id === undefined ? {} : { id: event.id }),
      ...(event.createdAt === undefined ? {} : { createdAt: event.createdAt }),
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
      ...(event.approvalId === undefined ? {} : { approvalId: event.approvalId }),
    }).returning();
    const created = inserted[0];
    if (created === undefined) throw new Error("Event insert did not return an id");
    return created.id;
  }

  async createApproval(approval: NewApproval): Promise<void> {
    await this.db.insert(approvals).values({
      id: approval.id,
      ...(approval.createdAt === undefined ? {} : { createdAt: approval.createdAt }),
      agentId: approval.agentId,
      sessionId: approval.sessionId,
      toolName: approval.toolName,
      argsRedacted: approval.argsRedacted,
      argsHash: approval.argsHash,
      status: approval.status ?? "pending",
      ...(approval.reviewer === undefined ? {} : { reviewer: approval.reviewer }),
      ...(approval.decidedAt === undefined ? {} : { decidedAt: approval.decidedAt }),
      expiresAt: approval.expiresAt,
    });
  }

  async getApproval(id: string): Promise<ApprovalRow | undefined> {
    const rows = await this.db.select().from(approvals).where(eq(approvals.id, id)).limit(1);
    return rows[0];
  }

  async consumeApproval(id: string, now: Date): Promise<boolean> {
    const rows = await this.db.update(approvals).set({ status: "consumed" })
      .where(and(eq(approvals.id, id), eq(approvals.status, "approved"), gt(approvals.expiresAt, now)))
      .returning();
    return rows.length > 0;
  }

  async decideApproval(id: string, status: "approved" | "rejected", reviewer: string, now: Date): Promise<ApprovalRow | undefined> {
    const rows = await this.db.update(approvals).set({ status, reviewer, decidedAt: now })
      .where(and(eq(approvals.id, id), eq(approvals.status, "pending"))).returning();
    return rows[0];
  }

  async expireApproval(id: string): Promise<void> {
    await this.db.update(approvals).set({ status: "expired" })
      .where(and(eq(approvals.id, id), inArray(approvals.status, ["pending", "approved"])));
  }

  async listApprovals(status: ApprovalStatus): Promise<ApprovalRow[]> {
    return this.db.select().from(approvals).where(eq(approvals.status, status))
      .orderBy(desc(approvals.createdAt), desc(approvals.id));
  }

  async listEvents(query: { limit: number; before?: { createdAt: Date; id: string } }): Promise<EventRow[]> {
    const base = this.db.select().from(events).orderBy(desc(events.createdAt), asc(events.id)).limit(query.limit);
    if (query.before === undefined) return base;
    const predicate = or(
      lt(events.createdAt, query.before.createdAt),
      and(eq(events.createdAt, query.before.createdAt), gt(events.id, query.before.id)),
    );
    return base.where(predicate);
  }

  async stats(windowMs: number, now: Date): Promise<Stats> {
    const cutoff = new Date(now.getTime() - windowMs);
    const rows = await this.db.select({ decision: events.decision, ruleIds: events.ruleIds }).from(events).where(gte(events.createdAt, cutoff));
    const counts: Stats["counts"] = { allow: 0, redact: 0, block: 0, require_approval: 0 };
    const ruleCounts = new Map<string, number>();
    for (const row of rows) {
      counts[row.decision] += 1;
      for (const ruleId of row.ruleIds) ruleCounts.set(ruleId, (ruleCounts.get(ruleId) ?? 0) + 1);
    }
    const latencyRows = await this.db.select({
      p50: sql<number | null>`percentile_cont(0.5) within group (order by ${events.latencyMs})`,
      p95: sql<number | null>`percentile_cont(0.95) within group (order by ${events.latencyMs})`,
    }).from(events).where(gte(events.createdAt, cutoff));
    const latency = latencyRows[0];
    const topRuleIds = [...ruleCounts].map(([ruleId, count]) => ({ ruleId, count }))
      .sort((left, right) => right.count - left.count || left.ruleId.localeCompare(right.ruleId)).slice(0, 10);
    return { window: statsWindowForMs(windowMs), counts, topRuleIds, latencyMs: { p50: latency?.p50 ?? null, p95: latency?.p95 ?? null } };
  }
}
