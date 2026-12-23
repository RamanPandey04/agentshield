import type { KillSwitchContext, KillSwitchEntry } from "@agentshield-raman/core";
import { and, asc, desc, eq, gt, gte, inArray, lt, ne, or, sql, type SQL } from "drizzle-orm";
import type { GatewayDb } from "../db/client.js";
import { approvals, eventChainHead, events, killSwitches } from "../db/schema.js";
import { eventHashFields, erasedRangesFor, hashEvent, EVENT_CHAIN_GENESIS } from "./event-chain.js";
import { killSwitchId, killSwitchMatches } from "./kill-switch.js";
import { statsWindowForMs, type ApprovalRow, type ApprovalStatus, type ErasureResult, type ErasureSelector, type EventRow, type GatewayStore, type KillSwitchRow, type KillSwitchSelector, type NewApproval, type NewEvent, type Stats } from "./types.js";

/** PostgreSQL and PGlite implementation of the gateway storage contract. */
export class PgStore implements GatewayStore {
  constructor(private readonly db: GatewayDb) {}

  async saveEvent(event: NewEvent): Promise<string> {
    const id = (event.id ?? crypto.randomUUID()).toLowerCase();
    const createdAt = event.createdAt ?? new Date();
    await this.db.transaction(async (tx) => {
      const [head] = await tx.select().from(eventChainHead).where(eq(eventChainHead.id, "events")).for("update");
      if (head === undefined) throw new Error("Event chain head is missing");
      const seq = head.seq + 1;
      const prevHash = head.hash || EVENT_CHAIN_GENESIS;
      const fields = eventHashFields({ ...event, id, createdAt }, seq);
      const hash = await hashEvent(prevHash, fields);
      await tx.insert(events).values({
        id,
        createdAt,
        agentId: event.agentId,
        sessionId: event.sessionId,
        kind: event.kind,
        toolName: event.toolName,
        decision: event.decision,
        score: Math.fround(event.score),
        ruleIds: event.ruleIds,
        reasons: event.reasons,
        findings: event.findings,
        latencyMs: Math.fround(event.latencyMs),
        approvalId: event.approvalId?.toLowerCase() ?? null,
        seq,
        prevHash,
        hash,
        erasure: event.erasure ?? null,
      });
      await tx.update(eventChainHead).set({ seq, hash }).where(eq(eventChainHead.id, "events"));
    });
    return id;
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

  async getChainHead(): Promise<{ seq: number; hash: string }> {
    const [head] = await this.db.select().from(eventChainHead).where(eq(eventChainHead.id, "events"));
    return { seq: head?.seq ?? 0, hash: head?.hash ?? "" };
  }

  async listAuditEvents(): Promise<EventRow[]> {
    return this.db.select().from(events).orderBy(asc(events.seq));
  }

  async listKillSwitches(): Promise<KillSwitchRow[]> {
    const rows = await this.db.select().from(killSwitches).orderBy(asc(killSwitches.id));
    return rows.map((row) => ({
      scope: row.scope,
      ...(row.agentId === null ? {} : { agentId: row.agentId }),
      ...(row.sessionId === null ? {} : { sessionId: row.sessionId }),
      ...(row.toolName === null ? {} : { toolName: row.toolName }),
      reason: row.reason,
      actor: row.actor,
      ...(row.expiresAt === null ? {} : { expiresAt: row.expiresAt.getTime() }),
      id: row.id,
    }));
  }

  async findMatches(context: KillSwitchContext): Promise<readonly KillSwitchEntry[]> {
    return (await this.listKillSwitches()).filter((entry) => killSwitchMatches(entry, context));
  }

  async set(entry: KillSwitchEntry): Promise<void> {
    const id = killSwitchId(entry);
    await this.db.insert(killSwitches).values({
      id,
      scope: entry.scope,
      agentId: entry.agentId ?? null,
      sessionId: entry.sessionId ?? null,
      toolName: entry.toolName ?? null,
      reason: entry.reason,
      actor: entry.actor,
      expiresAt: entry.expiresAt === undefined ? null : new Date(entry.expiresAt),
    }).onConflictDoUpdate({ target: killSwitches.id, set: {
      scope: entry.scope,
      agentId: entry.agentId ?? null,
      sessionId: entry.sessionId ?? null,
      toolName: entry.toolName ?? null,
      reason: entry.reason,
      actor: entry.actor,
      expiresAt: entry.expiresAt === undefined ? null : new Date(entry.expiresAt),
    } });
  }

  async remove(entry: KillSwitchSelector): Promise<boolean> {
    const deleted = await this.db.delete(killSwitches).where(eq(killSwitches.id, killSwitchId(entry))).returning();
    return deleted.length > 0;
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

  async eraseData(selector: ErasureSelector): Promise<ErasureResult> {
    const eventFilters: SQL[] = [ne(events.kind, "erasure")];
    const approvalFilters: SQL[] = [];
    if (selector.agentId !== undefined) {
      eventFilters.push(eq(events.agentId, selector.agentId));
      approvalFilters.push(eq(approvals.agentId, selector.agentId));
    }
    if (selector.sessionIds !== undefined && selector.sessionIds.length > 0) {
      eventFilters.push(inArray(events.sessionId, selector.sessionIds));
      approvalFilters.push(inArray(approvals.sessionId, selector.sessionIds));
    }
    if (selector.before !== undefined) {
      eventFilters.push(lt(events.createdAt, selector.before));
      approvalFilters.push(lt(approvals.createdAt, selector.before));
    }
    if (eventFilters.length === 1 && approvalFilters.length === 0) throw new Error("Erasure selector must include a filter");
    return this.db.transaction(async (tx) => {
      const [head] = await tx.select().from(eventChainHead).where(eq(eventChainHead.id, "events")).for("update");
      if (head === undefined) throw new Error("Event chain head is missing");
      const selectedEvents = await tx.select().from(events).where(and(...eventFilters));
      const selectedApprovals = approvalFilters.length === 0 ? [] : await tx.select().from(approvals).where(and(...approvalFilters));
      const ranges = erasedRangesFor(selectedEvents);
      const metadata = {
        removedEvents: selectedEvents.length,
        removedApprovals: selectedApprovals.length,
        selector: {
          ...(selector.agentId === undefined ? {} : { agentId: selector.agentId }),
          ...(selector.sessionIds === undefined ? {} : { sessionIds: selector.sessionIds }),
          ...(selector.before === undefined ? {} : { before: selector.before.toISOString() }),
        },
        ranges,
      };
      const id = crypto.randomUUID().toLowerCase();
      const createdAt = new Date();
      const marker: NewEvent = {
        id,
        createdAt,
        agentId: selector.agentId ?? "system",
        sessionId: selector.sessionIds?.[0] ?? "*",
        kind: "erasure",
        toolName: "erasure",
        decision: "allow",
        score: 0,
        ruleIds: [],
        reasons: [`Erasure removed ${metadata.removedEvents} events and ${metadata.removedApprovals} approvals`],
        findings: [],
        latencyMs: 0,
        erasure: metadata,
      };
      const seq = head.seq + 1;
      const prevHash = head.hash || EVENT_CHAIN_GENESIS;
      const hash = await hashEvent(prevHash, eventHashFields({ ...marker, id, createdAt } as NewEvent & { id: string; createdAt: Date }, seq));
      await tx.insert(events).values({
        id, createdAt, agentId: marker.agentId, sessionId: marker.sessionId, kind: "erasure", toolName: "erasure",
        decision: "allow", score: 0, ruleIds: [], reasons: marker.reasons, findings: [], latencyMs: 0, approvalId: null,
        seq, prevHash, hash, erasure: metadata,
      });
      await tx.delete(events).where(and(...eventFilters));
      if (approvalFilters.length > 0) await tx.delete(approvals).where(and(...approvalFilters));
      await tx.update(eventChainHead).set({ seq, hash }).where(eq(eventChainHead.id, "events"));
      return { removedEvents: selectedEvents.length, removedApprovals: selectedApprovals.length, erased: ranges };
    });
  }

  async purgeBefore(before: Date): Promise<ErasureResult> {
    return this.eraseData({ before });
  }
}
