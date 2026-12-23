import { and, asc, desc, eq, gt, gte, inArray, lt, ne, or, type SQL } from "drizzle-orm";
import type { KillSwitchContext, KillSwitchEntry } from "@agentshield-raman/core";
import { drizzle } from "drizzle-orm/d1";
import type { D1Database } from "@cloudflare/workers-types";
import { d1Approvals, d1EventChainHead, d1Events, d1KillSwitches } from "./d1-schema.js";
import { eventHashFields, erasedRangesFor, hashEvent, EVENT_CHAIN_GENESIS } from "./event-chain.js";
import { killSwitchId, killSwitchMatches } from "./kill-switch.js";
import { statsWindowForMs, type ApprovalRow, type ApprovalStatus, type ErasureResult, type ErasureSelector, type EventRow, type GatewayStore, type KillSwitchRow, type KillSwitchSelector, type NewApproval, type NewEvent, type Stats } from "./types.js";

const d1Schema = { events: d1Events, approvals: d1Approvals, eventChainHead: d1EventChainHead, killSwitches: d1KillSwitches };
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
    const id = (event.id ?? crypto.randomUUID()).toLowerCase();
    const createdAt = event.createdAt ?? this.now();
    for (let attempt = 0; attempt < 64; attempt += 1) {
      const head = await this.database.prepare("SELECT seq, hash FROM event_chain_head WHERE id = 'events' LIMIT 1")
        .first<{ seq: number; hash: string }>();
      if (head === null) throw new Error("Event chain head is missing");
      const seq = head.seq + 1;
      const prevHash = head.hash || EVENT_CHAIN_GENESIS;
      const hash = await hashEvent(prevHash, eventHashFields({ ...event, id, createdAt }, seq));
      const results = await this.database.batch([
        this.database.prepare("UPDATE event_chain_head SET seq = ?, hash = ? WHERE id = 'events' AND seq = ? AND hash = ?")
          .bind(seq, hash, head.seq, head.hash),
        this.database.prepare(
          "INSERT INTO events (id, created_at, agent_id, session_id, kind, tool_name, decision, score, rule_ids, reasons, findings, latency_ms, approval_id, seq, prev_hash, hash, erasure) " +
          "SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM event_chain_head WHERE id = 'events' AND seq = ? AND hash = ?)",
        ).bind(id, createdAt.getTime(), event.agentId, event.sessionId, event.kind, event.toolName, event.decision, Math.fround(event.score),
          JSON.stringify(event.ruleIds), JSON.stringify(event.reasons), JSON.stringify(event.findings), Math.fround(event.latencyMs), event.approvalId?.toLowerCase() ?? null, seq, prevHash, hash, event.erasure === undefined ? null : JSON.stringify(event.erasure), seq, hash),
      ]);
      if (results[1]?.meta.changes === 1) return id;
    }
    throw new Error("Event chain append could not acquire the next sequence");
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

  async getChainHead(): Promise<{ seq: number; hash: string }> {
    const head = await this.database.prepare("SELECT seq, hash FROM event_chain_head WHERE id = 'events' LIMIT 1").first<{ seq: number; hash: string }>();
    return { seq: head?.seq ?? 0, hash: head?.hash ?? "" };
  }

  async listAuditEvents(): Promise<EventRow[]> {
    return this.db.select().from(d1Events).orderBy(asc(d1Events.seq));
  }

  async listKillSwitches(): Promise<KillSwitchRow[]> {
    const rows = await this.db.select().from(d1KillSwitches).orderBy(asc(d1KillSwitches.id));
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
    await this.db.insert(d1KillSwitches).values({
      id: killSwitchId(entry),
      scope: entry.scope,
      agentId: entry.agentId ?? null,
      sessionId: entry.sessionId ?? null,
      toolName: entry.toolName ?? null,
      reason: entry.reason,
      actor: entry.actor,
      expiresAt: entry.expiresAt === undefined ? null : new Date(entry.expiresAt),
    }).onConflictDoUpdate({ target: d1KillSwitches.id, set: {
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
    const deleted = await this.db.delete(d1KillSwitches).where(eq(d1KillSwitches.id, killSwitchId(entry))).returning({ id: d1KillSwitches.id });
    return deleted.length > 0;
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

  async eraseData(selector: ErasureSelector): Promise<ErasureResult> {
    const eventFilters: SQL[] = [ne(d1Events.kind, "erasure")];
    const approvalFilters: SQL[] = [];
    const sqlParts: string[] = [];
    const bindValues: Array<string | number> = [];
    if (selector.agentId !== undefined) {
      eventFilters.push(eq(d1Events.agentId, selector.agentId));
      approvalFilters.push(eq(d1Approvals.agentId, selector.agentId));
      sqlParts.push("agent_id = ?");
      bindValues.push(selector.agentId);
    }
    if (selector.sessionIds !== undefined && selector.sessionIds.length > 0) {
      eventFilters.push(inArray(d1Events.sessionId, selector.sessionIds));
      approvalFilters.push(inArray(d1Approvals.sessionId, selector.sessionIds));
      sqlParts.push(`session_id IN (${selector.sessionIds.map(() => "?").join(",")})`);
      bindValues.push(...selector.sessionIds);
    }
    if (selector.before !== undefined) {
      eventFilters.push(lt(d1Events.createdAt, selector.before));
      approvalFilters.push(lt(d1Approvals.createdAt, selector.before));
      sqlParts.push("created_at < ?");
      bindValues.push(selector.before.getTime());
    }
    if (sqlParts.length === 0) throw new Error("Erasure selector must include a filter");
    const selectorSql = sqlParts.join(" AND ");
    for (let attempt = 0; attempt < 64; attempt += 1) {
      const head = await this.database.prepare("SELECT seq, hash FROM event_chain_head WHERE id = 'events' LIMIT 1").first<{ seq: number; hash: string }>();
      if (head === null) throw new Error("Event chain head is missing");
      const selectedEvents = await this.db.select().from(d1Events).where(and(...eventFilters));
      const selectedApprovals = approvalFilters.length === 0 ? [] : await this.db.select().from(d1Approvals).where(and(...approvalFilters));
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
      const createdAt = this.now();
      const marker: NewEvent = {
        id, createdAt, agentId: selector.agentId ?? "system", sessionId: selector.sessionIds?.[0] ?? "*",
        kind: "erasure", toolName: "erasure", decision: "allow", score: 0, ruleIds: [],
        reasons: [`Erasure removed ${metadata.removedEvents} events and ${metadata.removedApprovals} approvals`],
        findings: [], latencyMs: 0, erasure: metadata,
      };
      const seq = head.seq + 1;
      const prevHash = head.hash || EVENT_CHAIN_GENESIS;
      const hash = await hashEvent(prevHash, eventHashFields({ ...marker, id, createdAt } as NewEvent & { id: string; createdAt: Date }, seq));
      const gate = "EXISTS (SELECT 1 FROM event_chain_head WHERE id = 'events' AND seq = ? AND hash = ?)";
      const erasureJson = JSON.stringify(metadata);
      const batch = await this.database.batch([
        this.database.prepare("UPDATE event_chain_head SET seq = ?, hash = ? WHERE id = 'events' AND seq = ? AND hash = ?").bind(seq, hash, head.seq, head.hash),
        this.database.prepare(`DELETE FROM events WHERE kind <> 'erasure' AND ${selectorSql} AND ${gate}`).bind(...bindValues, seq, hash),
        ...(approvalFilters.length === 0 ? [] : [this.database.prepare(`DELETE FROM approvals WHERE ${selectorSql} AND ${gate}`).bind(...bindValues, seq, hash)]),
        this.database.prepare(
          `INSERT INTO events (id, created_at, agent_id, session_id, kind, tool_name, decision, score, rule_ids, reasons, findings, latency_ms, approval_id, seq, prev_hash, hash, erasure) ` +
          `SELECT ?, ?, ?, ?, 'erasure', 'erasure', 'allow', 0, '[]', ?, '[]', 0, NULL, ?, ?, ?, ? WHERE ${gate}`,
        ).bind(id, createdAt.getTime(), marker.agentId, marker.sessionId, JSON.stringify(marker.reasons), seq, prevHash, hash, erasureJson, seq, hash),
      ]);
      if (batch.at(-1)?.meta.changes === 1) {
        return { removedEvents: selectedEvents.length, removedApprovals: selectedApprovals.length, erased: ranges };
      }
    }
    throw new Error("Erasure could not acquire the next event sequence");
  }

  async purgeBefore(before: Date): Promise<ErasureResult> {
    return this.eraseData({ before });
  }
}
