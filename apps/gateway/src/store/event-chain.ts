import { canonicalJSON } from "@agentshield-raman/core";
import type { EventRow, NewEvent } from "./types.js";

export const EVENT_CHAIN_GENESIS = "0".repeat(64);

export interface EventHashFields {
  seq: number;
  id: string;
  createdAt: string;
  agentId: string;
  sessionId: string;
  kind: NewEvent["kind"];
  toolName: string;
  decision: NewEvent["decision"];
  score: number;
  ruleIds: string[];
  reasons: string[];
  findings: unknown[];
  latencyMs: number;
  approvalId: string | null;
}

/** Normalize persisted event columns into the canonical JSON payload used by the hash chain. */
export function eventHashFields(event: NewEvent & { id: string; createdAt: Date }, seq: number): EventHashFields {
  return {
    seq,
    id: event.id,
    createdAt: event.createdAt.toISOString(),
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
  };
}

/** Normalize a database event row into the canonical JSON payload used by the hash chain. */
export function storedEventHashFields(event: EventRow, seq: number): EventHashFields {
  return {
    seq,
    id: event.id,
    createdAt: event.createdAt.toISOString(),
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
  };
}

/** Compute SHA-256 over the previous hash followed by canonical stored event JSON. */
export async function hashEvent(previousHash: string, fields: EventHashFields): Promise<string> {
  const bytes = new TextEncoder().encode(`${previousHash}${canonicalJSON(fields)}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Verify chained event rows and count pre-migration rows separately as unchained. */
export async function verifyEventRows(rows: readonly EventRow[]): Promise<{ ok: boolean; checked: number; unchained: number; firstBrokenSeq?: number }> {
  const chained = rows.filter((row) => row.seq !== null || row.prevHash !== null || row.hash !== null).sort((left, right) => (left.seq ?? Number.MAX_SAFE_INTEGER) - (right.seq ?? Number.MAX_SAFE_INTEGER));
  const unchained = rows.length - chained.length;
  let previousHash = EVENT_CHAIN_GENESIS;
  let firstBrokenSeq: number | undefined;
  for (let index = 0; index < chained.length; index += 1) {
    const row = chained[index];
    if (row === undefined) continue;
    const sequence = index + 1;
    if (row.seq !== sequence || row.prevHash !== previousHash || row.hash === null) {
      firstBrokenSeq ??= row.seq ?? sequence;
    } else {
      const expected = await hashEvent(row.prevHash, storedEventHashFields(row, row.seq));
      if (expected !== row.hash) firstBrokenSeq ??= row.seq;
    }
    previousHash = row.hash ?? previousHash;
  }
  return { ok: firstBrokenSeq === undefined, checked: chained.length, unchained, ...(firstBrokenSeq === undefined ? {} : { firstBrokenSeq }) };
}
