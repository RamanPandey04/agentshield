import { canonicalJSON } from "@agentshield-raman/core";
import type { ErasedRange, EventRow, NewEvent } from "./types.js";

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
  erasure?: NonNullable<NewEvent["erasure"]>;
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
    ...(event.erasure === undefined ? {} : { erasure: event.erasure }),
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
    ...(event.erasure == null ? {} : { erasure: event.erasure }),
  };
}

/** Compute SHA-256 over the previous hash followed by canonical stored event JSON. */
export async function hashEvent(previousHash: string, fields: EventHashFields): Promise<string> {
  const bytes = new TextEncoder().encode(`${previousHash}${canonicalJSON(fields)}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Capture contiguous chained rows so their removed links can be verified later. */
export function erasedRangesFor(rows: readonly EventRow[]): ErasedRange[] {
  const ordered = rows.filter((row) => row.seq !== null && row.prevHash !== null && row.hash !== null).sort((left, right) => (left.seq ?? 0) - (right.seq ?? 0));
  const ranges: ErasedRange[] = [];
  for (const row of ordered) {
    const previous = ranges[ranges.length - 1];
    if (previous !== undefined && row.seq === previous.lastSeq + 1) {
      previous.lastSeq = row.seq!;
      previous.lastHash = row.hash!;
    } else {
      ranges.push({ firstSeq: row.seq!, lastSeq: row.seq!, firstPrevHash: row.prevHash!, lastHash: row.hash! });
    }
  }
  return ranges;
}

/** Verify chained event rows and count pre-migration rows separately as unchained. */
export async function verifyEventRows(rows: readonly EventRow[]): Promise<{ ok: boolean; checked: number; unchained: number; firstBrokenSeq?: number; erased?: Array<Pick<ErasedRange, "firstSeq" | "lastSeq">> }> {
  const chained = rows.filter((row) => row.seq !== null || row.prevHash !== null || row.hash !== null).sort((left, right) => (left.seq ?? Number.MAX_SAFE_INTEGER) - (right.seq ?? Number.MAX_SAFE_INTEGER));
  const unchained = rows.length - chained.length;
  const erasedRanges = chained.flatMap((row) => row.kind === "erasure" ? row.erasure?.ranges ?? [] : []).sort((left, right) => left.firstSeq - right.firstSeq);
  const erased: Array<Pick<ErasedRange, "firstSeq" | "lastSeq">> = [];
  let previousHash = EVENT_CHAIN_GENESIS;
  let firstBrokenSeq: number | undefined;
  let expectedSeq = 1;
  for (const row of chained) {
    if (row.seq === null || row.hash === null) {
      firstBrokenSeq ??= row.seq ?? expectedSeq;
      continue;
    }
    const rowSeq = row.seq;
    while (expectedSeq < rowSeq) {
      const range = erasedRanges.find((candidate) => candidate.firstSeq === expectedSeq && candidate.lastSeq < rowSeq);
      if (range === undefined || range.firstPrevHash !== previousHash) {
        firstBrokenSeq ??= expectedSeq;
        break;
      }
      previousHash = range.lastHash;
      erased.push({ firstSeq: range.firstSeq, lastSeq: range.lastSeq });
      expectedSeq = range.lastSeq + 1;
    }
    if (rowSeq !== expectedSeq || row.prevHash !== previousHash) {
      firstBrokenSeq ??= rowSeq;
    } else {
      const expected = await hashEvent(row.prevHash!, storedEventHashFields(row, rowSeq));
      if (expected !== row.hash) firstBrokenSeq ??= rowSeq;
    }
    previousHash = row.hash;
    expectedSeq = rowSeq + 1;
  }
  while (expectedSeq <= Math.max(0, ...chained.map((row) => row.seq ?? 0))) {
    const range = erasedRanges.find((candidate) => candidate.firstSeq === expectedSeq);
    if (range === undefined || range.firstPrevHash !== previousHash) {
      firstBrokenSeq ??= expectedSeq;
      break;
    }
    previousHash = range.lastHash;
    erased.push({ firstSeq: range.firstSeq, lastSeq: range.lastSeq });
    expectedSeq = range.lastSeq + 1;
  }
  return { ok: firstBrokenSeq === undefined, checked: chained.length, unchained, ...(firstBrokenSeq === undefined ? {} : { firstBrokenSeq }), ...(erased.length === 0 ? {} : { erased }) };
}
