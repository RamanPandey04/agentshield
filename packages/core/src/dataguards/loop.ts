import { createHash } from "node:crypto";
import type { Finding } from "../types.js";
import { makeResult, type GuardResult } from "./types.js";

export interface LoopEvent {
  sessionId: string;
  toolName: string;
  args: unknown;
  ts?: number;
  cost?: number;
  tokens?: number;
  estimatedTokens?: number;
}

interface RecordedEvent {
  fingerprint: string;
  toolName: string;
  normalizedFingerprint: string;
  ts: number;
}

export interface LoopSessionState {
  events: RecordedEvent[];
  totalCalls: number;
  totalTokens: number;
  totalCost: number;
  escalationCounts: Record<string, number>;
}

/** Injectable state backend for the loop detector. */
export interface LoopStore {
  get(sessionId: string): LoopSessionState | undefined;
  set(sessionId: string, state: LoopSessionState): void;
}

/** Bounded least-recently-used store suitable for local loop detection. */
export class MemoryLoopStore implements LoopStore {
  private readonly sessions = new Map<string, LoopSessionState>();
  private readonly maxSessions: number;

  /** Create an LRU session store with a hard session count limit. */
  constructor(maxSessions = 10_000) {
    this.maxSessions = Math.max(1, Math.min(100_000, Number.isFinite(maxSessions) ? Math.floor(maxSessions) : 10_000));
  }

  /** Read a session and refresh its LRU position. */
  get(sessionId: string): LoopSessionState | undefined {
    const state = this.sessions.get(sessionId);
    if (state !== undefined) {
      this.sessions.delete(sessionId);
      this.sessions.set(sessionId, state);
    }
    return state;
  }

  /** Save a session and evict oldest entries above the configured bound. */
  set(sessionId: string, state: LoopSessionState): void {
    this.sessions.delete(sessionId);
    this.sessions.set(sessionId, state);
    while (this.sessions.size > this.maxSessions) {
      const oldest = this.sessions.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      this.sessions.delete(oldest);
    }
  }

  /** Return the number of currently retained sessions. */
  get size(): number { return this.sessions.size; }
}

export interface LoopDetectorOptions {
  repeatThreshold?: number;
  windowMs?: number;
  maxCallsPerSession?: number;
  maxEstimatedTokensPerSession?: number;
  maxCostPerSession?: number;
  maxSessions?: number;
  maxEventsPerSession?: number;
  store?: LoopStore;
}

interface CanonicalBudget { chars: number; }

function stableValue(value: unknown, depth: number, seen: Set<object>, budget: CanonicalBudget): unknown {
  if (budget.chars <= 0) return "[bounded]";
  if (value === null || typeof value === "boolean" || typeof value === "number") return value;
  if (typeof value === "string") {
    const text = value.slice(0, Math.min(200_000, budget.chars));
    budget.chars -= text.length;
    return text;
  }
  if (typeof value !== "object") return String(value).slice(0, 200);
  if (depth >= 8) return "[depth]";
  if (seen.has(value)) return "[cycle]";
  seen.add(value);
  let result: unknown;
  if (Array.isArray(value)) {
    result = value.slice(0, 1_000).map((item) => stableValue(item, depth + 1, seen, budget));
  } else {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).slice(0, 1_000).sort();
    const output: Record<string, unknown> = {};
    for (const key of keys) {
      if (budget.chars <= 0) break;
      budget.chars -= Math.min(key.length, budget.chars);
      output[key] = stableValue(record[key], depth + 1, seen, budget);
    }
    result = output;
  }
  seen.delete(value);
  return result;
}

function canonicalArgs(args: unknown): string {
  const budget = { chars: 200_000 };
  return JSON.stringify(stableValue(args, 0, new Set<object>(), budget)) ?? "null";
}

function hash(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function normalizeCounters(value: unknown, depth = 0): unknown {
  if (depth > 8 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.slice(0, 1_000).map((item) => normalizeCounters(item, depth + 1));
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(value as object).slice(0, 1_000).sort()) {
    if (/^(?:page|pagenumber|offset|cursor|count|counter|index|skip|start|limit)$/iu.test(key)) result[key] = "[counter]";
    else result[key] = normalizeCounters((value as Record<string, unknown>)[key], depth + 1);
  }
  return result;
}

function finding(ruleId: string, message: string, score = 0.85): Finding {
  return { detector: "loop", ruleId, severity: "high", score, message };
}

/** Detect repeated, cyclic, counter-only, or over-budget tool calls per session. */
export class LoopDetector {
  private readonly store: LoopStore;
  private readonly repeatThreshold: number;
  private readonly windowMs: number;
  private readonly maxCalls: number;
  private readonly maxTokens: number;
  private readonly maxCost: number;
  private readonly maxEvents: number;

  /** Configure loop thresholds and a bounded injectable state store. */
  constructor(opts: LoopDetectorOptions = {}) {
    this.repeatThreshold = Math.max(2, Math.floor(opts.repeatThreshold ?? 5));
    this.windowMs = Math.max(1, opts.windowMs ?? 60_000);
    this.maxCalls = Math.max(1, Math.floor(opts.maxCallsPerSession ?? 1_000));
    this.maxTokens = Math.max(1, opts.maxEstimatedTokensPerSession ?? 250_000);
    this.maxCost = opts.maxCostPerSession ?? Number.POSITIVE_INFINITY;
    const requestedEvents = opts.maxEventsPerSession ?? 256;
    this.maxEvents = Math.max(8, Math.min(10_000, Number.isFinite(requestedEvents) ? Math.floor(requestedEvents) : 256));
    this.store = opts.store ?? new MemoryLoopStore(opts.maxSessions ?? 10_000);
  }

  /** Record one tool event and return an approval or block result when a loop is detected. */
  record(event: LoopEvent): GuardResult {
    if (event.sessionId.length > 1_024 || event.toolName.length > 2_000) return makeResult([finding("LOOP_INPUT_TRUNCATED", "Session or tool identifier exceeded the loop detector limit", 0.95)], "block");
    const args = canonicalArgs(event.args);
    if (args.length > 200_000) return makeResult([finding("LOOP_INPUT_TRUNCATED", "Tool arguments exceeded the loop detector limit", 0.95)], "block");
    const ts = event.ts ?? Date.now();
    let state = this.store.get(event.sessionId);
    if (state === undefined) state = { events: [], totalCalls: 0, totalTokens: 0, totalCost: 0, escalationCounts: {} };
    state.totalCalls += 1;
    const estimatedTokens = event.estimatedTokens ?? event.tokens ?? Math.ceil(args.length / 4);
    state.totalTokens += Math.max(0, estimatedTokens);
    state.totalCost += Math.max(0, event.cost ?? 0);
    state.events = state.events.filter((item) => ts - item.ts <= this.windowMs);

    const fingerprint = hash(`${event.toolName}\u0000${args}`);
    const normalizedArgs = JSON.stringify(normalizeCounters(event.args)) ?? "null";
    const normalizedFingerprint = hash(`${event.toolName}\u0000${normalizedArgs}`);
    state.events.push({ fingerprint, toolName: event.toolName, normalizedFingerprint, ts });
    if (state.events.length > this.maxEvents) state.events.splice(0, state.events.length - this.maxEvents);

    const triggers: Array<{ key: string; ruleId: string; message: string }> = [];
    const identical = state.events.filter((item) => item.fingerprint === fingerprint).length;
    if (identical >= this.repeatThreshold) triggers.push({ key: `repeat:${fingerprint}`, ruleId: "LOOP_IDENTICAL_CALL", message: "The same tool call repeated inside the loop window" });

    const sameTool = state.events.filter((item) => item.toolName === event.toolName && item.normalizedFingerprint === normalizedFingerprint);
    if (sameTool.length >= this.repeatThreshold && new Set(sameTool.map((item) => item.fingerprint)).size > 1) {
      triggers.push({ key: `counter:${normalizedFingerprint}`, ruleId: "LOOP_COUNTER_VARIATION", message: "A tool call varies only by a paging or counter argument" });
    }

    for (let cycleLength = 2; cycleLength <= 4; cycleLength += 1) {
      const needed = cycleLength * 2;
      if (state.events.length < needed) continue;
      const tail = state.events.slice(-needed);
      const first = tail.slice(0, cycleLength);
      const second = tail.slice(cycleLength);
      if (first.every((item, index) => item.fingerprint === second[index]?.fingerprint)
        && new Set(first.map((item) => item.fingerprint)).size > 1) {
        const cycleKey = first.map((item) => item.fingerprint).join(":");
        triggers.push({ key: `ping:${cycleKey}`, ruleId: "LOOP_PING_PONG", message: "Tool calls are alternating in a short repeating cycle" });
        break;
      }
    }

    if (state.totalCalls > this.maxCalls) triggers.push({ key: "cap:calls", ruleId: "LOOP_CALL_CAP", message: "Session exceeded its tool call limit" });
    if (state.totalTokens > this.maxTokens) triggers.push({ key: "cap:tokens", ruleId: "LOOP_TOKEN_CAP", message: "Session exceeded its estimated token limit" });
    if (state.totalCost > this.maxCost) triggers.push({ key: "cap:cost", ruleId: "LOOP_COST_CAP", message: "Session exceeded its estimated cost limit" });

    const findings: Finding[] = [];
    let decision: GuardResult["decision"] = "allow";
    for (const trigger of triggers) {
      const count = (state.escalationCounts[trigger.key] ?? 0) + 1;
      if (state.escalationCounts[trigger.key] === undefined && Object.keys(state.escalationCounts).length >= 32) {
        const oldest = Object.keys(state.escalationCounts)[0];
        if (oldest !== undefined) delete state.escalationCounts[oldest];
      }
      state.escalationCounts[trigger.key] = count;
      findings.push(finding(trigger.ruleId, count === 1 ? `${trigger.message}; approval is required` : `${trigger.message}; repeated detection is blocked`, count === 1 ? 0.82 : 0.95));
      if (count > 1) decision = "block";
      else if (decision === "allow") decision = "require_approval";
    }
    this.store.set(event.sessionId, state);
    return makeResult(findings, decision);
  }
}
