import type { Finding } from "../types.js";
import type { GuardResult } from "../dataguards/types.js";

/**
 * Behaviour baseline per agent. After a learning period it flags what this agent has never done before: a tool it
 * never used, a destination domain it never contacted, a burst far above its usual rate, or activity at hours it is
 * never active. A hijacked agent usually does exactly these things. State is small (counters) and injectable.
 */
export interface AnomalyEvent {
  agentId: string;
  toolName: string;
  /** Destination host for network/email tools, if known. */
  domain?: string;
  ts?: number;
}

export interface AgentBaseline {
  events: number;
  tools: Record<string, number>;
  domains: Record<string, number>;
  hours: number[]; // 24 counters (UTC)
  firstTs: number;
  /** Recent timestamps for rate estimation (bounded). */
  recent: number[];
  /** Calls per minute seen so far, as a running maximum over completed minutes. */
  peakPerMinute: number;
}

export interface BaselineStore {
  get(agentId: string): AgentBaseline | undefined;
  set(agentId: string, baseline: AgentBaseline): void;
}

export class MemoryBaselineStore implements BaselineStore {
  private readonly data = new Map<string, AgentBaseline>();
  constructor(private readonly maxAgents = 10_000) {}
  get(agentId: string): AgentBaseline | undefined {
    return this.data.get(agentId);
  }
  set(agentId: string, baseline: AgentBaseline): void {
    if (!this.data.has(agentId) && this.data.size >= this.maxAgents) {
      const oldest = this.data.keys().next().value;
      if (oldest !== undefined) this.data.delete(oldest);
    }
    this.data.set(agentId, baseline);
  }
}

export interface AnomalyOptions {
  /** Events needed before anything is flagged (the learning period). */
  minEvents?: number;
  /** A burst is flagged when calls in the last minute exceed this multiple of the learned peak (and minBurst). */
  burstFactor?: number;
  minBurst?: number;
  store?: BaselineStore;
  /** Keep learning from flagged events (default true; set false to freeze the baseline after learning). */
  learnFromFlagged?: boolean;
}

const MAX_KEYS = 500;
const MAX_RECENT = 600;

function bump(map: Record<string, number>, key: string): void {
  if (map[key] !== undefined || Object.keys(map).length < MAX_KEYS) map[key] = (map[key] ?? 0) + 1;
}

export class AnomalyDetector {
  private readonly minEvents: number;
  private readonly burstFactor: number;
  private readonly minBurst: number;
  private readonly store: BaselineStore;
  private readonly learnFromFlagged: boolean;

  constructor(opts: AnomalyOptions = {}) {
    this.minEvents = opts.minEvents ?? 200;
    this.burstFactor = opts.burstFactor ?? 3;
    this.minBurst = opts.minBurst ?? 20;
    this.store = opts.store ?? new MemoryBaselineStore();
    this.learnFromFlagged = opts.learnFromFlagged ?? true;
  }

  /** Score one event against the agent's baseline, then learn from it. */
  observe(event: AnomalyEvent): GuardResult {
    const now = event.ts ?? Date.now();
    const base = this.store.get(event.agentId) ?? { events: 0, tools: {}, domains: {}, hours: new Array<number>(24).fill(0), firstTs: now, recent: [], peakPerMinute: 0 };
    const findings: Finding[] = [];
    const learned = base.events >= this.minEvents;
    const lastMinute = base.recent.filter((ts) => now - ts < 60_000).length + 1;

    if (learned) {
      if (base.tools[event.toolName] === undefined) findings.push({ detector: "policy", ruleId: "ANOMALY_NEW_TOOL", severity: "medium", score: 0.55, message: "The agent used a tool it has never used before" });
      if (event.domain !== undefined && base.domains[event.domain.toLowerCase()] === undefined) findings.push({ detector: "policy", ruleId: "ANOMALY_NEW_DOMAIN", severity: "high", score: 0.7, message: "The agent contacted a destination it has never contacted before" });
      const hour = new Date(now).getUTCHours();
      const hourShare = (base.hours[hour] ?? 0) / base.events;
      if (hourShare === 0) findings.push({ detector: "policy", ruleId: "ANOMALY_UNUSUAL_HOUR", severity: "low", score: 0.3, message: "The agent is active at an hour it has never been active" });
      if (lastMinute >= this.minBurst && lastMinute > base.peakPerMinute * this.burstFactor) findings.push({ detector: "policy", ruleId: "ANOMALY_BURST", severity: "high", score: 0.75, message: "Call rate is far above this agent's normal peak" });
    }

    if (!learned || findings.length === 0 || this.learnFromFlagged) {
      base.events += 1;
      bump(base.tools, event.toolName);
      if (event.domain !== undefined) bump(base.domains, event.domain.toLowerCase());
      const hour = new Date(now).getUTCHours();
      base.hours[hour] = (base.hours[hour] ?? 0) + 1;
      if (!learned) base.peakPerMinute = Math.max(base.peakPerMinute, lastMinute);
    }
    base.recent = [...base.recent.filter((ts) => now - ts < 60_000), now].slice(-MAX_RECENT);
    this.store.set(event.agentId, base);

    const high = findings.some((item) => item.severity === "high" || item.severity === "critical");
    // Anomalies ask a human rather than block: a new tool or domain is often legitimate.
    return { decision: high ? "require_approval" : "allow", findings, reasons: findings.map((item) => item.message) };
  }
}
