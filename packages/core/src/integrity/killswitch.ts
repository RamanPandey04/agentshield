import type { Finding } from "../types.js";

/** A kill switch scope that can block all traffic or one agent, session, or tool. */
export type KillSwitchScope = "global" | "agent" | "session" | "tool";

/** A stored kill switch state with its scope, optional expiry, reason, and actor. */
export interface KillSwitchEntry {
  scope: KillSwitchScope;
  agentId?: string;
  sessionId?: string;
  toolName?: string;
  expiresAt?: number;
  reason: string;
  actor: string;
}

/** The context supplied for every gateway tool call check. */
export interface KillSwitchContext {
  agentId: string;
  sessionId: string;
  toolName: string;
}

/** An injectable store that can query only globally or context-matching switch entries. */
export interface KillSwitchStore {
  findMatches(context: KillSwitchContext): Promise<readonly KillSwitchEntry[]>;
  set(entry: KillSwitchEntry): Promise<void>;
  remove(entry: Pick<KillSwitchEntry, "scope" | "agentId" | "sessionId" | "toolName">): Promise<boolean>;
}

function entryKey(entry: Pick<KillSwitchEntry, "scope" | "agentId" | "sessionId" | "toolName">): string {
  switch (entry.scope) {
    case "global": return "global";
    case "agent": return `agent:${entry.agentId ?? ""}`;
    case "session": return `session:${entry.sessionId ?? ""}`;
    case "tool": return `tool:${entry.toolName ?? ""}`;
  }
}

/** A default in-memory store suitable for tests and single-process gateways. */
export class MemoryKillSwitchStore implements KillSwitchStore {
  private readonly entries = new Map<string, KillSwitchEntry>();

  /** Return entries that can match the supplied agent, session, or tool context. */
  async findMatches(context: KillSwitchContext): Promise<readonly KillSwitchEntry[]> {
    return [...this.entries.values()].filter((entry) => {
      switch (entry.scope) {
        case "global": return true;
        case "agent": return entry.agentId === context.agentId;
        case "session": return entry.sessionId === context.sessionId;
        case "tool": return entry.toolName === context.toolName;
      }
    });
  }

  /** Insert or replace one scope entry. */
  async set(entry: KillSwitchEntry): Promise<void> {
    this.entries.set(entryKey(entry), { ...entry });
  }

  /** Remove one scope entry if it exists. */
  async remove(entry: Pick<KillSwitchEntry, "scope" | "agentId" | "sessionId" | "toolName">): Promise<boolean> {
    return this.entries.delete(entryKey(entry));
  }
}

/** Check kill switch state with a replaceable async store and injectable clock. */
export class KillSwitch {
  constructor(
    private readonly store: KillSwitchStore = new MemoryKillSwitchStore(),
    private readonly now: () => number = Date.now,
  ) {}

  /** Activate a global, agent, session, or tool switch. Expiry is a Unix timestamp in milliseconds. */
  async activate(entry: KillSwitchEntry): Promise<void> {
    const target = entry.scope === "agent" ? entry.agentId : entry.scope === "session" ? entry.sessionId : entry.scope === "tool" ? entry.toolName : "global";
    if (target === undefined || target.length === 0) throw new Error(`Kill switch scope ${entry.scope} requires a target`);
    await this.store.set({ ...entry });
  }

  /** Deactivate one kill switch scope entry. */
  async deactivate(entry: Pick<KillSwitchEntry, "scope" | "agentId" | "sessionId" | "toolName">): Promise<boolean> {
    return this.store.remove(entry);
  }

  /** Return a critical policy finding when a matching switch is active or its store fails. */
  async check(context: KillSwitchContext): Promise<Finding[]> {
    let matches: readonly KillSwitchEntry[];
    try {
      matches = await this.store.findMatches(context);
    } catch {
      return [{ detector: "policy", ruleId: "KILL_STORE_ERROR", severity: "critical", score: 1, message: "Kill switch state is unavailable; the tool call was blocked" }];
    }
    const now = this.now();
    const rank: Record<KillSwitchScope, number> = { global: 0, agent: 1, session: 2, tool: 3 };
    const active = matches
      .filter((entry) => entry.expiresAt === undefined || entry.expiresAt > now)
      .sort((left, right) => rank[left.scope] - rank[right.scope])[0];
    if (active === undefined) return [];
    return [{ detector: "policy", ruleId: "KILL_ACTIVE", severity: "critical", score: 1, message: `Kill switch active: ${active.reason}` }];
  }
}
