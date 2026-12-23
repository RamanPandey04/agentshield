import type { KillSwitchContext, KillSwitchEntry, KillSwitchScope } from "@agentshield-raman/core";
import type { KillSwitchSelector } from "./types.js";

/** Return the stable primary key for one global, agent, session, or tool switch. */
export function killSwitchId(entry: KillSwitchSelector): string {
  const target = entry.scope === "global" ? "global" : entry.scope === "agent" ? entry.agentId : entry.scope === "session" ? entry.sessionId : entry.toolName;
  if (target === undefined || target.length === 0) throw new Error(`Kill switch scope ${entry.scope} requires its matching target`);
  return `${entry.scope}:${encodeURIComponent(target)}`;
}

/** Return whether a persisted kill-switch entry applies to a tool-call context. */
export function killSwitchMatches(entry: KillSwitchEntry, context: KillSwitchContext): boolean {
  const match: Record<KillSwitchScope, boolean> = {
    global: true,
    agent: entry.agentId === context.agentId,
    session: entry.sessionId === context.sessionId,
    tool: entry.toolName === context.toolName,
  };
  return match[entry.scope];
}
