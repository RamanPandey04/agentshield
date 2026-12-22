import type { TaintStore } from "./types.js";

/** Store tainted session ids in memory for local use and deterministic tests. */
export class MemoryTaintStore implements TaintStore {
  private readonly sessions = new Set<string>();

  /** Return whether this session has previously received untrusted tool content. */
  async isTainted(sessionId: string): Promise<boolean> {
    return this.sessions.has(sessionId);
  }

  /** Mark a session after an untrusted result crosses the shield. */
  async taint(sessionId: string): Promise<void> {
    this.sessions.add(sessionId);
  }
}
