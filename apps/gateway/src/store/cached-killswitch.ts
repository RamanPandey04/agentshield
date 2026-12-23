import type { KillSwitchContext, KillSwitchEntry, KillSwitchStore } from "@agentshield-raman/core";
import type { GatewayStore, KillSwitchSelector } from "./types.js";

interface CacheValue {
  expiresAt: number;
  entries: readonly KillSwitchEntry[];
}

/** Cache active kill-switch matches for at most five seconds (never "no match") and clear the cache on mutations. */
export class CachedKillSwitchStore implements KillSwitchStore {
  private readonly cache = new Map<string, CacheValue>();

  constructor(private readonly store: GatewayStore, private readonly now: () => number = Date.now, private readonly ttlMs = 5_000) {
    if (ttlMs < 0 || ttlMs > 5_000) throw new RangeError("Kill-switch cache TTL must be between zero and five seconds");
  }

  /** Return matching kill-switch entries from the short-lived cache or persistent store. */
  async findMatches(context: KillSwitchContext): Promise<readonly KillSwitchEntry[]> {
    const key = JSON.stringify([context.agentId, context.sessionId, context.toolName]);
    const current = this.now();
    const found = this.cache.get(key);
    if (found !== undefined && found.expiresAt > current) return found.entries;
    if (found !== undefined) this.cache.delete(key);
    const entries = await this.store.findMatches(context);
    // Only ACTIVE switches are cached. Caching "no switch" would let another instance's activation be ignored for
    // up to the TTL; a cached active switch can only over-block for a few seconds after it is lifted (fail-safe).
    if (this.ttlMs > 0 && entries.length > 0) {
      if (this.cache.size >= 512) this.cache.clear();
      this.cache.set(key, { expiresAt: current + this.ttlMs, entries });
    }
    return entries;
  }

  /** Persist a kill-switch entry and invalidate cached contexts. */
  async set(entry: KillSwitchEntry): Promise<void> {
    await this.store.set(entry);
    this.cache.clear();
  }

  /** Remove one kill-switch entry and invalidate cached contexts. */
  async remove(entry: KillSwitchSelector): Promise<boolean> {
    const removed = await this.store.remove(entry);
    this.cache.clear();
    return removed;
  }
}
