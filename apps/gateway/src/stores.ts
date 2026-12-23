import type { TaintStore } from "@agentshield-raman/core";
import type { D1Database } from "@cloudflare/workers-types";

export interface CounterStore {
  incr(key: string, ttlSeconds: number): Promise<number>;
}

/** D1 fixed-window counter. Expired rows restart at one and receive a fresh deadline. */
export class D1CounterStore implements CounterStore {
  constructor(private readonly database: D1Database, private readonly now: () => number = Date.now) {}

  async incr(key: string, ttlSeconds: number): Promise<number> {
    const current = this.now();
    const expiresAt = current + Math.max(1, ttlSeconds) * 1000;
    const row = await this.database.prepare(
      "INSERT INTO counters(key, n, expires_at) VALUES (?, 1, ?) " +
      "ON CONFLICT(key) DO UPDATE SET " +
      "n = CASE WHEN counters.expires_at <= ? THEN 1 ELSE counters.n + 1 END, " +
      "expires_at = CASE WHEN counters.expires_at <= ? THEN excluded.expires_at ELSE counters.expires_at END " +
      "RETURNING n",
    ).bind(key, expiresAt, current, current).first<{ n: number }>();
    if (row === null) throw new Error("D1 counter increment did not return a value");
    return row.n;
  }
}

/** D1 session taints with the same one-day TTL as the Redis and memory stores. */
export class D1TaintStore implements TaintStore {
  constructor(private readonly database: D1Database, private readonly now: () => number = Date.now) {}

  async isTainted(sessionId: string): Promise<boolean> {
    const row = await this.database.prepare("SELECT session_id FROM taints WHERE session_id = ? AND expires_at > ? LIMIT 1")
      .bind(sessionId, this.now()).first<{ session_id: string }>();
    return row !== null;
  }

  async taint(sessionId: string): Promise<void> {
    const expiresAt = this.now() + 86400_000;
    await this.database.prepare(
      "INSERT INTO taints(session_id, expires_at) VALUES (?, ?) " +
      "ON CONFLICT(session_id) DO UPDATE SET expires_at = excluded.expires_at",
    ).bind(sessionId, expiresAt).run();
  }
}

interface CounterEntry {
  value: number;
  expiresAt: number;
}

/** Fixed-window counters for local development and tests. */
export class MemoryCounterStore implements CounterStore {
  private readonly values = new Map<string, CounterEntry>();

  constructor(private readonly now: () => number = Date.now) {}

  async incr(key: string, ttlSeconds: number): Promise<number> {
    const current = this.now();
    for (const [storedKey, entry] of this.values) {
      if (entry.expiresAt <= current) this.values.delete(storedKey);
    }
    const found = this.values.get(key);
    if (found === undefined || found.expiresAt <= current) {
      const entry = { value: 1, expiresAt: current + Math.max(1, ttlSeconds) * 1000 };
      this.values.set(key, entry);
      return entry.value;
    }
    found.value += 1;
    return found.value;
  }
}

export interface RedisMultiLike {
  incr(key: string): RedisMultiLike;
  expire(key: string, seconds: number, mode: "NX"): RedisMultiLike;
  exec(): Promise<Array<[Error | null, unknown]> | null>;
}

export interface RedisLike {
  multi(): RedisMultiLike;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, mode: "EX", seconds: number): Promise<unknown>;
}

/** Redis fixed-window counter using INCR and EXPIRE NX in one transaction. */
export class RedisCounterStore implements CounterStore {
  constructor(private readonly redis: RedisLike) {}

  async incr(key: string, ttlSeconds: number): Promise<number> {
    const result = await this.redis.multi().incr(key).expire(key, Math.max(1, ttlSeconds), "NX").exec();
    if (result === null) throw new Error("Redis counter transaction was aborted");
    const increment = result[0];
    if (increment === undefined || increment[0] !== null || typeof increment[1] !== "number") {
      throw new Error("Redis counter increment failed");
    }
    const expiry = result[1];
    if (expiry === undefined || expiry[0] !== null || (expiry[1] !== 0 && expiry[1] !== 1)) {
      throw new Error("Redis counter expiry failed");
    }
    return increment[1];
  }
}

/** Session taints retained for one day in Redis. */
export class RedisTaintStore implements TaintStore {
  constructor(private readonly redis: RedisLike) {}

  async isTainted(sessionId: string): Promise<boolean> {
    return (await this.redis.get(`taint:${sessionId}`)) !== null;
  }

  async taint(sessionId: string): Promise<void> {
    await this.redis.set(`taint:${sessionId}`, "1", "EX", 86400);
  }
}

/** In-memory session taints with the same one-day TTL as Redis. */
export class MemoryTaintStoreWithTtl implements TaintStore {
  private readonly sessions = new Map<string, number>();

  constructor(private readonly now: () => number = Date.now) {}

  async isTainted(sessionId: string): Promise<boolean> {
    const current = this.now();
    for (const [storedSession, expiresAt] of this.sessions) {
      if (expiresAt <= current) this.sessions.delete(storedSession);
    }
    const expiresAt = this.sessions.get(sessionId);
    if (expiresAt === undefined) return false;
    return true;
  }

  async taint(sessionId: string): Promise<void> {
    const current = this.now();
    for (const [storedSession, expiresAt] of this.sessions) {
      if (expiresAt <= current) this.sessions.delete(storedSession);
    }
    this.sessions.set(sessionId, current + 86400_000);
  }
}
