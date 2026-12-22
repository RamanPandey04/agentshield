import { describe, expect, it } from "vitest";
import { MemoryCounterStore, RedisCounterStore, RedisTaintStore, type RedisLike, type RedisMultiLike } from "../src/stores.js";

class FakeRedisMulti implements RedisMultiLike {
  private incrementKey: string | undefined;
  private expireSpec: { key: string; seconds: number; mode: "NX" } | undefined;

  constructor(private readonly owner: FakeRedis) {}

  incr(key: string): RedisMultiLike {
    this.incrementKey = key;
    return this;
  }

  expire(key: string, seconds: number, mode: "NX"): RedisMultiLike {
    this.expireSpec = { key, seconds, mode };
    return this;
  }

  async exec(): Promise<Array<[Error | null, unknown]> | null> {
    const key = this.incrementKey;
    if (key === undefined) return null;
    const count = (this.owner.counts.get(key) ?? 0) + 1;
    this.owner.counts.set(key, count);
    let expireReply = 0;
    if (this.expireSpec !== undefined && !this.owner.expiries.has(this.expireSpec.key)) {
      this.owner.expiries.set(this.expireSpec.key, this.owner.now() + this.expireSpec.seconds * 1000);
      expireReply = 1;
    }
    return [[null, count], [null, expireReply]];
  }
}

class FakeRedis implements RedisLike {
  readonly counts = new Map<string, number>();
  readonly expiries = new Map<string, number>();
  readonly values = new Map<string, string>();
  readonly setCalls: Array<{ key: string; value: string; seconds: number }> = [];
  private currentTime = 0;

  now(): number { return this.currentTime; }
  advance(ms: number): void { this.currentTime += ms; }
  multi(): RedisMultiLike { return new FakeRedisMulti(this); }
  async get(key: string): Promise<string | null> { return this.values.get(key) ?? null; }
  async set(key: string, value: string, mode: "EX", seconds: number): Promise<unknown> {
    expect(mode).toBe("EX");
    this.values.set(key, value);
    this.expiries.set(key, this.currentTime + seconds * 1000);
    this.setCalls.push({ key, value, seconds });
    return "OK";
  }
}

describe("counter and taint stores", () => {
  it("increments memory counters", async () => {
    const counters = new MemoryCounterStore(() => 0);
    expect(await counters.incr("x", 60)).toBe(1);
    expect(await counters.incr("x", 60)).toBe(2);
  });

  it("expires memory counters at their original fixed-window deadline", async () => {
    let time = 0;
    const counters = new MemoryCounterStore(() => time);
    await counters.incr("x", 60);
    time = 59_000;
    expect(await counters.incr("x", 60)).toBe(2);
    time = 60_000;
    expect(await counters.incr("x", 60)).toBe(1);
  });

  it("uses a Redis transaction to increment and expire only once", async () => {
    const redis: FakeRedis = new FakeRedis();
    const counters = new RedisCounterStore(redis);
    expect(await counters.incr("budget", 60)).toBe(1);
    const expiry = redis.expiries.get("budget");
    redis.advance(20_000);
    expect(await counters.incr("budget", 60)).toBe(2);
    expect(redis.expiries.get("budget")).toBe(expiry);
  });

  it("uses EXPIRE NX semantics in Redis batches", async () => {
    const redis: FakeRedis = new FakeRedis();
    const counters = new RedisCounterStore(redis);
    await counters.incr("k", 12);
    expect(redis.expiries.get("k")).toBe(12_000);
  });

  it("reports an aborted Redis increment transaction", async () => {
    const redis: RedisLike = { multi: () => ({ incr: () => ({ incr() { return this; }, expire() { return this; }, async exec() { return null; } }), expire() { return this; }, async exec() { return null; } }), get: async () => null, set: async () => "OK" };
    await expect(new RedisCounterStore(redis).incr("k", 1)).rejects.toThrow(/aborted/u);
  });

  it("stores Redis taints under the required key and day TTL", async () => {
    const redis = new FakeRedis();
    const taint = new RedisTaintStore(redis);
    await taint.taint("session-a");
    expect(redis.setCalls).toEqual([{ key: "taint:session-a", value: "1", seconds: 86400 }]);
    expect(await taint.isTainted("session-a")).toBe(true);
  });

  it("returns false for missing Redis taints", async () => {
    expect(await new RedisTaintStore(new FakeRedis()).isTainted("missing")).toBe(false);
  });
});
