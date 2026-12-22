import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { convertV4MiniflareOptions, Miniflare, type V4MiniflareOptions } from "miniflare";
import { applyD1Migration } from "../src/store/d1-migration.js";
import { D1CounterStore, D1TaintStore } from "../src/stores.js";

describe("D1 counter and taint stores", () => {
  let miniflare: Miniflare;

  beforeEach(async () => {
    const options: V4MiniflareOptions = { modules: true, script: "export default {}", d1Databases: ["DB"] };
    miniflare = new Miniflare(convertV4MiniflareOptions(options));
    const database = await miniflare.getD1Database("DB");
    await applyD1Migration(database);
  });

  afterEach(async () => {
    await miniflare?.dispose();
  });

  it("increments D1 counters inside a window and restarts expired windows", async () => {
    let current = 1000;
    const counters = new D1CounterStore(await miniflare.getD1Database("DB"), () => current);
    expect(await counters.incr("budget", 60)).toBe(1);
    current += 59_000;
    expect(await counters.incr("budget", 60)).toBe(2);
    current += 1000;
    expect(await counters.incr("budget", 60)).toBe(1);
  });

  it("stores taints for one day and ignores expired rows", async () => {
    let current = 1000;
    const taints = new D1TaintStore(await miniflare.getD1Database("DB"), () => current);
    expect(await taints.isTainted("session-a")).toBe(false);
    await taints.taint("session-a");
    expect(await taints.isTainted("session-a")).toBe(true);
    current += 86_400_000;
    expect(await taints.isTainted("session-a")).toBe(false);
  });
});
