import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { serve } from "@hono/node-server";
import { Redis } from "ioredis";
import { KillSwitch, loadPolicy, Shield } from "@agentshield-raman/core";
import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { closeDb, createDb } from "./db/client.js";
import { migrateDb } from "./db/migrate.js";
import { PgStore } from "./store/pg.js";
import { CachedKillSwitchStore } from "./store/cached-killswitch.js";
import { AlertDispatcher, createAlertSinks } from "./alerts.js";
import { MemoryCounterStore, MemoryTaintStoreWithTtl, RedisCounterStore, RedisTaintStore, type RedisLike } from "./stores.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const policyText = await readFile(resolve(config.policyPath), "utf8");
  const policy = loadPolicy(policyText);
  const db = createDb({
    ...(config.databaseUrl === undefined ? {} : { databaseUrl: config.databaseUrl }),
    ...(config.databaseUrl === undefined ? { pgliteDir: config.pgliteDir } : {}),
  });
  await migrateDb(db);

  let redis: Redis | undefined;
  let counters;
  let taint;
  if (config.redisUrl !== undefined) {
    const redisClient = new Redis(config.redisUrl);
    redis = redisClient;
    const redisLike: RedisLike = {
      multi: () => redisClient.multi(),
      get: (key) => redisClient.get(key),
      set: (key, value, mode, seconds) => redisClient.set(key, value, mode, seconds),
    };
    counters = new RedisCounterStore(redisLike);
    taint = new RedisTaintStore(redisLike);
  } else {
    counters = new MemoryCounterStore();
    taint = new MemoryTaintStoreWithTtl();
  }

  const store = new PgStore(db);
  const killSwitch = new KillSwitch(new CachedKillSwitchStore(store));
  const alerts = new AlertDispatcher(createAlertSinks(config.alerts), config.alerts.minimum ?? "approval");
  const app = createApp({ shield: new Shield({ policy, taint, killSwitch }), policy, store, counters, agentKeys: config.agentKeys, adminKey: config.adminKey, killSwitch, alerts, ...(config.alerts.dashboardUrl === undefined ? {} : { dashboardUrl: config.alerts.dashboardUrl }) });
  const retentionTimer = config.retentionDays === undefined ? undefined : setInterval(() => {
    void store.purgeBefore(new Date(Date.now() - config.retentionDays! * 86_400_000)).catch(() => undefined);
  }, 86_400_000);
  retentionTimer?.unref();
  const server = serve({ fetch: app.fetch, port: config.port }, (info) => {
    process.stdout.write(`AgentShield gateway listening on http://localhost:${info.port}\n`);
  });
  let shuttingDown = false;
  const shutdown = async (): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.close();
    if (retentionTimer !== undefined) clearInterval(retentionTimer);
    if (redis !== undefined) await redis.quit();
    await closeDb(db);
  };
  process.on("SIGINT", () => { void shutdown(); });
  process.on("SIGTERM", () => { void shutdown(); });
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "Gateway startup failed";
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
});
