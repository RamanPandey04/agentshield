import { afterEach, beforeEach } from "vitest";
import { KillSwitch, loadPolicy, Shield } from "@agentshield-raman/core";
import { createApp } from "../src/app.js";
import type { GatewayDb } from "../src/db/client.js";
import { closeDb, createDb } from "../src/db/client.js";
import { migrateDb } from "../src/db/migrate.js";
import { PgStore } from "../src/store/pg.js";
import { CachedKillSwitchStore } from "../src/store/cached-killswitch.js";
import type { GatewayStore } from "../src/store/types.js";
import { MemoryCounterStore, MemoryTaintStoreWithTtl } from "../src/stores.js";
import type { AlertDispatcher } from "../src/alerts.js";

export const agentKey = "agent-key-0123456789abcdefghijkl";
export const otherAgentKey = "other-agent-key-0123456789abcdef";
export const adminKey = "admin-key-0123456789abcdefghijkl";

export const policyYaml = `
version: 1
defaults:
  redact_pii_in_results: true
  fail_mode: closed
agents:
  support-bot:
    tools:
      lookup_order: { allow: true, risk: low, allow_extra_args: true }
      create_payment_link:
        allow: true
        risk: high
        approval: required
        args:
          amount_inr: { type: number, min: 1, max: 5000 }
      send_email:
        allow: true
        risk: high
        args:
          to: { type: string, domain_allowlist: ["acmewater.example"] }
          subject: { type: string, max_length: 200 }
    after_untrusted_content:
      mode: block
      tools: [send_email, create_payment_link]
    budget: { calls_per_minute: 100, calls_per_day: 2000 }
  other-agent:
    tools:
      lookup_order: { allow: true, risk: low, allow_extra_args: true }
    budget: { calls_per_minute: 100, calls_per_day: 2000 }
`;

export interface TestContext {
  db: GatewayDb;
  store: GatewayStore;
  app: ReturnType<typeof createApp>;
  setNow(value: Date): void;
  now(): Date;
}

let currentDb: GatewayDb | undefined;

beforeEach(async () => {
  currentDb = createDb({ pgliteDir: "memory://" });
  await migrateDb(currentDb);
});

afterEach(async () => {
  if (currentDb !== undefined) {
    await closeDb(currentDb);
    currentDb = undefined;
  }
});

export async function createContext(options: { policy?: string; now?: Date; alerts?: AlertDispatcher; dashboardUrl?: string } = {}): Promise<TestContext> {
  if (currentDb === undefined) throw new Error("Test database has not been initialized");
  let currentTime = options.now ?? new Date();
  const store = new PgStore(currentDb);
  const now = (): Date => new Date(currentTime.getTime());
  const killSwitch = new KillSwitch(new CachedKillSwitchStore(store, () => now().getTime()));
  const app = createApp({
    store,
    policy: loadPolicy(options.policy ?? policyYaml),
    shield: new Shield({ policy: loadPolicy(options.policy ?? policyYaml), taint: new MemoryTaintStoreWithTtl(() => now().getTime()), killSwitch }),
    counters: new MemoryCounterStore(() => now().getTime()),
    agentKeys: new Map([["support-bot", agentKey], ["other-agent", otherAgentKey]]),
    adminKey,
    killSwitch,
    ...(options.alerts === undefined ? {} : { alerts: options.alerts }),
    ...(options.dashboardUrl === undefined ? {} : { dashboardUrl: options.dashboardUrl }),
    now,
  });
  return { db: currentDb, store, app, setNow: (value) => { currentTime = value; }, now };
}

export function agentHeaders(key = agentKey): HeadersInit {
  return { authorization: `Bearer ${key}`, "content-type": "application/json" };
}

export function adminHeaders(): HeadersInit {
  return { authorization: `Bearer ${adminKey}`, "content-type": "application/json" };
}

export async function jsonResponse(response: Response): Promise<Record<string, unknown>> {
  return await response.json() as Record<string, unknown>;
}
