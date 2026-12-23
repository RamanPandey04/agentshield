import { describe, expect, it } from "vitest";
import { KillSwitch, MemoryKillSwitchStore } from "../src/index.js";

const context = { agentId: "agent-a", sessionId: "session-a", toolName: "filesystem.read" };

describe("kill switch", () => {
  it("blocks only calls matching each supported scope", async () => {
    const kill = new KillSwitch(new MemoryKillSwitchStore());

    await kill.activate({ scope: "agent", agentId: "agent-a", reason: "agent paused", actor: "operator" });
    expect((await kill.check(context))[0]?.ruleId).toBe("KILL_ACTIVE");
    expect(await kill.check({ ...context, agentId: "agent-b" })).toEqual([]);
    await kill.deactivate({ scope: "agent", agentId: "agent-a" });

    await kill.activate({ scope: "session", sessionId: "session-a", reason: "session paused", actor: "operator" });
    expect((await kill.check(context))[0]?.ruleId).toBe("KILL_ACTIVE");
    expect(await kill.check({ ...context, sessionId: "session-b" })).toEqual([]);
    await kill.deactivate({ scope: "session", sessionId: "session-a" });

    await kill.activate({ scope: "tool", toolName: "filesystem.read", reason: "tool paused", actor: "operator" });
    expect((await kill.check(context))[0]?.ruleId).toBe("KILL_ACTIVE");
    expect(await kill.check({ ...context, toolName: "filesystem.write" })).toEqual([]);
    await kill.deactivate({ scope: "tool", toolName: "filesystem.read" });

    await kill.activate({ scope: "global", reason: "incident response", actor: "operator" });
    expect((await kill.check({ ...context, agentId: "agent-b", sessionId: "other", toolName: "other" }))[0]?.message).toContain("incident response");
  });

  it("expires entries according to the injected clock", async () => {
    let now = 1_000;
    const kill = new KillSwitch(new MemoryKillSwitchStore(), () => now);
    await kill.activate({ scope: "global", expiresAt: 1_001, reason: "brief pause", actor: "operator" });
    expect(await kill.check(context)).toHaveLength(1);
    now = 1_001;
    expect(await kill.check(context)).toEqual([]);
  });

  it("fails closed when the store throws", async () => {
    const broken = {
      async findMatches() { throw new Error("db offline"); },
      async set() {},
      async remove() { return false; },
    };
    const findings = await new KillSwitch(broken).check(context);
    expect(findings[0]?.ruleId).toBe("KILL_STORE_ERROR");
    expect(findings[0]?.detector).toBe("policy");
  });
});
