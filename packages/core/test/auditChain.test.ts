import { describe, expect, it } from "vitest";
import { AuditChain, canonicalJSON, MemoryAuditStore, verifyChain, verifyCheckpoint } from "../src/index.js";

describe("tamper-evident audit chain", () => {
  it("canonicalizes object keys and rejects undefined values", () => {
    expect(canonicalJSON({ z: 1, a: { y: true, x: null } })).toBe('{"a":{"x":null,"y":true},"z":1}');
    expect(() => canonicalJSON({ invalid: undefined })).toThrow();
  });

  it("detects modified, deleted, reordered, and inserted records at their first broken index", async () => {
    const chain = new AuditChain();
    for (let index = 0; index < 5; index += 1) await chain.append({ index, action: "tool.call" });
    const records = [...await chain.records()];

    const modified = [...records];
    const entry = modified[2];
    if (entry !== undefined) modified[2] = { ...entry, record: { index: 22 } };
    expect(verifyChain(modified)).toMatchObject({ valid: false, firstBrokenIndex: 2 });

    const deleted = records.filter((_entry, index) => index !== 2);
    expect(verifyChain(deleted)).toMatchObject({ valid: false, firstBrokenIndex: 2 });

    const reordered = [...records];
    [reordered[1], reordered[2]] = [reordered[2]!, reordered[1]!];
    expect(verifyChain(reordered)).toMatchObject({ valid: false, firstBrokenIndex: 1 });

    const inserted = [...records];
    inserted.splice(2, 0, { ...records[1]!, sequence: 3 });
    expect(verifyChain(inserted)).toMatchObject({ valid: false, firstBrokenIndex: 2 });
  });

  it("checks 10,000 entries in linear time", async () => {
    const chain = new AuditChain(new MemoryAuditStore(), { now: () => 1_700_000_000_000 });
    for (let index = 0; index < 10_000; index += 1) await chain.append({ index });
    const records = await chain.records();
    const start = performance.now();
    expect(verifyChain(records).valid).toBe(true);
    expect(performance.now() - start).toBeLessThan(3_000);
  });

  it("rejects a keyed chain under the wrong key", async () => {
    const chain = new AuditChain(undefined, { key: "right-key" });
    await chain.append({ action: "read" });
    expect(verifyChain(await chain.records(), { key: "right-key" }).valid).toBe(true);
    expect(verifyChain(await chain.records(), { key: "wrong-key" })).toMatchObject({ valid: false, firstBrokenIndex: 0 });
  });

  it("exports signed checkpoints that verify and fail after tampering", async () => {
    const chain = new AuditChain();
    await chain.append({ action: "write" });
    const checkpoint = await chain.checkpoint();
    expect(verifyCheckpoint(checkpoint)).toBe(true);
    expect(verifyCheckpoint({ ...checkpoint, hash: `${checkpoint.hash.slice(1)}0` })).toBe(false);
  });

  it("detects a missing terminal entry when the external checkpoint is supplied", async () => {
    const chain = new AuditChain();
    await chain.append({ action: "first" });
    await chain.append({ action: "second" });
    const checkpoint = await chain.checkpoint();
    expect(verifyChain((await chain.records()).slice(0, 1), { expectedCheckpoint: checkpoint })).toMatchObject({ valid: false, firstBrokenIndex: 1 });
  });
});
