import { describe, expect, it } from "vitest";
import { createHoneytokens, findSecrets, HoneytokenRegistry, MemoryHoneytokenStore } from "../src/index.js";
import type { Honeytoken } from "../src/index.js";

const kinds = ["aws", "github", "stripe", "database", "email_password"] as const;
const tokens = createHoneytokens(kinds);

function storeWith(items: readonly Honeytoken[]): MemoryHoneytokenStore {
  const store = new MemoryHoneytokenStore();
  for (const token of items) store.add(token);
  return store;
}

describe("honeytokens", () => {
  it("creates uniquely identified decoys for every supported kind", () => {
    expect(tokens.map((token) => token.kind)).toEqual(kinds);
    expect(new Set(tokens.map((token) => token.id)).size).toBe(kinds.length);
    for (const token of tokens) {
      expect(token.metadata.decoy).toBe(true);
      expect(findSecrets(token.value).some((finding) => finding.detector === "secret")).toBe(true);
    }
  });

  it("detects each planted value verbatim inside JSON, URL, and env-file text", () => {
    const registry = new HoneytokenRegistry(storeWith(tokens));
    for (const token of tokens) {
      for (const text of [token.value, JSON.stringify({ data: token.value }), `https://sink.invalid/?credential=${encodeURIComponent(token.value)}`, `CREDENTIAL=${token.value}`]) {
        expect(registry.detect(text).some((finding) => finding.ruleId === "HONEY_TRIGGERED")).toBe(true);
      }
    }
  });

  it("triggers when only one part of a multi-part decoy leaks (AWS secret key alone, password alone)", () => {
    const [aws, , , , pair] = tokens;
    const registry = new HoneytokenRegistry(storeWith(tokens));
    expect(registry.detect(`secret=${aws!.markers[1]}`).some((finding) => finding.ruleId === "HONEY_TRIGGERED")).toBe(true);
    expect(registry.detect(JSON.stringify({ pw: pair!.markers[1] })).some((finding) => finding.ruleId === "HONEY_TRIGGERED")).toBe(true);
    expect(registry.detect("ordinary text with AKIA and sk- prefixes but no planted value")).toEqual([]);
  });

  it("calls onTrigger once per detect event and reports each token only once", () => {
    const events: number[] = [];
    const registry = new HoneytokenRegistry(storeWith(tokens), (triggers) => events.push(triggers.length));
    const repeated = `${tokens[0]?.value}\n${tokens[0]?.value}`;
    const findings = registry.detect(repeated);
    expect(findings.filter((finding) => finding.ruleId === "HONEY_TRIGGERED")).toHaveLength(1);
    expect(events).toEqual([1]);
  });

  it("leaves unplanted real-looking credentials to the existing secret detector", () => {
    const registry = new HoneytokenRegistry(storeWith(tokens));
    const realLooking = "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL";
    expect(findSecrets(realLooking).some((finding) => finding.detector === "secret")).toBe(true);
    expect(registry.detect(realLooking).some((finding) => finding.ruleId.startsWith("HONEY_"))).toBe(false);
  });
});
