import { describe, expect, it } from "vitest";
import { evaluateToolCall, loadPolicy } from "../src/index.js";

const yaml = `
version: 1
defaults: { redact_pii_in_results: true, fail_mode: closed }
agents:
  bot:
    tools:
      lookup: { allow: true, risk: low }
      constrained:
        allow: true
        risk: medium
        allow_extra_args: false
        args:
          name: { type: string, max_length: 8, pattern: "^[A-Z]+$", enum: [ALICE, BOB] }
          count: { type: number, min: 1, max: 5 }
          enabled: { type: boolean }
          email: { type: string, domain_allowlist: [acmewater.example] }
          path: { type: string, path_prefix: "/srv/kb/" }
      payment: { allow: true, risk: high, approval: required }
    after_untrusted_content:
      mode: block
      tools: [payment]
  approver:
    tools: { send: { allow: true, risk: high } }
    after_untrusted_content: { mode: approval, tools: [send] }
`;

describe("policy schema and evaluation", () => {
  it("loads the documented shape", () => {
    const policy = loadPolicy(yaml);
    expect(policy.version).toBe(1);
    expect(policy.agents.bot?.budget).toBeUndefined();
  });

  it("lists useful schema issues", () => {
    expect(() => loadPolicy("version: nope\ndefaults: {}\nagents: {}" )).toThrow(/version.*Invalid input/s);
  });

  it("rejects open fail mode for a medium risk tool", () => {
    const text = yaml.replace("fail_mode: closed", "fail_mode: open");
    expect(() => loadPolicy(text)).toThrow(/only allowed for low-risk tools/);
  });

  it("allows open fail mode when every tool is low risk", () => {
    const policy = loadPolicy(`version: 1\ndefaults: {redact_pii_in_results: true, fail_mode: open}\nagents: {bot: {tools: {lookup: {allow: true, risk: low}}}}`);
    expect(policy.defaults.fail_mode).toBe("open");
  });

  it.each([
    ["unknown agent", { agentId: "missing", toolName: "lookup", args: {} }],
    ["unknown tool", { agentId: "bot", toolName: "missing", args: {} }],
  ])("default denies %s", (_label, input) => {
    const result = evaluateToolCall(loadPolicy(yaml), input, { tainted: false });
    expect(result.decision).toBe("block");
  });

  it("blocks a tool whose allow flag is false", () => {
    const policy = loadPolicy(yaml.replace("lookup: { allow: true", "lookup: { allow: false"));
    expect(evaluateToolCall(policy, { agentId: "bot", toolName: "lookup", args: {} }, { tainted: false }).decision).toBe("block");
  });

  it("allows a declared argument set", () => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "bot", toolName: "constrained", args: { name: "ALICE", count: 3, enabled: true, email: "a@shop.acmewater.example", path: "/srv/kb/guide.txt" } }, { tainted: false });
    expect(result.decision).toBe("allow");
  });

  it.each([
    ["wrong string type", { name: 3, count: 3, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["wrong number type", { name: "ALICE", count: "3", enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["wrong boolean type", { name: "ALICE", count: 3, enabled: "true", email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["number below min", { name: "ALICE", count: 0, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["number above max", { name: "ALICE", count: 6, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["string above max length", { name: "ALICEALICE", count: 3, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["enum violation", { name: "CAROL", count: 3, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["pattern violation", { name: "alice", count: 3, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a" }],
    ["extra argument", { name: "ALICE", count: 3, enabled: true, email: "a@acmewater.example", path: "/srv/kb/a", debug: true }],
    ["missing declared argument", { name: "ALICE", count: 3, enabled: true, email: "a@acmewater.example" }],
  ])("blocks %s", (_label, args) => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "bot", toolName: "constrained", args }, { tainted: false });
    expect(result.decision).toBe("block");
    expect(result.findings.length).toBeGreaterThan(0);
  });

  it("allows extra arguments only when enabled", () => {
    const policy = loadPolicy(yaml.replace("lookup: { allow: true, risk: low }", "lookup: { allow: true, risk: low, allow_extra_args: true }"));
    expect(evaluateToolCall(policy, { agentId: "bot", toolName: "lookup", args: { any: "value" } }, { tainted: false }).decision).toBe("allow");
  });

  it.each([
    "person@acmewater.example",
    "person@shop.acmewater.example",
    "https://docs.acmewater.example/path",
  ])("accepts allowlisted domain %s", (email) => {
    const policy = loadPolicy(yaml);
    const result = evaluateToolCall(policy, { agentId: "bot", toolName: "constrained", args: { name: "ALICE", count: 1, enabled: true, email, path: "/srv/kb/a" } }, { tainted: false });
    expect(result.decision).toBe("allow");
  });

  it.each([
    "person@acmewater.example.evil.com",
    "person@evilacmewater.example",
    "https://acmewater.example.evil.com/path",
  ])("rejects allowlist lookalike %s", (email) => {
    const policy = loadPolicy(yaml);
    const result = evaluateToolCall(policy, { agentId: "bot", toolName: "constrained", args: { name: "ALICE", count: 1, enabled: true, email, path: "/srv/kb/a" } }, { tainted: false });
    expect(result.decision).toBe("block");
  });

  it.each(["/srv/kb/../../etc/passwd", "\\srv\\kb\\..\\..\\etc\\passwd", "/srv/kb2/file"]) ("rejects path traversal or sibling prefix %s", (path) => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "bot", toolName: "constrained", args: { name: "ALICE", count: 1, enabled: true, email: "a@acmewater.example", path } }, { tainted: false });
    expect(result.decision).toBe("block");
  });

  it("normalizes backslashes and dot segments inside the allowed prefix", () => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "bot", toolName: "constrained", args: { name: "ALICE", count: 1, enabled: true, email: "a@acmewater.example", path: "\\srv\\kb\\manual\\..\\guide.txt" } }, { tainted: false });
    expect(result.decision).toBe("allow");
  });

  it("blocks a tainted session for configured tools", () => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "bot", toolName: "payment", args: {} }, { tainted: true });
    expect(result.decision).toBe("block");
    expect(result.findings[0]?.ruleId).toBe("POLICY_TAINTED_SESSION");
  });

  it("requires approval for tainted session approval mode", () => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "approver", toolName: "send", args: {} }, { tainted: true });
    expect(result.decision).toBe("require_approval");
  });

  it("requires approval for a policy marked approval required", () => {
    const result = evaluateToolCall(loadPolicy(yaml), { agentId: "bot", toolName: "payment", args: {} }, { tainted: false });
    expect(result.decision).toBe("require_approval");
  });
});

describe("path_prefix review regressions", () => {
  const policy = loadPolicy(`
version: 1
defaults: { redact_pii_in_results: true, fail_mode: closed }
agents:
  a:
    tools:
      read_file: { allow: true, risk: low, args: { path: { type: string, path_prefix: "./" } } }
      read_docs: { allow: true, risk: low, args: { path: { type: string, path_prefix: "docs/" } } }
`);
  const check = (toolName: string, path: string) => evaluateToolCall(policy, { agentId: "a", toolName, args: { path } }, { tainted: false }).decision;

  it("allows paths inside a './' prefix", () => {
    for (const path of ["./README.md", "README.md", "src/index.ts", "./src/../README.md"]) expect(check("read_file", path), path).toBe("allow");
  });

  it("blocks paths that climb out of the prefix, including leading ..", () => {
    for (const path of ["../etc/passwd", "../../etc/passwd", "./../secret", "src/../../x", "/etc/passwd", "C:/Windows/win.ini"]) expect(check("read_file", path), path).toBe("block");
    for (const path of ["docs/../src/a.ts", "../docs/a.md", "docsx/a.md"]) expect(check("read_docs", path), path).toBe("block");
    expect(check("read_docs", "docs/guide/a.md")).toBe("allow");
  });
});
