import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { ListToolsRequestSchema, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import { loadPolicy, pinManifest } from "@agentshield-raman/core";
import { lintPolicy, runCli } from "../src/cli.js";
import { classifyToolRisk, discoverPolicy, generatePolicy, parseCommandLine, writeManifestPinFile } from "../src/init.js";

const testDirectory = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(testDirectory, "../../..");
const policyDirectory = resolve(repositoryRoot, "policies");

describe("MCP command-line parsing", () => {
  it("preserves quoted arguments and spaces without shell expansion", () => {
    expect(parseCommandLine('node "./server files/server.js" --label "two words"')).toEqual({
      command: "node",
      args: ["./server files/server.js", "--label", "two words"],
    });
  });

  it("preserves Windows paths and handles escaped quotes", () => {
    expect(parseCommandLine('"C:\\Program Files\\nodejs\\node.exe" "C:\\Users\\Raman\\MCP Servers\\server.js" --title "a \\"quoted\\" value"')).toEqual({
      command: "C:\\Program Files\\nodejs\\node.exe",
      args: ["C:\\Users\\Raman\\MCP Servers\\server.js", "--title", 'a "quoted" value'],
    });
  });

  it("rejects unterminated quotes and empty input", () => {
    expect(() => parseCommandLine("node \"server.js")).toThrow(/Unterminated quote/u);
    expect(() => parseCommandLine("  ")).toThrow(/needs a command/u);
  });
});

describe("transparent tool risk classification", () => {
  const cases: Array<{ name: string; description?: string; risk: "low" | "medium" | "high" }> = [
    { name: "get_payment_status", risk: "low" },
    { name: "send_feedback", risk: "high" },
    { name: "delete_draft", risk: "high" },
    { name: "list_emails", risk: "low" },
    { name: "create_issue", risk: "medium" },
    { name: "create_payment_link", risk: "high" },
    { name: "lookup_order", risk: "low" },
    { name: "search_documents", risk: "low" },
    { name: "read_file", risk: "low" },
    { name: "fetch_url", risk: "low" },
    { name: "describe_server", risk: "low" },
    { name: "update_profile", risk: "medium" },
    { name: "upload_attachment", risk: "medium" },
    { name: "create_user", risk: "medium" },
    { name: "execute_script", risk: "high" },
    { name: "run_tests", risk: "high" },
    { name: "transfer_funds", risk: "high" },
    { name: "refund_order", risk: "high" },
    { name: "publish_report", risk: "high" },
    { name: "post_comment", risk: "high" },
    { name: "merge_branch", risk: "high" },
    { name: "push_changes", risk: "high" },
    { name: "pay_invoice", risk: "high" },
    { name: "write_file", risk: "high" },
    { name: "create_invoice", risk: "high" },
    { name: "lookup_ticket", description: "Read-only lookup of a support ticket", risk: "low" },
    { name: "customer_action", description: "Sends an email to a customer", risk: "high" },
    { name: "remove_old_data", description: "Permanently removes records", risk: "high" },
    { name: "unknown_tool", description: "Updates an internal preference", risk: "medium" },
    { name: "mystery_tool", description: "Performs a specialized operation", risk: "medium" },
  ];

  it.each(cases)("classifies $name as $risk", ({ name, description, risk }) => {
    expect(classifyToolRisk({ name, description }).risk).toBe(risk);
  });
});

describe("policy generation", () => {
  const tools: Tool[] = [
    {
      name: "lookup_item",
      description: "Look up an item by id.",
      inputSchema: {
        type: "object",
        properties: {
          id: { type: "string", maxLength: 80, enum: ["A", "B"] },
          count: { type: "integer", minimum: 1, maximum: 12 },
          active: { type: "boolean" },
          output_path: { type: "string" },
          recipient_email: { type: "string" },
          metadata: { type: "object" },
        },
      },
    },
    {
      name: "send_email",
      description: "Send a message to a recipient.",
      inputSchema: { type: "object", properties: { to: { type: "string" }, body: { type: "string" } } },
    },
  ];

  it("generates valid least-privilege YAML with approvals, comments, and schema constraints", () => {
    const generated = generatePolicy(tools, "demo-agent");
    const policy = loadPolicy(generated.yaml);
    expect(generated.toolCount).toBe(2);
    expect(generated.highRiskCount).toBe(1);
    expect(policy.agents["demo-agent"]?.tools.send_email?.approval).toBe("required");
    expect(policy.agents["demo-agent"]?.after_untrusted_content?.tools).toContain("send_email");
    expect(policy.agents["demo-agent"]?.tools.lookup_item?.args).toEqual({
      id: { type: "string", max_length: 80, enum: ["A", "B"] },
      count: { type: "number", min: 1, max: 12 },
      active: { type: "boolean" },
      output_path: { type: "string", max_length: 2000 },
      recipient_email: { type: "string", max_length: 2000 },
    });
    expect(generated.yaml).toContain("# risk: high — reason: name starts with send_");
    expect(generated.yaml).toContain("recipient_email: add domain_allowlist");
    expect(generated.yaml).toContain("output_path: add path_prefix");
    expect(generated.yaml).toContain("metadata has a non-primitive schema");
  });

  it("discovers tools from an in-memory MCP server through an injected connector", async () => {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const server = new Server({ name: "fake-upstream", version: "1.0.0" }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, () => ({ tools }));
    await server.connect(serverTransport);
    const client = new Client({ name: "test-client", version: "1.0.0" });
    await client.connect(clientTransport);
    try {
      const generated = await discoverPolicy("fake-mcp --with-args", "in-memory-agent", async (command, args) => {
        expect(command).toBe("fake-mcp");
        expect(args).toEqual(["--with-args"]);
        return {
          async listTools() {
            return (await client.listTools()).tools;
          },
          async close() {
            await client.close();
          },
        };
      });
      expect(loadPolicy(generated.yaml).agents["in-memory-agent"]?.tools.send_email?.approval).toBe("required");
      expect(generated.manifestScan.allowedCount).toBe(2);
      expect(generated.manifestPin.tools.lookup_item).toMatch(/^[a-f0-9]{64}$/u);
    } finally {
      await server.close();
    }
  });

  it("writes a manifest pin using the init overwrite rule", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agentshield-init-pin-"));
    const path = join(directory, "policy.yaml.manifest.json");
    const pin = pinManifest([{ name: "read_file", description: "Read a file" }], "filesystem", () => new Date("2026-01-02T03:04:05.000Z"));
    try {
      await writeManifestPinFile(path, pin, false);
      expect(JSON.parse(await readFile(path, "utf8"))).toEqual(pin);
      await expect(writeManifestPinFile(path, pin, false)).rejects.toThrow(/pass --force/u);
      await writeManifestPinFile(path, { ...pin, createdAt: "2026-01-03T00:00:00.000Z" }, true);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});

describe("policy templates, check lint, and scan exit status", () => {
  it.each(["support-bot", "coding-agent", "browser-agent", "readonly"] as const)("validates %s template", async (name) => {
    const policyText = await readFile(resolve(policyDirectory, `${name}.yaml`), "utf8");
    expect(loadPolicy(policyText).version).toBe(1);
  });

  it("reports high-risk and empty-exfil lint warnings", () => {
    const policy = loadPolicy(`
version: 1
defaults: { redact_pii_in_results: true, fail_mode: closed }
agents:
  test-agent:
    tools:
      send_email: { allow: true, risk: high }
    budget: { calls_per_minute: 30 }
exfil: { allowed_domains: [] }
`);
    const messages = lintPolicy(policy).map((warning) => warning.message);
    expect(messages.some((message) => message.includes("no approval requirement"))).toBe(true);
    expect(messages.some((message) => message.includes("after_untrusted_content"))).toBe(true);
    expect(messages.some((message) => message.includes("allowed_domains is empty"))).toBe(true);
  });

  it("warns for an open fail mode and a missing untrusted-content rule", () => {
    const policy = loadPolicy(`
version: 1
defaults: { redact_pii_in_results: true, fail_mode: open }
agents:
  readonly:
    tools:
      get_record: { allow: true, risk: low }
`);
    const messages = lintPolicy(policy).map((warning) => warning.message);
    expect(messages).toContain("fail_mode is open");
    expect(messages).toContain("agent has no after_untrusted_content rule");
  });

  it("returns scan exit code 2 for a blocked fixture", async () => {
    const output: string[] = [];
    const errorOutput: string[] = [];
    const io = {
      stdout: (value: string) => output.push(value),
      stderr: (value: string) => errorOutput.push(value),
      async *stdin() { yield ""; },
    };
    const fixture = resolve(testDirectory, "fixtures/injection.txt");
    const exitCode = await runCli(["scan", fixture], io);
    expect(exitCode).toBe(2);
    expect(output.join("")).toContain("Decision: block");
    expect(errorOutput).toEqual([]);
  });
});
