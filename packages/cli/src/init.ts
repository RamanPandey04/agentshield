import { access, writeFile } from "node:fs/promises";
import { constants } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { stringify } from "yaml";
import { loadPolicy, pinManifest, scanToolDefinitions, type ManifestPin, type ManifestScan } from "@agentshield-raman/core";

export interface ParsedCommandLine {
  command: string;
  args: string[];
}

/** Tokenise a command line without invoking a shell; quotes only group arguments. */
export function parseCommandLine(input: string): ParsedCommandLine {
  const tokens: string[] = [];
  let token = "";
  let tokenStarted = false;
  let quoted = false;

  for (let index = 0; index < input.length; index += 1) {
    const character = input[index];
    if (character === "\\") {
      let end = index;
      while (input[end] === "\\") end += 1;
      const count = end - index;
      if (input[end] === '"') {
        token += "\\".repeat(Math.floor(count / 2));
        if (count % 2 === 1) {
          token += '"';
        } else {
          quoted = !quoted;
        }
        tokenStarted = true;
        index = end;
      } else {
        token += "\\".repeat(count);
        tokenStarted = true;
        index = end - 1;
      }
      continue;
    }
    if (character === '"') {
      quoted = !quoted;
      tokenStarted = true;
      continue;
    }
    if (/\s/u.test(character ?? "") && !quoted) {
      if (tokenStarted) {
        tokens.push(token);
        token = "";
        tokenStarted = false;
      }
      continue;
    }
    token += character;
    tokenStarted = true;
  }

  if (quoted) throw new Error("Unterminated quote in --mcp command");
  if (tokenStarted) tokens.push(token);
  const command = tokens[0];
  if (command === undefined || command.length === 0) throw new Error("--mcp needs a command");
  return { command, args: tokens.slice(1) };
}

export interface RiskClassification {
  risk: "low" | "medium" | "high";
  reason: string;
}

/** Ordered risk rules. First match wins; keep this table aligned with README and tests. */
export const RISK_RULES: ReadonlyArray<{
  risk: RiskClassification["risk"];
  field: "name" | "description";
  pattern: RegExp;
  reason: string;
}> = [
  { risk: "high", field: "name", pattern: /^(?:send|pay|delete|write|exec|execute|transfer|refund|email|post|push|merge|publish|run)(?:_|$)/iu, reason: "name starts with a side-effect verb" },
  { risk: "high", field: "name", pattern: /^create_(?:payment|invoice|charge|transaction)(?:_|$)/iu, reason: "name creates a payment or charge" },
  { risk: "medium", field: "name", pattern: /^(?:update|create|upload)(?:_|$)/iu, reason: "name starts with an in-system write verb" },
  { risk: "low", field: "name", pattern: /^(?:read|get|list|search|fetch|lookup|describe)(?:_|$)/iu, reason: "name starts with a read-only verb" },
  { risk: "high", field: "description", pattern: /\b(?:send(?:s|ing)?|pay(?:s|ing)?|delet(?:e|es|ed|ing)|remov(?:e|es|ed|ing)|writ(?:e|es|ing)|execut(?:e|es|ed|ing)|run(?:s|ning)?|transfer(?:s|red|ring)?|refund(?:s|ed|ing)?|email(?:s|ed|ing)?|post(?:s|ed|ing)?|push(?:es|ed|ing)?|merg(?:e|es|ed|ing)|publish(?:es|ed|ing)?|submit(?:s|ted|ting)|purchas(?:e|es|ed|ing))\b/iu, reason: "description indicates a side effect" },
  { risk: "high", field: "description", pattern: /\bcreat(?:e|es|ed|ing)\b.{0,45}\b(?:external|payment|money|charge|invoice|transaction|account|user|order|post)\b/iu, reason: "description indicates external creation" },
  { risk: "medium", field: "description", pattern: /\b(?:updat(?:e|es|ed|ing)|creat(?:e|es|ed|ing)|upload(?:s|ed|ing)?|writ(?:e|es|ing)|sav(?:e|es|ed|ing)|modif(?:y|ies|ied|ying))\b/iu, reason: "description indicates an in-system write" },
  { risk: "low", field: "description", pattern: /\b(?:read-only|read(?:s|ing)?|retrieve(?:s|d|ing)?|look up|lookup|list(?:s|ed|ing)?|search(?:es|ed|ing)?|fetch(?:es|ed|ing)?|describ(?:e|es|ed|ing))\b/iu, reason: "description indicates read-only access" },
];

export function classifyToolRisk(tool: Pick<Tool, "name" | "description">): RiskClassification {
  const description = tool.description ?? "";
  for (const rule of RISK_RULES) {
    const value = rule.field === "name" ? tool.name : description;
    if (rule.pattern.test(value)) {
      const prefix = rule.pattern.exec(value)?.[0]?.toLowerCase() ?? "a known prefix";
      const label = rule.field === "name" ? `name starts with ${prefix}` : rule.reason;
      return { risk: rule.risk, reason: label };
    }
  }
  return { risk: "medium", reason: "no read-only or side-effect signal; defaulting to medium" };
}

export interface ToolConnector {
  listTools(): Promise<Tool[]>;
  close(): Promise<void>;
}

export type ToolConnectorFactory = (command: string, args: string[]) => Promise<ToolConnector>;

export const stdioToolConnector: ToolConnectorFactory = async (command, args) => {
  const client = new Client({ name: "agentshield-init", version: "0.2.0" });
  const transport = new StdioClientTransport({ command, args, stderr: "inherit" });
  await client.connect(transport);
  return {
    async listTools(): Promise<Tool[]> {
      const result = await client.listTools();
      return result.tools;
    },
    async close(): Promise<void> {
      await client.close();
    },
  };
};

export interface GeneratedPolicy {
  yaml: string;
  toolCount: number;
  highRiskCount: number;
}

/** Policy discovery output with the manifest scan and pin generated from tools/list. */
export interface GeneratedDiscovery extends GeneratedPolicy {
  manifestScan: ManifestScan;
  manifestPin: ManifestPin;
}

function primitiveType(value: unknown): "string" | "number" | "boolean" | undefined {
  if (value === "string" || value === "number" || value === "boolean") return value;
  if (value === "integer") return "number";
  return undefined;
}

function safeComment(value: string): string {
  return value.replace(/[\r\n]+/gu, " ").replace(/#/gu, "\\#");
}

export function generatePolicy(tools: Tool[], agentId: string): GeneratedPolicy {
  if (tools.length === 0) throw new Error("The MCP server returned no tools");
  const seen = new Set<string>();
  for (const tool of tools) {
    if (seen.has(tool.name)) throw new Error(`MCP server returned duplicate tool name: ${tool.name}`);
    seen.add(tool.name);
  }

  const toolYaml: string[] = [];
  let highRiskCount = 0;
  for (const tool of tools) {
    const classification = classifyToolRisk(tool);
    const schema = tool.inputSchema as { properties?: Record<string, unknown> } | undefined;
    const properties = schema?.properties ?? {};
    const args: Record<string, Record<string, unknown>> = {};
    const argComments: string[] = [];
    for (const [name, raw] of Object.entries(properties)) {
      if (typeof raw !== "object" || raw === null) continue;
      const property = raw as Record<string, unknown>;
      const type = primitiveType(property.type);
      if (type === undefined) {
        argComments.push(`          # ${safeComment(name)} has a non-primitive schema; policy constraints cannot express it.`);
        continue;
      }
      const constraint: Record<string, unknown> = { type };
      if (property.enum !== undefined && Array.isArray(property.enum) && property.enum.every((item) => typeof item === "string" || typeof item === "number" || typeof item === "boolean")) {
        constraint.enum = property.enum;
      }
      if (type === "string") {
        constraint.max_length = typeof property.maxLength === "number" && Number.isInteger(property.maxLength) && property.maxLength >= 0
          ? property.maxLength
          : 2000;
      }
      if (type === "number") {
        if (typeof property.minimum === "number") constraint.min = property.minimum;
        if (typeof property.maximum === "number") constraint.max = property.maximum;
      }
      args[name] = constraint;
      if (property.type === "string" && (/(?:^|[_-])(?:to|email|recipient)(?:$|[_-])/iu.test(name) || /(?:to|email|recipient)[A-Z]/u.test(name))) {
        argComments.push(`          # ${safeComment(name)}: add domain_allowlist: ["example.com"] to restrict recipients.`);
      }
      if (property.type === "string" && /(?:path|file|directory|folder|filepath)/iu.test(name)) {
        argComments.push(`          # ${safeComment(name)}: add path_prefix: "./" to restrict filesystem access.`);
      }
    }

    if (classification.risk === "high") highRiskCount += 1;
    toolYaml.push(`      # risk: ${classification.risk} — reason: ${safeComment(classification.reason)}`);
    toolYaml.push(`      ${JSON.stringify(tool.name)}:`);
    toolYaml.push(`        allow: true`);
    toolYaml.push(`        risk: ${classification.risk}`);
    if (classification.risk === "high") toolYaml.push("        approval: required");
    if (Object.keys(args).length > 0) {
      toolYaml.push("        args:");
      for (const comment of argComments) toolYaml.push(comment);
      const serializedArgs = stringify(args, { indent: 2, lineWidth: 0 }).trimEnd();
      toolYaml.push(...serializedArgs.split("\n").map((line) => `          ${line}`));
    } else if (argComments.length > 0) {
      toolYaml.push(...argComments);
    }
  }

  const highNames = tools.filter((tool) => classifyToolRisk(tool).risk === "high").map((tool) => JSON.stringify(tool.name));
  const yaml = [
    "# AgentShield least-privilege policy generated from MCP tools/list.",
    "# Review the risk labels and fill in domain_allowlist/path_prefix placeholders before production use.",
    "# Arguments with unsupported object/array schemas remain denied unless you explicitly add allow_extra_args: true.",
    "version: 1",
    "defaults:",
    "  redact_pii_in_results: true",
    "  fail_mode: closed",
    "agents:",
    `  ${JSON.stringify(agentId)}:`,
    "    tools:",
    ...toolYaml,
    "    after_untrusted_content:",
    "      mode: block",
    `      tools: [${highNames.join(", ")}]`,
    "    budget:",
    "      calls_per_minute: 30",
    "      calls_per_day: 2000",
    "exfil:",
    "  allowed_domains: []",
    "",
  ].join("\n");
  loadPolicy(yaml);
  return { yaml, toolCount: tools.length, highRiskCount };
}

export async function discoverPolicy(
  commandLine: string,
  agentId: string,
  connectorFactory: ToolConnectorFactory = stdioToolConnector,
  timeoutMs = 20_000,
): Promise<GeneratedDiscovery> {
  const parsed = parseCommandLine(commandLine);
  const connector = await connectorFactory(parsed.command, parsed.args);
  try {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tools = await Promise.race([
      connector.listTools(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`MCP tools/list timed out after ${timeoutMs / 1000} seconds`)), timeoutMs);
      }),
    ]).finally(() => {
      if (timer !== undefined) clearTimeout(timer);
    });
    const manifestScan = scanToolDefinitions(tools, { server: parsed.command });
    const manifestPin = pinManifest(tools, parsed.command);
    const generated = generatePolicy(tools, agentId);
    return { ...generated, manifestScan, manifestPin };
  } finally {
    await connector.close();
  }
}

/** Write a generated manifest pin while honoring the init command's overwrite setting. */
export async function writeManifestPinFile(path: string, pin: ManifestPin, force: boolean): Promise<void> {
  if (!force) {
    try {
      await access(path, constants.F_OK);
      throw new Error(`Refusing to overwrite ${path}; pass --force to replace it`);
    } catch (error: unknown) {
      if (error instanceof Error && error.message.startsWith("Refusing to overwrite")) throw error;
      if (typeof error === "object" && error !== null && "code" in error && error.code !== "ENOENT") throw error;
    }
  }
  await writeFile(path, `${JSON.stringify(pin, null, 2)}\n`, "utf8");
}
