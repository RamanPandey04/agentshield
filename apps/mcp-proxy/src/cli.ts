#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadPolicy, pinManifest, Shield, type ToolDefinition } from "@agentshield-raman/core";
import { createShieldedProxy } from "./proxy.js";

interface CliOptions {
  policyPath: string;
  agentId: string;
  sessionId: string;
  pinFile?: string;
  updatePin: boolean;
  command: string;
  commandArgs: string[];
}

function parseArgs(args: string[]): CliOptions {
  let policyPath: string | undefined;
  let agentId: string | undefined;
  let sessionId: string = randomUUID();
  let pinFile: string | undefined;
  let updatePin = false;
  let separator = -1;

  for (let index = 0; index < args.length; index += 1) {
    const value = args[index];
    if (value === "--") {
      separator = index;
      break;
    }
    if (value === "--policy") {
      policyPath = args[index + 1];
      index += 1;
    } else if (value === "--agent") {
      agentId = args[index + 1];
      index += 1;
    } else if (value === "--session") {
      sessionId = args[index + 1] ?? "";
      index += 1;
    } else if (value === "--pin") {
      pinFile = args[index + 1];
      index += 1;
    } else if (value === "--update-pin") {
      updatePin = true;
    } else {
      throw new Error(`Unknown option: ${value}`);
    }
  }

  if (separator < 0) throw new Error("Expected -- followed by the upstream command");
  const command = args[separator + 1];
  if (command === undefined || command.length === 0) throw new Error("Missing upstream command after --");
  if (policyPath === undefined || policyPath.length === 0) throw new Error("Missing --policy path");
  if (agentId === undefined || agentId.length === 0) throw new Error("Missing --agent id");
  if (sessionId.length === 0) throw new Error("Session id cannot be empty");
  if (pinFile !== undefined && pinFile.length === 0) throw new Error("Pin file path cannot be empty");
  if (updatePin && pinFile === undefined) throw new Error("--update-pin requires --pin <file>");

  return { policyPath, agentId, sessionId, ...(pinFile === undefined ? {} : { pinFile }), updatePin, command, commandArgs: args.slice(separator + 2) };
}

async function listAllTools(upstream: Client): Promise<ToolDefinition[]> {
  const tools: ToolDefinition[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 1_000; page += 1) {
    const result = await upstream.listTools(cursor === undefined ? undefined : { cursor });
    tools.push(...result.tools);
    cursor = result.nextCursor;
    if (cursor === undefined) return tools;
  }
  throw new Error("upstream manifest exceeded the pagination limit");
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  const policy = loadPolicy(await readFile(options.policyPath, "utf8"));
  const shield = new Shield({ policy });
  const upstreamTransport = new StdioClientTransport({
    command: options.command,
    args: options.commandArgs,
    stderr: "inherit",
  });
  const upstream = new Client({ name: "agentshield-mcp-proxy-upstream", version: "0.1.0" });
  await upstream.connect(upstreamTransport);

  if (options.updatePin && options.pinFile !== undefined) {
    const tools = await listAllTools(upstream);
    const pin = pinManifest(tools, options.command);
    await writeFile(options.pinFile, `${JSON.stringify(pin, null, 2)}\n`, "utf8");
  }

  const proxy = createShieldedProxy({
    upstream,
    shield,
    policy,
    agentId: options.agentId,
    sessionId: options.sessionId,
    ...(options.pinFile === undefined ? {} : { pinFile: options.pinFile }),
    onEvent: (event) => process.stderr.write(`${JSON.stringify(event)}\n`),
  });

  await proxy.connect(new StdioServerTransport());
}

try {
  await main();
} catch (error: unknown) {
  const message = error instanceof Error ? error.message : "startup failed";
  process.stderr.write(`agentshield-mcp: ${message}\n`);
  process.exitCode = 1;
}
