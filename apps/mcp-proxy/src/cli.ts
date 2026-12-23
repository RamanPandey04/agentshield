#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadPolicy, Shield } from "@agentshield-raman/core";
import { createShieldedProxy } from "./proxy.js";

interface CliOptions {
  policyPath: string;
  agentId: string;
  sessionId: string;
  command: string;
  commandArgs: string[];
}

function parseArgs(args: string[]): CliOptions {
  let policyPath: string | undefined;
  let agentId: string | undefined;
  let sessionId: string = randomUUID();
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

  return { policyPath, agentId, sessionId, command, commandArgs: args.slice(separator + 2) };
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

  const proxy = createShieldedProxy({
    upstream,
    shield,
    policy,
    agentId: options.agentId,
    sessionId: options.sessionId,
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
