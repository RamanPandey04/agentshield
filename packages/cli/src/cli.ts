#!/usr/bin/env node
import { access, readFile, writeFile } from "node:fs/promises";
import { constants } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Shield, loadPolicy, scanModelFile, type Policy, type Verdict } from "@agentshield-raman/core";
import { discoverPolicy } from "./init.js";
import { scanRulesDirectory } from "./scanRules.js";
import { formatRedteam, redteamPolicy } from "./redteam.js";
import { scanMcpPackage } from "./scanMcp.js";
import { complianceMatrix, formatCompliance } from "./compliance.js";
import { CLAUDE_CODE_SETTINGS, runClaudeCodeHook } from "./hook.js";

const VERSION = "0.3.0";
const TEMPLATE_NAMES = ["support-bot", "coding-agent", "browser-agent", "readonly"] as const;
type TemplateName = (typeof TEMPLATE_NAMES)[number];
type Trust = "trusted" | "untrusted";

const HELP = `AgentShield CLI ${VERSION}

Usage:
  agentshield init --mcp "<command line>" [--agent <id>] [--out policy.yaml] [--force]
  agentshield init --template <support-bot|coding-agent|browser-agent|readonly> [--out policy.yaml] [--force]
  agentshield check <policy.yaml>
  agentshield scan [file|-] [--policy policy.yaml] [--trust untrusted|trusted] [--json]
  agentshield scan-rules [dir]
  agentshield redteam <policy.yaml> [--agent <id>] [--json] [--fail-under <percent>] [--allow-gaps]
  agentshield scan-mcp <package-dir> [--json]
  agentshield scan-model <file...> [--json]
  agentshield compliance <policy.yaml> [--json] [--out report.md]
  agentshield hook claude-code [--allow-private] [--print-settings]   (reads the hook JSON on stdin)
  agentshield --help
  agentshield --version

MCP commands are split into executable and arguments without using a shell.
`;

interface CliIO {
  stdout(value: string): void;
  stderr(value: string): void;
  stdin(): AsyncIterable<string>;
}

const processIO: CliIO = {
  stdout: (value) => process.stdout.write(value),
  stderr: (value) => process.stderr.write(value),
  async *stdin() {
    for await (const chunk of process.stdin) yield typeof chunk === "string" ? chunk : chunk.toString("utf8");
  },
};

function valueAfter(args: string[], index: number, option: string): string {
  const value = args[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`${option} requires a value`);
  return value;
}

async function writePolicyFile(path: string, yaml: string, force: boolean): Promise<void> {
  if (!force) {
    try {
      await access(path, constants.F_OK);
      throw new Error(`Refusing to overwrite ${path}; pass --force to replace it`);
    } catch (error: unknown) {
      if (error instanceof Error && error.message.startsWith("Refusing to overwrite")) throw error;
      if (typeof error === "object" && error !== null && "code" in error && error.code !== "ENOENT") throw error;
    }
  }
  await writeFile(path, yaml, "utf8");
}

async function findTemplatePath(name: TemplateName): Promise<string> {
  const moduleDirectory = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(moduleDirectory, "../templates", `${name}.yaml`),
    resolve(moduleDirectory, "../../../policies", `${name}.yaml`),
    resolve(process.cwd(), "policies", `${name}.yaml`),
  ];
  for (const candidate of candidates) {
    try {
      await access(candidate, constants.R_OK);
      return candidate;
    } catch {
      // Try the path relative to the installed CLI package next.
    }
  }
  throw new Error(`Could not find policies/${name}.yaml; run this command from the repository root`);
}

async function initCommand(args: string[], io: CliIO): Promise<number> {
  let mcp: string | undefined;
  let template: string | undefined;
  let agent = "default";
  let out = "policy.yaml";
  let force = false;
  for (let index = 0; index < args.length; index += 1) {
    const option = args[index];
    if (option === "--mcp") mcp = valueAfter(args, index++, option);
    else if (option === "--template") template = valueAfter(args, index++, option);
    else if (option === "--agent") agent = valueAfter(args, index++, option);
    else if (option === "--out") out = valueAfter(args, index++, option);
    else if (option === "--force") force = true;
    else throw new Error(`Unknown init option: ${option}`);
  }
  if ((mcp === undefined) === (template === undefined)) throw new Error("Choose exactly one of --mcp or --template");
  let yaml: string;
  if (template !== undefined) {
    if (!TEMPLATE_NAMES.includes(template as TemplateName)) throw new Error(`Unknown template '${template}'. Choose: ${TEMPLATE_NAMES.join(", ")}`);
    yaml = await readFile(await findTemplatePath(template as TemplateName), "utf8");
    loadPolicy(yaml);
  } else {
    const generated = await discoverPolicy(mcp ?? "", agent);
    yaml = generated.yaml;
    io.stdout(`Discovered ${generated.toolCount} tools (${generated.highRiskCount} high risk).\n`);
  }
  loadPolicy(yaml);
  await writePolicyFile(out, yaml, force);
  io.stdout(`Wrote validated policy to ${out}\n`);
  return 0;
}

interface LintWarning {
  agent: string;
  message: string;
}

export function lintPolicy(policy: Policy): LintWarning[] {
  const warnings: LintWarning[] = [];
  for (const [agentId, agent] of Object.entries(policy.agents)) {
    const highTools = Object.entries(agent.tools).filter(([, tool]) => tool.risk === "high");
    for (const [toolName, tool] of highTools) {
      if (tool.approval !== "required") warnings.push({ agent: agentId, message: `high-risk tool '${toolName}' has no approval requirement` });
      if (agent.after_untrusted_content !== undefined && !agent.after_untrusted_content.tools.includes(toolName)) {
        warnings.push({ agent: agentId, message: `high-risk tool '${toolName}' is not covered by after_untrusted_content` });
      }
    }
    if (agent.after_untrusted_content === undefined) warnings.push({ agent: agentId, message: "agent has no after_untrusted_content rule" });
    if (policy.defaults.fail_mode === "open") warnings.push({ agent: agentId, message: "fail_mode is open" });
    const hasEmailOrUrlTool = Object.entries(agent.tools).some(([name]) => /(?:email|url|web|browser)/iu.test(name));
    if (hasEmailOrUrlTool && (policy.exfil?.allowed_domains.length ?? 0) === 0) {
      warnings.push({ agent: agentId, message: "exfil.allowed_domains is empty while email/URL tools are enabled" });
    }
  }
  return warnings;
}

function renderPolicySummary(policy: Policy): string {
  const lines = ["Agent         Tools  Low  Medium  High  Approval  After untrusted"];
  for (const [agentId, agent] of Object.entries(policy.agents)) {
    const entries = Object.entries(agent.tools);
    const low = entries.filter(([, tool]) => tool.risk === "low").length;
    const medium = entries.filter(([, tool]) => tool.risk === "medium").length;
    const high = entries.filter(([, tool]) => tool.risk === "high").length;
    const approvals = entries.filter(([, tool]) => tool.approval === "required").length;
    const untrusted = agent.after_untrusted_content === undefined ? "none" : `${agent.after_untrusted_content.mode}: ${agent.after_untrusted_content.tools.length} tools`;
    lines.push(`${agentId.padEnd(13)} ${String(entries.length).padStart(5)} ${String(low).padStart(4)} ${String(medium).padStart(7)} ${String(high).padStart(5)} ${String(approvals).padStart(9)}  ${untrusted}`);
  }
  return `${lines.join("\n")}\n`;
}

async function checkCommand(path: string, io: CliIO): Promise<number> {
  const policy = loadPolicy(await readFile(path, "utf8"));
  io.stdout(renderPolicySummary(policy));
  const warnings = lintPolicy(policy);
  if (warnings.length === 0) io.stdout("Lint: no warnings\n");
  else {
    io.stdout("Lint warnings:\n");
    for (const warning of warnings) io.stdout(`  - ${warning.agent}: ${warning.message}\n`);
  }
  return 0;
}

function scanPolicy(): Policy {
  return {
    version: 1,
    defaults: { redact_pii_in_results: true, fail_mode: "closed" },
    agents: { scanner: { tools: {} } },
    exfil: { allowed_domains: [] },
  };
}

export async function scanText(text: string, trust: Trust, policy: Policy = scanPolicy()): Promise<Verdict> {
  const shield = new Shield({ policy });
  return shield.scanToolResult({ agentId: "scanner", sessionId: "cli-scan", toolName: "scan", content: text, trust });
}

async function scanCommand(args: string[], io: CliIO): Promise<number> {
  let file: string | undefined;
  let policyPath: string | undefined;
  let trust: Trust = "untrusted";
  let json = false;
  for (let index = 0; index < args.length; index += 1) {
    const option = args[index];
    if (option === undefined) continue;
    if (option === "--policy") policyPath = valueAfter(args, index++, option);
    else if (option === "--trust") {
      const value = valueAfter(args, index++, option);
      if (value !== "trusted" && value !== "untrusted") throw new Error("--trust must be untrusted or trusted");
      trust = value;
    } else if (option === "--json") json = true;
    else if (option.startsWith("--")) throw new Error(`Unknown scan option: ${option}`);
    else if (file === undefined) file = option;
    else throw new Error("scan accepts only one input file");
  }
  const inputPath = file ?? "-";
  let text: string;
  if (inputPath === "-") {
    const chunks: string[] = [];
    for await (const chunk of io.stdin()) chunks.push(chunk);
    text = chunks.join("");
  } else {
    text = await readFile(inputPath, "utf8");
  }
  const policy = policyPath === undefined ? scanPolicy() : loadPolicy(await readFile(policyPath, "utf8"));
  const result = await scanText(text, trust, policy);
  if (json) io.stdout(`${JSON.stringify(result, null, 2)}\n`);
  else {
    io.stdout(`Decision: ${result.decision}\nScore: ${result.score}\n`);
    io.stdout(`Findings: ${result.findings.length === 0 ? "none" : result.findings.map((finding) => `${finding.ruleId} (${finding.severity})`).join(", ")}\n`);
    io.stdout(`Sanitised output:\n${result.content ?? ""}\n`);
  }
  return result.decision === "block" ? 2 : 0;
}

async function hookCommand(args: string[], io: CliIO): Promise<number> {
  if (args[0] !== "claude-code") throw new Error("Usage: agentshield hook claude-code [--allow-private] [--print-settings]");
  if (args.includes("--print-settings")) {
    io.stdout(`${JSON.stringify(CLAUDE_CODE_SETTINGS, null, 2)}\n`);
    return 0;
  }
  const chunks: string[] = [];
  for await (const chunk of io.stdin()) chunks.push(chunk);
  try {
    const outcome = await runClaudeCodeHook(chunks.join(""), { allowPrivate: args.includes("--allow-private") });
    if (outcome.stdout !== undefined) io.stdout(outcome.stdout);
    if (outcome.stderr !== undefined) io.stderr(outcome.stderr);
    return outcome.exitCode;
  } catch (error) {
    // Exit 2 makes Claude Code block the tool call: a security hook that crashed must not wave the call through.
    io.stderr(`AgentShield hook failed (${error instanceof Error ? error.message : "error"}); blocking to be safe.\n`);
    return 2;
  }
}

async function complianceCommand(args: string[], io: CliIO): Promise<number> {
  let policyPath: string | undefined;
  let out: string | undefined;
  let json = false;
  for (let index = 0; index < args.length; index += 1) {
    const option = args[index];
    if (option === undefined) continue;
    if (option === "--json") json = true;
    else if (option === "--out") out = valueAfter(args, index++, option);
    else if (option.startsWith("--")) throw new Error(`Unknown compliance option: ${option}`);
    else if (policyPath === undefined) policyPath = option;
    else throw new Error("compliance accepts only one policy file");
  }
  if (policyPath === undefined) throw new Error("Usage: agentshield compliance <policy.yaml> [--json] [--out report.md]");
  const rows = complianceMatrix(loadPolicy(await readFile(policyPath, "utf8")));
  const text = json ? `${JSON.stringify(rows, null, 2)}\n` : formatCompliance(rows, policyPath.replace(/\\/gu, "/").split("/").pop() ?? policyPath);
  if (out !== undefined) {
    await writeFile(out, text, "utf8");
    io.stdout(`Wrote ${out}\n`);
  } else io.stdout(text);
  return 0;
}

async function scanMcpCommand(args: string[], io: CliIO): Promise<number> {
  const json = args.includes("--json");
  const dirs = args.filter((arg) => arg !== "--json");
  if (dirs.length !== 1 || dirs[0]?.startsWith("--")) throw new Error("Usage: agentshield scan-mcp <package-dir> [--json]");
  const report = await scanMcpPackage(resolve(dirs[0] ?? "."));
  if (json) io.stdout(`${JSON.stringify(report, null, 2)}\n`);
  else {
    io.stdout(`Scanned ${report.files} files: ${report.decision.toUpperCase()}\n`);
    for (const item of report.findings) io.stdout(`  ${item.ruleId} (${item.severity}) ${item.file}: ${item.message}\n`);
  }
  return report.decision === "block" ? 2 : report.decision === "require_approval" ? 1 : 0;
}

async function scanModelCommand(args: string[], io: CliIO): Promise<number> {
  const json = args.includes("--json");
  const files = args.filter((arg) => arg !== "--json");
  if (files.length === 0) throw new Error("Usage: agentshield scan-model <file...> [--json]");
  let worst = 0;
  const results = [];
  for (const file of files) {
    // Model files can be gigabytes; pickles that matter are small, so very large non-zip files are read in full only up to 1 GiB.
    const result = scanModelFile(file, await readFile(file));
    results.push({ file, ...result });
    worst = Math.max(worst, result.decision === "block" ? 2 : result.decision === "require_approval" ? 1 : 0);
  }
  if (json) io.stdout(`${JSON.stringify(results, null, 2)}\n`);
  else for (const item of results) {
    io.stdout(`${item.decision.toUpperCase().padEnd(16)} ${item.format.padEnd(12)} ${item.file}\n`);
    for (const finding of item.findings) io.stdout(`    ${finding.ruleId}: ${finding.message}\n`);
  }
  return worst;
}

async function redteamCommand(args: string[], io: CliIO): Promise<number> {
  let policyPath: string | undefined;
  let agentId: string | undefined;
  let json = false;
  let failUnder = 100;
  let allowGaps = false;
  for (let index = 0; index < args.length; index += 1) {
    const option = args[index];
    if (option === undefined) continue;
    if (option === "--agent") agentId = valueAfter(args, index++, option);
    else if (option === "--json") json = true;
    else if (option === "--allow-gaps") allowGaps = true;
    else if (option === "--fail-under") {
      failUnder = Number(valueAfter(args, index++, option));
      if (!Number.isFinite(failUnder) || failUnder < 0 || failUnder > 100) throw new Error("--fail-under must be a percentage between 0 and 100");
    } else if (option.startsWith("--")) throw new Error(`Unknown redteam option: ${option}`);
    else if (policyPath === undefined) policyPath = option;
    else throw new Error("redteam accepts only one policy file");
  }
  if (policyPath === undefined) throw new Error("Usage: agentshield redteam <policy.yaml> [--agent <id>] [--json] [--fail-under <percent>] [--allow-gaps]");
  const policy = loadPolicy(await readFile(policyPath, "utf8"));
  const agents = agentId === undefined ? Object.keys(policy.agents) : [agentId];
  const reports = [];
  for (const id of agents) reports.push(await redteamPolicy(policy, id));
  if (json) io.stdout(`${JSON.stringify(reports, null, 2)}\n`);
  else for (const report of reports) io.stdout(formatRedteam(report));
  // CI gate: exit 1 when any agent stops fewer attacks than --fail-under percent, or (unless --allow-gaps) when a
  // tool that looks like a shell/URL/SQL/file/payment/message tool has no matching guard.
  return reports.some((report) => report.attackStopRate * 100 < failUnder || (!allowGaps && report.gaps.length > 0)) ? 1 : 0;
}

async function scanRulesCommand(args: string[], io: CliIO): Promise<number> {
  if (args.length > 1) throw new Error("Usage: agentshield scan-rules [dir]");
  const directory = args[0] ?? process.cwd();
  const summary = await scanRulesDirectory(directory);
  io.stdout(`Scanned ${summary.scanned} rules files; ${summary.blocked} blocked; ${summary.skipped} oversized.\n`);
  for (const item of summary.results) {
    io.stdout(`${item.result.decision.toUpperCase()} ${item.path}\n`);
    for (const finding of item.result.findings) io.stdout(`  ${finding.ruleId} (${finding.severity}): ${finding.message}\n`);
  }
  return summary.blocked > 0 ? 1 : 0;
}

export async function runCli(args: string[], io: CliIO = processIO): Promise<number> {
  const [command, ...rest] = args;
  if (command === undefined || command === "--help" || command === "-h" || command === "help") {
    io.stdout(HELP);
    return 0;
  }
  if (command === "--version" || command === "-v" || command === "version") {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (command === "init") return initCommand(rest, io);
  if (command === "check") {
    const path = rest[0];
    if (path === undefined || rest.length !== 1) throw new Error("Usage: agentshield check <policy.yaml>");
    return checkCommand(path, io);
  }
  if (command === "scan") return scanCommand(rest, io);
  if (command === "scan-rules") return scanRulesCommand(rest, io);
  if (command === "redteam") return redteamCommand(rest, io);
  if (command === "scan-mcp") return scanMcpCommand(rest, io);
  if (command === "compliance") return complianceCommand(rest, io);
  if (command === "hook") return hookCommand(rest, io);
  if (command === "scan-model") return scanModelCommand(rest, io);
  throw new Error(`Unknown command: ${command}\nRun agentshield --help for usage.`);
}

const invokedPath = process.argv[1];
if (invokedPath !== undefined && import.meta.url === pathToFileURL(resolve(invokedPath)).href) {
  try {
    process.exitCode = await runCli(process.argv.slice(2));
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : "command failed";
    process.stderr.write(`agentshield: ${message}\n`);
    if (process.env.DEBUG === "agentshield" && error instanceof Error && error.stack !== undefined) process.stderr.write(`${error.stack}\n`);
    process.exitCode = 1;
  }
}
