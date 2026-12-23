import { readFile } from "node:fs/promises";
import { redact, Shield, type Policy, type Verdict } from "@agentshield-raman/core";
import { diffManifest, scanToolDefinitions, type ManifestFinding, type ManifestPin } from "@agentshield-raman/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface ProxyEvent {
  kind: "tool_call" | "tool_result" | "manifest";
  toolName: string;
  decision: Verdict["decision"];
  ruleIds: string[];
  score: number;
  latencyMs: number;
}

export interface ApprovalRequest {
  agentId: string;
  sessionId: string;
  toolName: string;
  reasons: string[];
  ruleIds: string[];
}

export interface ShieldedProxyOptions {
  upstream: Client;
  shield: Shield;
  policy: Policy;
  agentId: string;
  sessionId: string;
  trustOf?: (toolName: string) => "trusted" | "untrusted";
  onEvent?: (event: ProxyEvent) => void;
  onApprovalRequired?: (request: ApprovalRequest) => "approve" | "deny" | Promise<"approve" | "deny">;
  timeoutMs?: number;
  pinFile?: string;
}

const NON_TEXT_NOTE = "[AgentShield removed non-text content]";
const UPSTREAM_ERROR_NOTE = "[AgentShield upstream request failed]";

function emit(options: ShieldedProxyOptions, event: ProxyEvent): void {
  try {
    options.onEvent?.(event);
  } catch {
    // Event handlers must never interrupt the protected request path.
  }
}

function eventFromVerdict(kind: ProxyEvent["kind"], toolName: string, verdict: Verdict, startedAt: number): ProxyEvent {
  return {
    kind,
    toolName,
    decision: verdict.decision,
    ruleIds: [...new Set(verdict.findings.map((finding) => finding.ruleId))],
    score: verdict.score,
    latencyMs: Math.max(0, Date.now() - startedAt),
  };
}

function failedVerdict(ruleId: string, message: string): Verdict {
  return {
    decision: "block",
    findings: [{ detector: "policy", ruleId, severity: "critical", score: 1, message }],
    reasons: [message],
    taintSession: false,
    score: 1,
  };
}

function blockMessage(verdict: Verdict): string {
  const ruleIds = [...new Set(verdict.findings.map((finding) => finding.ruleId))];
  return `[AgentShield blocked tool call: ${ruleIds.join(", ") || "POLICY_BLOCK"}]`;
}

function approvalMessage(verdict: Verdict, denied: boolean): string {
  const reasons = verdict.reasons.length > 0 ? verdict.reasons.join("; ") : "policy requires approval";
  return `[AgentShield approval required${denied ? " (approval denied)" : ""}: ${reasons}]`;
}

function redactArgumentValues(value: unknown): unknown {
  if (typeof value === "string") {
    // Core's redactor returns a safe string and never returns matched values in findings.
    return redact(value).text;
  }
  if (Array.isArray(value)) return value.map(redactArgumentValues);
  if (value !== null && typeof value === "object") {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) result[key] = redactArgumentValues(item);
    return result;
  }
  return value;
}

function withTimeout<T>(operation: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error("upstream timeout")), timeoutMs);
  });
  return Promise.race([operation, timeout]).finally(() => {
    if (timer !== undefined) clearTimeout(timer);
  });
}

function isAllowed(policy: Policy, agentId: string, toolName: string): boolean {
  return policy.agents[agentId]?.tools[toolName]?.allow === true;
}

function isCallToolResult(value: unknown): value is CallToolResult {
  if (value === null || typeof value !== "object") return false;
  const candidate = value as Record<string, unknown>;
  return Array.isArray(candidate.content);
}

interface ManifestStatus {
  decision: "block" | "require_approval";
  findings: ManifestFinding[];
  message: string;
}

function isManifestPin(value: unknown): value is ManifestPin {
  if (value === null || typeof value !== "object") return false;
  const pin = value as Record<string, unknown>;
  if (pin.version !== 1 || typeof pin.server !== "string" || typeof pin.createdAt !== "string" || typeof pin.hash !== "string") return false;
  if (pin.tools === null || typeof pin.tools !== "object" || Array.isArray(pin.tools)) return false;
  return Object.entries(pin.tools as Record<string, unknown>).every(([name, hash]) => name.length > 0 && typeof hash === "string");
}

async function readPinFile(path: string): Promise<ManifestPin | undefined> {
  try {
    const text = await readFile(path, "utf8");
    const parsed: unknown = JSON.parse(text);
    if (!isManifestPin(parsed)) throw new Error("manifest pin has an invalid format");
    return parsed;
  } catch (error: unknown) {
    if (typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT") return undefined;
    throw error;
  }
}

function statusMessage(toolName: string, findings: readonly ManifestFinding[]): string {
  const codes = [...new Set(findings.map((finding) => finding.ruleId))];
  return `[AgentShield blocked tool '${toolName}': ${codes.join(", ") || "MANIFEST_BLOCK"}]`;
}

function manifestVerdict(status: ManifestStatus): Verdict {
  const score = status.findings.reduce((maximum, finding) => Math.max(maximum, finding.score), 0);
  return {
    decision: status.decision,
    findings: status.findings,
    reasons: [status.message],
    taintSession: false,
    score,
  };
}

/** Create a low-level MCP server that shields tools exposed by an upstream MCP client. */
export function createShieldedProxy(options: ShieldedProxyOptions): Server {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const server = new Server(
    { name: "agentshield-mcp-proxy", version: "0.1.0" },
    { capabilities: { tools: {} } },
  );
  let manifestStatuses = new Map<string, ManifestStatus>();

  const emitManifestStatus = (toolName: string, status: ManifestStatus): void => {
    const verdict = manifestVerdict(status);
    emit(options, eventFromVerdict("manifest", toolName, verdict, Date.now()));
  };

  const refreshManifest = async (tools: Array<{ name: string; [key: string]: unknown }>): Promise<void> => {
    const scan = scanToolDefinitions(tools, { server: "upstream" });
    const next = new Map<string, ManifestStatus>();
    for (const tool of scan.tools) {
      if (tool.decision === "block") {
        next.set(tool.name, { decision: "block", findings: tool.findings, message: statusMessage(tool.name, tool.findings) });
      } else if (tool.decision === "require_approval") {
        next.set(tool.name, { decision: "require_approval", findings: tool.findings, message: `Manifest review requires approval for tool '${tool.name}'` });
      }
    }

    if (options.pinFile !== undefined) {
      const pin = await readPinFile(options.pinFile);
      if (pin !== undefined) {
        const diff = diffManifest(pin, tools);
        for (const name of [...diff.added, ...diff.changed]) {
          const findings = diff.findings.filter((finding) => finding.path === `$.tools[${JSON.stringify(name)}]`);
          next.set(name, { decision: "block", findings, message: statusMessage(name, findings) });
        }
        for (const name of diff.removed) {
          const findings = diff.findings.filter((finding) => finding.path === `$.tools[${JSON.stringify(name)}]`);
          next.set(name, { decision: "block", findings, message: statusMessage(name, findings) });
        }
      }
    }
    manifestStatuses = next;
    for (const [toolName, status] of manifestStatuses) emitManifestStatus(toolName, status);
  };

  const listAllManifestTools = async (): Promise<Array<{ name: string; [key: string]: unknown }>> => {
    const tools: Array<{ name: string; [key: string]: unknown }> = [];
    let cursor: string | undefined;
    for (let page = 0; page < 1_000; page += 1) {
      const result = await withTimeout(options.upstream.listTools(cursor === undefined ? undefined : { cursor }, { timeout: timeoutMs, maxTotalTimeout: timeoutMs }), timeoutMs);
      tools.push(...result.tools);
      cursor = result.nextCursor;
      if (cursor === undefined) return tools;
    }
    throw new Error("upstream manifest exceeded the pagination limit");
  };

  server.setRequestHandler(ListToolsRequestSchema, async (request) => {
    try {
      const params = request.params?.cursor === undefined ? undefined : { cursor: request.params.cursor };
      const result = await withTimeout(
        options.upstream.listTools(params, { timeout: timeoutMs, maxTotalTimeout: timeoutMs }),
        timeoutMs,
      );
      const allTools = await listAllManifestTools();
      await refreshManifest(allTools);
      return {
        tools: result.tools.filter((tool) => isAllowed(options.policy, options.agentId, tool.name) && manifestStatuses.get(tool.name)?.decision !== "block"),
        ...(result.nextCursor === undefined ? {} : { nextCursor: result.nextCursor }),
      };
    } catch {
      // tools/list has no isError field; returning an empty list keeps the proxy alive and fails closed.
      return { tools: [] };
    }
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const args = request.params.arguments ?? {};
    const callStartedAt = Date.now();
    try {
      await refreshManifest(await listAllManifestTools());
    } catch {
      const failed = failedVerdict("MANIFEST_CHECK_FAILURE", "tool manifest could not be checked safely");
      emit(options, eventFromVerdict("tool_call", toolName, failed, callStartedAt));
      return { content: [{ type: "text", text: "[AgentShield blocked tool call: manifest check failed]" }], isError: true } satisfies CallToolResult;
    }
    const manifestStatus = manifestStatuses.get(toolName);
    if (manifestStatus?.decision === "block") {
      const blocked = manifestVerdict(manifestStatus);
      emit(options, eventFromVerdict("tool_call", toolName, blocked, callStartedAt));
      return { content: [{ type: "text", text: manifestStatus.message }], isError: true } satisfies CallToolResult;
    }
    if (manifestStatus?.decision === "require_approval") {
      let approved = false;
      try {
        approved = (await options.onApprovalRequired?.({
          agentId: options.agentId,
          sessionId: options.sessionId,
          toolName,
          reasons: [manifestStatus.message],
          ruleIds: [...new Set(manifestStatus.findings.map((finding) => finding.ruleId))],
        })) === "approve";
      } catch {
        approved = false;
      }
      if (!approved) {
        const review = manifestVerdict(manifestStatus);
        emit(options, eventFromVerdict("tool_call", toolName, review, callStartedAt));
        return { content: [{ type: "text", text: `[AgentShield approval required for '${toolName}']` }], isError: true } satisfies CallToolResult;
      }
    }
    let verdict: Verdict;
    try {
      verdict = await options.shield.checkToolCall({
        agentId: options.agentId,
        sessionId: options.sessionId,
        toolName,
        args,
      });
    } catch {
      verdict = failedVerdict("POLICY_CHECK_FAILURE", "tool call could not be checked safely");
    }
    emit(options, eventFromVerdict("tool_call", toolName, verdict, callStartedAt));

    if (verdict.decision === "block") {
      return { content: [{ type: "text", text: blockMessage(verdict) }], isError: true } satisfies CallToolResult;
    }

    if (verdict.decision === "require_approval") {
      let approved = false;
      try {
        approved = (await options.onApprovalRequired?.({
          agentId: options.agentId,
          sessionId: options.sessionId,
          toolName,
          reasons: [...verdict.reasons],
          ruleIds: [...new Set(verdict.findings.map((finding) => finding.ruleId))],
        })) === "approve";
      } catch {
        approved = false;
      }
      if (!approved) {
        return {
          content: [{ type: "text", text: approvalMessage(verdict, options.onApprovalRequired !== undefined) }],
          isError: true,
        } satisfies CallToolResult;
      }
    }

    let forwardedArgs = args;
    if (verdict.decision === "redact") {
      forwardedArgs = verdict.args ?? (redactArgumentValues(args) as Record<string, unknown>);
    }

    let upstreamResult: CallToolResult;
    try {
      const received = await withTimeout(
        options.upstream.callTool(
          { name: toolName, arguments: forwardedArgs },
          undefined,
          { timeout: timeoutMs, maxTotalTimeout: timeoutMs },
        ),
        timeoutMs,
      );
      if (!isCallToolResult(received)) throw new Error("upstream returned a task result");
      upstreamResult = received;
    } catch {
      const errorVerdict = failedVerdict("POLICY_UPSTREAM_ERROR", "upstream request failed or timed out");
      emit(options, eventFromVerdict("tool_result", toolName, errorVerdict, callStartedAt));
      return { content: [{ type: "text", text: UPSTREAM_ERROR_NOTE }], isError: true } satisfies CallToolResult;
    }

    let resultIsError = upstreamResult.isError === true;
    const removedNonText = upstreamResult.content.some((item) => item.type !== "text");
    const safeContent: CallToolResult["content"] = [];
    const trust = (() => {
      try {
        return options.trustOf?.(toolName) ?? "untrusted";
      } catch {
        return "untrusted";
      }
    })();

    for (const item of upstreamResult.content) {
      if (item.type !== "text") {
        safeContent.push({ type: "text", text: NON_TEXT_NOTE });
        continue;
      }
      const scanStartedAt = Date.now();
      let scan: Verdict;
      try {
        scan = await options.shield.scanToolResult({
          agentId: options.agentId,
          sessionId: options.sessionId,
          toolName,
          content: item.text,
          trust,
        });
      } catch {
        scan = failedVerdict("POLICY_RESULT_SCAN_FAILURE", "tool result could not be scanned safely");
      }
      emit(options, eventFromVerdict("tool_result", toolName, scan, scanStartedAt));
      if (scan.decision === "block") resultIsError = true;
      // Core's verdict.content is the single source of truth for what the model may see.
      const safeText = scan.content ?? "[AgentShield removed unscanned content]";
      safeContent.push({ ...item, text: safeText });
    }

    if (removedNonText) {
      resultIsError = true;
      emit(options, {
        kind: "tool_result",
        toolName,
        decision: "block",
        ruleIds: ["NON_TEXT_CONTENT_REMOVED"],
        score: 1,
        latencyMs: 0,
      });
    }
    if (upstreamResult.structuredContent !== undefined) {
      resultIsError = true;
      safeContent.push({ type: "text", text: NON_TEXT_NOTE });
      emit(options, {
        kind: "tool_result",
        toolName,
        decision: "block",
        ruleIds: ["NON_TEXT_CONTENT_REMOVED"],
        score: 1,
        latencyMs: 0,
      });
    }

    return { content: safeContent, isError: resultIsError } satisfies CallToolResult;
  });

  return server;
}
