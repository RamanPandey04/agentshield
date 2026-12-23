import { redact, Shield, type Policy, type Verdict } from "@agentshield-raman/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export interface ProxyEvent {
  kind: "tool_call" | "tool_result";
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

/** Create a low-level MCP server that shields tools exposed by an upstream MCP client. */
export function createShieldedProxy(options: ShieldedProxyOptions): Server {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const server = new Server(
    { name: "agentshield-mcp-proxy", version: "0.1.0" },
    { capabilities: { tools: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async (request) => {
    try {
      const params = request.params?.cursor === undefined ? undefined : { cursor: request.params.cursor };
      const result = await withTimeout(
        options.upstream.listTools(params, { timeout: timeoutMs, maxTotalTimeout: timeoutMs }),
        timeoutMs,
      );
      return {
        tools: result.tools.filter((tool) => isAllowed(options.policy, options.agentId, tool.name)),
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
