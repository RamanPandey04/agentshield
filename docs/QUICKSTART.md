# AgentShield Quickstart

Pick the integration that matches your setup. Each path is designed to get a basic policy check running in
about five minutes. npm packages are **coming soon**. From this checkout, build them with:

```sh
pnpm --filter agentshield build
pnpm --filter agentshield-mcp build
```

Then replace `npx agentshield ...` below with the local equivalent:

```sh
pnpm --filter agentshield build && node packages/cli/dist/cli.js
```

For the proxy, use `node apps/mcp-proxy/dist/cli.js` with the same arguments.

## A. Protect an MCP server in Claude Desktop, Cursor, or Claude Code

Generate a policy from the upstream server's advertised tools. This command starts the server, calls
`tools/list`, then closes it. High-risk tools get required approval and are blocked after untrusted content.

```sh
npx agentshield init --mcp "npx -y @modelcontextprotocol/server-filesystem /path/to/project" --agent project-files --out policy.yaml
npx agentshield check policy.yaml
npx agentshield-mcp --policy policy.yaml --agent project-files -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
```

Review `policy.yaml` and fill in commented `domain_allowlist` and `path_prefix` placeholders. The proxy runs
as the MCP server process and starts its upstream after `--`.

Claude Desktop config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "project-files": {
      "command": "npx",
      "args": [
        "-y", "agentshield-mcp", "--policy", "/absolute/path/policy.yaml", "--agent", "project-files", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/absolute/path/project"
      ]
    }
  }
}
```

Cursor uses the same `mcpServers` structure in its MCP settings. Claude Code can register the same command
and arguments with `claude mcp add --transport stdio project-files -- npx -y agentshield-mcp --policy
/absolute/path/policy.yaml --agent project-files -- npx -y @modelcontextprotocol/server-filesystem
/absolute/path/project`. Restart the host after changing its MCP configuration.

Use a different `--agent` value only if the policy contains that exact agent key. For a starter policy without
connecting to a server, run `npx agentshield init --template coding-agent --out policy.yaml`.

## B. Use Shield in a TypeScript agent

Import `Shield` and `loadPolicy` from `@agentshield/core`. Check a tool call before execution, then scan the
tool result before adding it to the model conversation:

```ts
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { loadPolicy, Shield } from "@agentshield/core";

const policy = loadPolicy(await readFile("policy.yaml", "utf8"));
const shield = new Shield({ policy });
const agentId = "support-bot";
const sessionId = randomUUID();
const calls = [{ toolName: "lookup_order", args: { order_id: "A-123" } }];
const runLookup = async (args: Record<string, unknown>) => ({ order_id: args.order_id, status: "packed" });
const conversation: Array<{ role: "tool"; content: string }> = [];
for (const { toolName, args } of calls) {
  const gate = await shield.checkToolCall({ agentId, sessionId, toolName, args });
  if (gate.decision !== "allow") throw new Error(`Tool call ${gate.decision}: ${gate.reasons.join(", ")}`);
  const rawResult = await runLookup(args);
  const checked = await shield.scanToolResult({ agentId, sessionId, toolName, content: JSON.stringify(rawResult) ?? "null", trust: "untrusted" });
  if (checked.decision === "block") throw new Error(`Tool result blocked: ${checked.reasons.join(", ")}`);
  conversation.push({ role: "tool", content: checked.content ?? "" });
}
```

Your agent loop owns the tool execution and conversation array. Handle `require_approval` by sending the
call to your approval flow; do not execute it until approved. `Shield` uses local regex and heuristic checks and
does not make network calls unless you supply an optional judge.

## C. Protect calls through the HTTP gateway

The Docker Compose gateway exposes `/v1/tool-calls/check` and `/v1/tool-results/scan`. Copy `.env.example` to
`.env`, replace the placeholder secrets, then start the stack:

```sh
docker compose up --build -d
```

The example compose policy has a `support-bot` agent. Put its `support-bot:<key>` value from `.env` in
`AGENT_KEY` and keep the key at least 24 characters:

```sh
export AGENT_KEY='replace-with-your-support-bot-key-at-least-24-chars'
curl -X POST http://localhost:8787/v1/tool-calls/check \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"sessionId":"quickstart-1","toolName":"lookup_order","args":{}}'
curl -X POST http://localhost:8787/v1/tool-results/scan \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Content-Type: application/json' \
  -d '{"sessionId":"quickstart-1","toolName":"lookup_order","content":"Order A-123 is ready","trust":"untrusted"}'
```

Python `requests` example:

```python
import os
import requests

base = "http://localhost:8787"
headers = {"Authorization": f"Bearer {os.environ['AGENT_KEY']}"}
check = requests.post(
    f"{base}/v1/tool-calls/check",
    headers=headers,
    json={"sessionId": "quickstart-1", "toolName": "lookup_order", "args": {}},
    timeout=10,
)
check.raise_for_status()
print(check.json())
scan = requests.post(
    f"{base}/v1/tool-results/scan",
    headers=headers,
    json={"sessionId": "quickstart-1", "toolName": "lookup_order", "content": "Order A-123 is ready", "trust": "untrusted"},
    timeout=10,
)
scan.raise_for_status()
print(scan.json())
```

The gateway verifies the bearer token against the configured agent and enforces budgets and audit logging. To
use another agent, add its policy entry and matching `agentId:key` to `AGENTSHIELD_AGENT_KEYS`.
