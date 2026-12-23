# AgentShield Quickstart

Pick the integration that matches your setup. Each path is designed to get a basic policy check running in
about five minutes. The packages are on npm (`@agentshield-raman/core`, `cli`, `mcp`, `judges`) and PyPI
(`agentshield-raman`); to work from this checkout instead, build with:

```sh
pnpm --filter @agentshield-raman/cli build
pnpm --filter @agentshield-raman/mcp build
```

To run the local CLI build, use:

```sh
pnpm --filter @agentshield-raman/cli build && node packages/cli/dist/cli.js
```

For the proxy, use `node apps/mcp-proxy/dist/cli.js` with the same arguments.

## A. Protect an MCP server in Claude Desktop, Cursor, or Claude Code

Generate a policy from the upstream server's advertised tools. This command starts the server, calls
`tools/list`, then closes it. High-risk tools get required approval and are blocked after untrusted content.

```sh
npx -y @agentshield-raman/cli init --mcp "npx -y @modelcontextprotocol/server-filesystem /path/to/project" --agent project-files --out policy.yaml
npx -y @agentshield-raman/cli check policy.yaml
npx -y @agentshield-raman/mcp --policy policy.yaml --agent project-files -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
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
        "-y", "@agentshield-raman/mcp", "--policy", "/absolute/path/policy.yaml", "--agent", "project-files", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/absolute/path/project"
      ]
    }
  }
}
```

Cursor uses the same `mcpServers` structure in its MCP settings. Claude Code can register the same command
and arguments with `claude mcp add --transport stdio project-files -- npx -y @agentshield-raman/mcp --policy
/absolute/path/policy.yaml --agent project-files -- npx -y @modelcontextprotocol/server-filesystem
/absolute/path/project`. Restart the host after changing its MCP configuration.

Use a different `--agent` value only if the policy contains that exact agent key. For a starter policy without
connecting to a server, run `npx -y @agentshield-raman/cli init --template coding-agent --out policy.yaml`.

## B. Use Shield in a TypeScript agent

Import `Shield` and `loadPolicy` from `@agentshield-raman/core`. Check a tool call before execution, then scan the
tool result before adding it to the model conversation:

```ts
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { loadPolicy, Shield } from "@agentshield-raman/core";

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

Shorter: wrap each tool once with `guardTool(shield, { agentId, sessionId, toolName }, execute)`; it throws
`AgentShieldBlockedError` instead of running a blocked call and returns the scanned result in its original shape
(works as the `execute` of a Vercel AI SDK `tool()`, an OpenAI Agents JS tool or a LangChain.js tool). Also call
`shield.checkUserInput` on the user's message, `shield.checkModelOutput` on the final answer (strips exfiltrating
images and links) and `shield.checkMemoryWrite` before saving anything to long-term memory.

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

## D. Guard tool arguments (shell, URLs, SQL, files, payments, email)

Declare guards per tool in the policy; `checkToolCall` runs them automatically:

```yaml
agents:
  coder:
    loop: { repeat_threshold: 5 }          # stop identical-call loops
    tools:
      run_shell:
        allow: true
        risk: high
        guards:
          - { type: command, arg: command, workspace_root: "." }   # curl | sh, rm -rf ~, key exfiltration
          - { type: package, arg: command }                         # typosquats, unknown indexes
      fetch:
        allow: true
        risk: medium
        guards: [{ type: url, arg: url }]                           # SSRF, cloud metadata, private IPs
```

Other guard types: `sql`, `path`, `payment` (UPI/IFSC, payee changes) and `message` (recipients, look-alike
domains). See [tool-argument-guards.md](tool-argument-guards.md) and [action-guards.md](action-guards.md).

## E. Claude Code

```sh
npx -y @agentshield-raman/cli hook claude-code --print-settings
```

Merge the printed `hooks` block into `.claude/settings.json`. Every Bash command, file edit and WebFetch is checked
before it runs. Details: [INTEGRATIONS.md](INTEGRATIONS.md#claude-code-hooks).

## F. Python agents

```sh
pip install agentshield-raman
```

```python
from agentshield import Shield, guarded_tool
shield = Shield("http://localhost:8787", os.environ["AGENTSHIELD_AGENT_KEY"])

@guarded_tool(shield, session_id="user-42")
def run_shell(command: str) -> str: ...
```

The Python client talks to the gateway (section C). LangChain/LangGraph: `from agentshield.langchain import shield_tools`.

## G. Test your policy before you ship

```sh
npx -y @agentshield-raman/cli redteam policy.yaml      # attacks every tool; exits 1 on a miss or a missing guard
npx -y @agentshield-raman/cli compliance policy.yaml   # OWASP LLM / Agentic, DPDP Act, EU AI Act mapping
npx -y @agentshield-raman/cli scan-rules .             # backdoored CLAUDE.md / AGENTS.md / .cursorrules
```

In CI, use the GitHub Action: `uses: RamanPandey04/agentshield@main` with `policy: policy.yaml`.
