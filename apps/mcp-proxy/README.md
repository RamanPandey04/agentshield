# AgentShield MCP Proxy

`agentshield-mcp` wraps an existing stdio MCP server. It checks every `tools/call` with `Shield.checkToolCall` before forwarding it, then scans each text result with `Shield.scanToolResult` before returning it to the MCP client.

## Architecture

```text
MCP client (agent host)
        │ stdio
        ▼
AgentShield MCP proxy ── policy filter + Shield checks/scans
        │ stdio
        ▼
Existing upstream MCP server
```

The proxy advertises only the MCP tools capability. It forwards `tools/list` after hiding tools that the selected agent's policy does not allow, and forwards allowed tool calls after checking them. Tool output text is scanned according to `trustOf`; output is untrusted by default, which also taints the session. Non-text and structured result content are removed and replaced with a safe text note.

## Usage

Build the workspace package, then run:

```sh
pnpm --filter @agentshield/mcp-proxy build
node apps/mcp-proxy/dist/cli.js \
  --policy ./apps/mcp-proxy/examples/policy.demo.yaml \
  --agent support-bot \
  -- \
  node --experimental-strip-types apps/mcp-proxy/examples/demo-server.ts
```

The proxy creates a random session UUID unless `--session <id>` is provided. Proxy audit events are emitted as JSON lines to stderr. Stdout is reserved for MCP stdio traffic.

### MCP client configuration example

Use the built CLI as the client command and pass the upstream command after `--`:

```json
{
  "mcpServers": {
    "orders-shielded": {
      "command": "node",
      "args": [
        "C:/path/to/agentshield-mcp/apps/mcp-proxy/dist/cli.js",
        "--policy",
        "C:/path/to/agentshield-mcp/apps/mcp-proxy/examples/policy.demo.yaml",
        "--agent",
        "support-bot",
        "--",
        "node",
        "--experimental-strip-types",
        "C:/path/to/agentshield-mcp/apps/mcp-proxy/examples/demo-server.ts"
      ]
    }
  }
}
```

## Limitations

- Stdio transport only.
- Tools only. Upstream resources, prompts, and other capabilities are not proxied or advertised.
- Approval requests are denied by default. The library exposes an `onApprovalRequired` hook; the CLI does not yet connect a real approval service.
- Upstream failures and timeouts return a generic error result so upstream exception details do not leak to the client.
