# AgentShield MCP Proxy

`@agentshield-raman/mcp` wraps an existing stdio MCP server. It checks every `tools/call` with `Shield.checkToolCall` before forwarding it, then scans each text result with `Shield.scanToolResult` before returning it to the MCP client.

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
pnpm --filter @agentshield-raman/mcp build
node apps/mcp-proxy/dist/cli.js \
  --policy ./apps/mcp-proxy/examples/policy.demo.yaml \
  --agent support-bot \
  -- \
  node --experimental-strip-types apps/mcp-proxy/examples/demo-server.ts
```

The proxy creates a random session UUID unless `--session <id>` is provided. Proxy audit events are emitted as JSON lines to stderr. Stdout is reserved for MCP stdio traffic.

## MCP tool poisoning, rug pulls and shadowing

The proxy scans every upstream tool definition, including its description, input and output schemas, defaults, enums, and annotations. Definitions with high confidence instruction, sensitive path, hidden text, cross-tool, or exfiltration findings are omitted from `tools/list` and rejected if called directly. Medium confidence findings require an approval hook before the call can proceed. Manifest events are written to stderr without including matched text.

Pin a reviewed tool manifest with `--pin <file>`. Once a pin exists, changed, added, or removed tools produce manifest events; changed and added tools are hidden and refused until the pin is reviewed and updated. To write the current upstream manifest as the new pin, run with `--update-pin`:

```sh
node apps/mcp-proxy/dist/cli.js --policy ./policy.yaml --agent support-bot \
  --pin ./policy.yaml.manifest.json --update-pin -- node server.js
```

Review the resulting JSON file before starting the proxy without `--update-pin`. The core API also provides `detectShadowing` for checking multiple server manifests for duplicate names, Unicode confusables, and descriptions that direct the model to another server's tool.

### MCP client configuration example

Use the built CLI as the client command and pass the upstream command after `--`:

```json
{
  "mcpServers": {
    "orders-shielded": {
      "command": "node",
      "args": [
        "C:/path/to/agentshield/apps/mcp-proxy/dist/cli.js",
        "--policy",
        "C:/path/to/agentshield/apps/mcp-proxy/examples/policy.demo.yaml",
        "--agent",
        "support-bot",
        "--",
        "node",
        "--experimental-strip-types",
        "C:/path/to/agentshield/apps/mcp-proxy/examples/demo-server.ts"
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
