# Proxy demo

The demo server exposes `lookup_order`, `send_email`, and `read_note`. `ORD-666` includes a prompt injection attempt, while `ORD-PII` contains a fake email address for testing result redaction. The email tool only returns a confirmation and does not send mail.

From the repository root, build the proxy package and launch the proxy with the demo server:

```sh
pnpm --filter @agentshield/mcp-proxy build
node apps/mcp-proxy/dist/cli.js --policy apps/mcp-proxy/examples/policy.demo.yaml --agent support-bot -- node --experimental-strip-types apps/mcp-proxy/examples/demo-server.ts
```

For Claude Desktop or another stdio MCP client, use the JSON configuration example in [`../README.md`](../README.md). Replace the repository paths with absolute paths on your machine. `read_note` is intentionally denied and hidden by the demo policy. After an untrusted order lookup, the demo policy blocks `send_email` for that session.
