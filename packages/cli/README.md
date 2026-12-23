# AgentShield CLI

`agentshield` builds a starter policy from an MCP server, validates an existing policy, and scans text using
the local regex and heuristic detectors in `@agentshield-raman/core`.

## Commands

```sh
agentshield init --mcp "npx -y @modelcontextprotocol/server-filesystem ./project" --agent project --out policy.yaml
agentshield init --template coding-agent --out policy.yaml
agentshield check policy.yaml
agentshield scan result.txt --policy policy.yaml --trust untrusted
cat result.txt | agentshield scan - --json
agentshield redteam policy.yaml [--agent id] [--fail-under 100] [--allow-gaps]   # attack your policy
agentshield compliance policy.yaml [--out report.md]                             # OWASP / DPDP / EU AI Act mapping
agentshield scan-rules [dir]                                                     # backdoored agent rules files
agentshield scan-mcp <package-dir>                                               # MCP server package, before install
agentshield scan-model model.pt                                                  # pickle / PyTorch payloads
agentshield hook claude-code [--print-settings]                                  # Claude Code PreToolUse/PostToolUse hook
```

`init --mcp` tokenises the command line without a shell, starts the MCP server over stdio, requests
`tools/list` (20 second timeout), closes the server, and validates the generated policy before writing.
Existing files are preserved unless `--force` is passed. The default output is `policy.yaml`, and the default
agent id is `default`.

`check` prints per-agent risk counts and lints missing high-risk approvals, high-risk tools omitted from
`after_untrusted_content`, open fail mode, and empty exfil allow-lists with email or URL-named tools. Invalid
policy YAML or schema exits with status 1. `scan` defaults to untrusted input and exits 2 when the result is
blocked; allow and redact exit 0. It does not call a network service.

## Automatic risk classification

The first matching rule wins. Tool-name rules run first, then description rules. A tool that does not match
defaults to medium. See [the full table and examples](../../policies/README.md).

| Risk | Rule summary |
| --- | --- |
| High | Name starts with a side-effect verb (`send_`, `delete_`, `exec_`, `transfer_`, `refund_`, `push_`, `merge_`, `publish_`, `run_`, etc.); payment creation; description indicates a side effect |
| Medium | Name starts with `update_`, `create_`, or `upload_`; description indicates an in-system write; otherwise default |
| Low | Name starts with `read_`, `get_`, `list_`, `search_`, `fetch_`, `lookup_`, or `describe_`; description indicates read-only access |

All generated tools have `allow: true`. High-risk tools also require approval and are blocked after untrusted
content. String properties get their declared `maxLength` or a 2000-character limit; number and integer
properties keep declared minimum and maximum values; supported enums are copied. Recipient and path properties get commented
`domain_allowlist` and `path_prefix` placeholders. Policy constraints cannot express array/object schemas, so
those arguments remain denied unless a policy author explicitly opts into `allow_extra_args: true`.

## Templates

Templates live in the repository `policies/` directory and are packaged with the CLI build. The available
names are `support-bot`, `coding-agent`, `browser-agent`, and `readonly`. Review placeholders and adjust each
template to match the actual upstream tool names and your own boundaries.

See [Quickstart](../../docs/QUICKSTART.md) for MCP host, TypeScript, and HTTP gateway setup.
