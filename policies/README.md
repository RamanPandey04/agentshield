# Policy templates

These starter policies are validated by `loadPolicy` in the CLI test suite. Copy one with
`agentshield init --template <name> --out policy.yaml`, then adjust tool names, argument constraints,
domains, budgets, and approval rules for your MCP server.

| Template | Intended use | Main controls |
| --- | --- | --- |
| `support-bot.yaml` | Customer support | Read lookups, bounded email recipients, approval for email and payment links |
| `coding-agent.yaml` | Repository work | Project-local paths, tests allowed, approval for command execution, push, and merge |
| `browser-agent.yaml` | Browser automation | Search/fetch allowed, approval for form submission and purchase, empty exfil domain list |
| `readonly.yaml` | Retrieval-only agent | Explicit read tools and no write capability |

## Automatic tool risk rules

`agentshield init --mcp` applies the first matching rule below to the tool name and description. Tool-name
matches run before description matches. Anything not matched defaults to medium so a newly discovered tool
does not silently become low risk.

| Risk | Tool-name rule | Description rule | Examples |
| --- | --- | --- | --- |
| High | Begins with `send_`, `pay_`, `delete_`, `write_`, `exec_`, `execute_`, `transfer_`, `refund_`, `email_`, `post_`, `push_`, `merge_`, `publish_`, or `run_`; or `create_payment_*`, `create_invoice_*`, `create_charge_*`, or `create_transaction_*` | Contains a send/pay/delete/remove/write/execute/run/transfer/refund/email/post/push/merge/publish/submit/purchase action; or describes creating an external payment, charge, invoice, transaction, account, user, order, or post | `send_email`, `delete_draft`, `create_payment_link` |
| Medium | Begins with `update_`, `create_`, or `upload_` | Indicates an in-system update, create, upload, write, save, or modify operation; unmatched tools also default to medium | `create_issue`, `update_profile` |
| Low | Begins with `read_`, `get_`, `list_`, `search_`, `fetch_`, `lookup_`, or `describe_` | Indicates read-only, retrieval, lookup, listing, search, fetch, or description | `get_payment_status`, `list_emails` |

Risk labels are heuristics for review, not a substitute for inspecting a server's tools. High-risk tools are
generated with required approval and blocked after untrusted content. Generated recipient and path constraints
include commented placeholders for a maintainer to fill in.
