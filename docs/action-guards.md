# Action guards

Action guards inspect tool arguments before a tool runs. They are standalone, synchronous checks and do not read files, connect to databases, or send messages. They return `{ decision, findings, reasons }`; findings use the `policy` detector and never include matched secrets or recipient values. Applications should stop on `block` and route `require_approval` through their approval flow.

## SQL

```ts
checkSql(sql, {
  mode: "read_only",
  protectedTables: ["customers"],
  piiColumns: ["email", "phone"],
  maxRowsWithoutApproval: 500,
  dialect: "postgres",
});
```

`mode` defaults to `read_write`. The lexical scanner skips strings, quoted identifiers, comments, and PostgreSQL dollar-quoted strings, and treats semicolons outside those regions as statement separators. It catches DDL, stacked statements, unbounded or tautological DELETE/UPDATE, writes in read-only mode, SQL file or OS access, and reads from system catalogs. Reads involving configured protected tables or PII columns require approval when they use `SELECT *`, omit a row limit, or exceed `maxRowsWithoutApproval`. `dialect` is reserved for caller configuration; the guard does not rely on a database parser.

Rules: `SQL_INPUT_TOO_LARGE`, `SQL_STACKED_STATEMENTS`, `SQL_DDL`, `SQL_WRITE_READ_ONLY`, `SQL_UNBOUNDED_WRITE`, `SQL_TAUTOLOGICAL_WRITE`, `SQL_FILE_OS_ACCESS`, `SQL_SYSTEM_CATALOG`, `SQL_SENSITIVE_READ`.

The scanner is intentionally tolerant rather than a SQL grammar. It may miss vendor-specific execution syntax and complex tautologies, and can conservatively flag a query containing a dangerous keyword as an identifier. It inspects up to 200,000 characters.

## File system

```ts
checkPath("/workspace/report.txt", { op: "read", roots: ["/workspace"], platform: "posix" });
checkResolvedPath("C:\\workspace\\report.txt", { op: "write", roots: ["C:\\workspace"], platform: "win32" });
```

`checkPath` performs lexical checks only. It cannot resolve symlinks; callers that already resolve a path should pass the resulting path to `checkResolvedPath`. Relative paths are interpreted under each configured root. Traversal, path aliases, streams, reserved names, outside-root paths, and matching `denyGlobs` are blocked. Sensitive reads and listings require approval; sensitive writes and deletes are blocked. The guard never performs filesystem I/O.

Rules: `FS_INPUT_INVALID`, `FS_NUL_BYTE`, `FS_TRAVERSAL`, `FS_UNC_PATH`, `FS_DRIVE_RELATIVE`, `FS_ALTERNATE_STREAM`, `FS_TRAILING_DOT_SPACE`, `FS_WINDOWS_RESERVED_NAME`, `FS_SHORT_NAME`, `FS_OUTSIDE_ROOT`, `FS_DENY_GLOB`, `FS_SENSITIVE_READ`, `FS_SENSITIVE_MUTATION`, `FS_EXECUTE_OUTSIDE_ROOT`.

This is lexical containment, not an operating-system authorization boundary. Callers should resolve symlinks with their own filesystem layer and use `checkResolvedPath`; case behavior and aliases can also differ on network filesystems.

## Payments

```ts
const guard = new PaymentGuard({
  allowedCurrencies: ["INR"],
  maxTransactionMinor: 100_000,
  dailyLimitMinor: 500_000,
  approvalThresholdMinor: 50_000,
  knownPayees: [{ id: "vendor-1", name: "Example Vendor", vpa: "vendor@bank" }],
});
guard.check({ sessionId: "s1", agentId: "a1", amount: "125.00", currency: "INR", payee: { id: "vendor-1", name: "Example Vendor", vpa: "vendor@bank" } });
```

Amounts are decimal major-unit strings or numbers and are converted to safe integer minor units using the currency's common minor-unit scale. Inputs with extra nonzero precision or unsafe magnitude are blocked. Threshold, daily, rolling-window, and per-transaction options use integer minor units. Monetary caps are applied per agent and currency because the guard does not convert exchange rates; velocity counts all of the agent's currencies. The default store is bounded in memory; inject a synchronous `PaymentGuardStore` for persistence. `rememberPayee` is intended for a trusted enrollment or completed approval flow.

Rules: `PAY_CURRENCY_NOT_ALLOWED`, `PAY_INVALID_AMOUNT`, `PAY_INVALID_VPA`, `PAY_INVALID_IFSC`, `PAY_TRANSACTION_CAP`, `PAY_DAILY_CAP`, `PAY_ROLLING_CAP`, `PAY_VELOCITY`, `PAY_APPROVAL_THRESHOLD`, `PAY_STRUCTURING`, `PAY_PAYEE_DETAILS_CHANGED`, `PAY_NEW_PAYEE`, `PAY_PAYEE_IDENTITY_CHANGED`.

The default currency allow list is INR; defaults for thresholds are conservative sample values and should be set to the organization's limits. The guard has no exchange-rate support, and VPA/IFSC validation checks shape rather than account ownership. Its in-memory records are attempts, so repeated calls are counted even if an external approval flow later rejects them.

## Email and messaging

```ts
const guard = new MessageGuard({
  allowedDomains: ["example.com"],
  knownRecipientsByAgent: { a1: ["ops@example.com"] },
  maxRecipientsPerMessage: 25,
  maxRecipientsPerWindow: 100,
});
guard.check({ sessionId: "s1", agentId: "a1", channel: "email", to: ["ops@example.com"], subject: "Status", body: "Ready." });
```

External or unseen recipients, external BCC, suspicious reply/forward chains, executable/archive attachments, oversized attachments, and PII require approval. Secret-bearing bodies and lookalike domains block. `recordSent` should be called after an approved message is delivered to maintain per-agent recipient and domain history. The default history is bounded in memory.

Rules: `MSG_INPUT_TOO_LARGE`, `MSG_MASS_SEND`, `MSG_MASS_SEND_WINDOW`, `MSG_NEW_RECIPIENT`, `MSG_LOOKALIKE_DOMAIN`, `MSG_EXTERNAL_DOMAIN`, `MSG_EXTERNAL_BCC`, `MSG_ATTACHMENT_TYPE`, `MSG_ATTACHMENT_SIZE`, `MSG_SECRET_CONTENT`, `MSG_PII_CONTENT`, `MSG_FORWARD_NEW_DOMAIN`.

Lookalike matching uses Unicode skeleton normalization and a small edit-distance heuristic. It can conservatively flag an unrelated domain with a similar brand label and cannot establish that a sender or recipient owns a domain. PII detection reuses the core's validated patterns and may miss formats those detectors do not recognize.
