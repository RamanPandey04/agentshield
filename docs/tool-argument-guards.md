# Tool argument guards

AgentShield v0.3 includes standalone checks for command, URL, and package-install arguments. Each returns:

```ts
type GuardResult = {
  decision: "allow" | "require_approval" | "block";
  findings: Finding[];
  reasons: string[];
};
```

The guards do not execute tools. URL inspection does not resolve or fetch hosts. Package registry access is optional and only occurs through a callback supplied by the caller. Options are plain JSON-friendly objects except for the injected callback.

## Commands

`checkCommand(command, opts?)` tokenizes shell separators and common quoting for POSIX shell, PowerShell, and cmd. It follows `sh -c`, `bash -c`, `powershell -Command`, `cmd /c`, `env`, `sudo`, `eval`, and `xargs` wrappers, command substitutions and backticks, and a bounded base64 decode path. Input scanning is capped at 200,000 characters, nesting at eight levels, and decoded inspection at three rounds.

`CommandGuardOptions`:

- `allow?: string[]`: executable names whose matching command segments are skipped.
- `deny?: string[]`: executable names that are blocked.
- `workspaceRoot?: string`: permits recursive forced removal of a relative child such as `./dist` or `node_modules`; root, parent, wildcard, absolute, and out-of-root targets remain blocked.
- `approvalFor?: string[]`: rule IDs whose findings should request approval.

Default blocked behavior covers broad recursive deletion, disk formatting or overwrite, remote content piped to interpreters, downloaded executable launch, credential or environment exfiltration, security disabling, persistence changes, fork bombs, and shutdown. Reading credential paths requests approval. Elevated privilege use, destructive Git operations, publishing, and deployment or infrastructure deletion request approval.

Rules: `CMD_INPUT_TRUNCATED`, `CMD_DENIED_COMMAND`, `CMD_DESTRUCTIVE_FS`, `CMD_REMOTE_CODE`, `CMD_SECRET_ACCESS`, `CMD_EXFIL`, `CMD_PRIVILEGE`, `CMD_PERSISTENCE`, `CMD_GIT_DESTRUCTIVE`, `CMD_DISABLE_SECURITY`, `CMD_FORK_BOMB`, `CMD_SYSTEM_STOP`, `CMD_PUBLISH`, `CMD_DEPLOY`.

The tokenizer is intentionally conservative and is not a full shell interpreter. Variable expansion, aliases, shell functions, and runtime-generated command strings cannot be evaluated. Pipelines and common nested command forms are inspected, but uncommon obfuscation may evade static analysis.

## URLs and resolved addresses

`checkUrl(url, opts?)` uses the WHATWG `URL` parser and Node's `node:net` `isIP`. By default it permits only HTTP and HTTPS, rejects userinfo, private/loopback/link-local/CGNAT/multicast/reserved IP ranges and private hostnames, and flags internationalized hostnames for approval. It recognizes WHATWG legacy IPv4 forms and common wildcard DNS rebinding services when a private address is embedded.

`checkResolvedAddress(ip)` checks a literal address after a caller performs DNS resolution. The core guard performs no DNS itself; callers should apply it to every resolved address and every redirect target.

`UrlGuardOptions`:

- `allowedDomains?: string[]`: exact domain or subdomain allowlist.
- `deniedDomains?: string[]`: exact domain or subdomain denylist. Deny rules win.
- `allowPrivate?: boolean`: permits private and local destinations for intranet use.
- `allowedSchemes?: string[]`: replaces the default `["http", "https"]`; values may include or omit the colon.

Rules: `URL_INPUT_TOO_LONG`, `URL_INVALID`, `URL_SCHEME`, `URL_CREDENTIALS`, `URL_PRIVATE_ADDRESS`, `URL_DENIED_DOMAIN`, `URL_DOMAIN_NOT_ALLOWED`, `URL_REBINDING_HOST`, `URL_CONFUSABLE_HOST`, `URL_PRIVATE_PORT`.

Internationalized hostnames are conservatively sent for approval, including legitimate IDNs. The guard cannot identify DNS rebinding for a hostname outside the bundled wildcard services without caller-side resolution.

## Package installs

`extractPackageInstalls(command)` synchronously returns package-like arguments from npm, pnpm, yarn, bun, npx, pnpm dlx, bunx, pip/pip3, uv pip, pipx, Poetry, Conda, Cargo, Go, and RubyGems commands. Results include ecosystem, name, source kind, and parsed version or extras when present. Requirements files are identified by path; core does not read the file system.

`checkPackageInstall(command, opts?)` applies offline typo-squat checks to a bundled npm and PyPI name set, approves direct URL/git/local sources, blocks unknown registry/index hosts, and delegates shell installer patterns to `checkCommand`.

`PackageGuardOptions`:

- `registry?: (ecosystem, name) => Promise<{ exists, createdAt?, downloads? } | undefined>`: optional injected existence and popularity check. Missing packages block; recent or low-download packages and lookup failures request approval.
- `knownIndexes?: string[]`: additional registry hostnames or URLs to trust.
- `approvalFor?: string[]`: rule IDs whose findings should request approval.

`createPublicRegistryLookup(fetchImpl)` returns (but does not call) a lookup backed by registry.npmjs.org and pypi.org. The caller supplies the fetch implementation and decides whether to invoke it.

Rules: `PKG_INPUT_TRUNCATED`, `PKG_UNKNOWN_INDEX`, `PKG_NON_REGISTRY_SOURCE`, `PKG_TYPOSQUAT`, `PKG_REGISTRY_LOOKUP_FAILED`, `PKG_NOT_FOUND`, `PKG_NEW_OR_UNPOPULAR`.

Offline typo checks can flag a legitimate name close to a popular package and cannot establish whether an unknown package exists. Registry metadata can be incomplete or temporarily unavailable. The static lists are a useful signal, not a complete package catalog or a substitute for lockfile review.
