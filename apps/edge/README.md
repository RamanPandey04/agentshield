# AgentShield Edge

`apps/edge` is the single Cloudflare Worker deployment for AgentShield. It serves the gateway API, the public scan playground and the static project website. The gateway handlers come from `@agentshield/gateway/worker`; they use the same Hono routes as the Node service with D1-backed storage.

## Architecture

- `src/index.ts` builds the Worker Hono app, applies the D1 schema once per isolate, and forwards `/health` and `/v1/*` to the gateway.
- `src/playground.ts` provides the same-origin public scan API, Turnstile verification, privacy-preserving D1 limits and per-layer timing.
- `src/policy.ts` bundles the reviewed demo policy. The gateway and playground each load it lazily when their runtime is first needed.
- `public/` is the hand-written HTML, CSS and JavaScript site. Worker-first routes handle API calls; other paths use the `ASSETS` binding.
- `../gateway/drizzle-d1/` supplies the D1 migration shared with the gateway storage adapter.

## Bindings and configuration

| Binding / variable | Kind | Purpose |
| --- | --- | --- |
| `DB` | D1 | Gateway events, approvals, rate counters and taint state. |
| `ASSETS` | Assets | Serves `public/`. |
| `AGENTSHIELD_JUDGE` | Variable | `cascade` by default; supports the values accepted by `judgeFromEnv`. |
| `PLAYGROUND_DAILY_JUDGE_CAP` | Variable | Maximum public cascade judge checks per UTC day, default `800`. |
| `TURNSTILE_SITE_KEY` | Variable | Public site key displayed by the playground when Turnstile is enabled. |

Set these secrets with Wrangler. They are not committed in `wrangler.jsonc`:

- `GROQ_API_KEY` (required when a judge mode is enabled; `JUDGE_API_KEY` can also be used by the judge package)
- `AGENTSHIELD_ADMIN_KEY`
- `AGENTSHIELD_AGENT_KEYS` in `agentId:key,agentId:key` format
- `TURNSTILE_SECRET_KEY` (optional; when present, the playground requires server-verified Turnstile tokens)

## Local development

From this directory, initialize the local D1 database with the checked-in migration:

```sh
wrangler d1 migrations apply agentshield-db --local
```

Copy `.dev.vars.example` to `.dev.vars`, replace the local placeholders, then start the Worker:

```sh
wrangler dev
```

Set `AGENTSHIELD_JUDGE=none` for offline local gateway and regex playground use. Cascade mode needs a judge API key. Turnstile is skipped when `TURNSTILE_SECRET_KEY` is empty.

## Deploy

Run these commands from `apps/edge`. Wrangler prompts for the D1 database id when creating it. Put the returned id in `wrangler.jsonc` in place of `REPLACE_WITH_D1_ID` before applying the remote migration.

```sh
wrangler d1 create agentshield-db
wrangler d1 migrations apply agentshield-db --remote
wrangler secret put GROQ_API_KEY
wrangler secret put AGENTSHIELD_ADMIN_KEY
wrangler secret put AGENTSHIELD_AGENT_KEYS
wrangler secret put TURNSTILE_SECRET_KEY
wrangler deploy
```

For a deployment without Turnstile, omit the `TURNSTILE_SECRET_KEY` command. Configure `TURNSTILE_SITE_KEY` in `wrangler.jsonc` when Turnstile is enabled. The first deploy also needs the D1 id written to the config; the repository intentionally keeps a placeholder instead of an account-specific database id.

## Verification

```sh
pnpm typecheck
pnpm test
wrangler deploy --dry-run --outdir dist
```
