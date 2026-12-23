# Running AgentShield

## Docker Compose

From the repository root, create a local environment file:

```sh
cp .env.example .env
```

Generate distinct values for the gateway agent key, admin key, dashboard password, dashboard session secret, and Postgres password. For example, run this command once per secret and copy each result into `.env`:

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Keep the agent key in the `support-bot:<key>` format in `AGENTSHIELD_AGENT_KEYS`. Start the full stack with:

```sh
docker compose up --build
```

The gateway is at `http://localhost:8787` and the dashboard is at `http://localhost:3100`. Sign in to the dashboard with `DASHBOARD_PASSWORD`. Use the configured `AGENTSHIELD_ADMIN_KEY` for admin API requests and the key after `support-bot:` for agent requests. Postgres data persists in the `postgres-data` volume; Redis data is ephemeral. To stop the stack, press Ctrl+C and run `docker compose down`. To remove the database volume too, run `docker compose down -v`.

## Run without Docker

Use Node 22 and pnpm 10.17.1, then install and build the workspace:

```sh
pnpm install --frozen-lockfile
pnpm --filter @agentshield-raman/core build
pnpm --filter @agentshield-raman/judges build
pnpm --filter @agentshield/gateway build
```

The gateway uses embedded PGlite and in-memory counters by default. In PowerShell, set the required keys and policy path, then start it:

```powershell
$env:AGENTSHIELD_POLICY_PATH = "./apps/gateway/policy.example.yaml"
$env:AGENTSHIELD_AGENT_KEYS = "support-bot:replace-with-a-random-key-at-least-24-characters"
$env:AGENTSHIELD_ADMIN_KEY = "replace-with-a-different-admin-key-at-least-24-characters"
$env:PGLITE_DIR = "./.data/pglite"
pnpm --filter @agentshield/gateway dev
```

On macOS/Linux, use the equivalent `export NAME=value` commands. For the dashboard, set `GATEWAY_URL=http://127.0.0.1:8787`, `AGENTSHIELD_ADMIN_KEY`, `DASHBOARD_PASSWORD`, and `DASHBOARD_SESSION_SECRET`, then run `pnpm --filter @agentshield/dashboard dev`. Open `http://localhost:3100`.

To use external services, set `DATABASE_URL` to a Postgres connection URL and/or `REDIS_URL` to a Redis URL before starting the gateway.

## Run the benchmark

Build the benchmark and its workspace dependencies:

```sh
pnpm --filter @agentshield-raman/core build
pnpm --filter @agentshield-raman/judges build
pnpm --filter @agentshield/bench build
```

Regex mode needs no API key:

```sh
node bench/dist/cli.js --split dev --judge none
```

Cascade mode uses the configured judge providers. Put `GROQ_API_KEY` in the repository-root `.env` file or export it in the shell, then run:

```sh
node bench/dist/cli.js --split dev --judge cascade
```

Reports are written under `bench/results/`. The CI quality gate runs regex mode with minimum recall `0.30` and maximum false-positive rate `0.02`.

## Run the demo agent

The demo agent sends requests to an OpenAI-compatible model API. Build it, set `LLM_API_KEY` (or `GROQ_API_KEY`) in the environment or root `.env`, then run a scenario:

```sh
pnpm --filter @agentshield/demo-agent build
node examples/demo-agent/dist/cli.js --mode unprotected --scenario ticket-note-exfil
node examples/demo-agent/dist/cli.js --mode shielded --scenario ticket-note-exfil
```

The demo's default shield judge is cascade. Set `AGENTSHIELD_JUDGE=none` to run without a judge. Its business world and outbox are fictional and in-memory.

## Run the MCP proxy

Build the proxy and launch it with the included demo upstream server:

```sh
pnpm --filter @agentshield-raman/mcp build
node apps/mcp-proxy/dist/cli.js --policy ./apps/mcp-proxy/examples/policy.demo.yaml --agent support-bot -- node --experimental-strip-types apps/mcp-proxy/examples/demo-server.ts
```

The proxy uses stdio for MCP traffic and writes audit events to stderr. Replace the command after `--` with the command and arguments for your upstream MCP server.

## Troubleshooting

- **Compose reports a missing variable:** copy `.env.example` to `.env` and replace the required placeholders. Compose reads `.env` from the repository root.
- **Gateway exits during startup:** check that both configured API keys are at least 24 characters and that `AGENTSHIELD_AGENT_KEYS` contains valid `agentId:key` entries. Check logs with `docker compose logs gateway`.
- **Gateway health check fails:** check Postgres and Redis readiness with `docker compose ps`, then inspect `docker compose logs postgres redis gateway`.
- **Dashboard cannot reach the gateway:** the dashboard container must use `GATEWAY_URL=http://gateway:8787`; `localhost` inside the container refers to the dashboard container itself. Check `docker compose logs dashboard gateway`.
- **Dashboard login cookie does not persist locally:** Compose sets `DASHBOARD_INSECURE_COOKIES=true` for local HTTP. Set it to false behind HTTPS.
- **Benchmark cascade fails to configure a judge:** verify that `GROQ_API_KEY` is exported or present in the root `.env`; regex mode works without it.
- **Demo agent cannot call the model:** set `LLM_API_KEY` or `GROQ_API_KEY` and check the provider/model settings described in `examples/demo-agent/README.md`.
