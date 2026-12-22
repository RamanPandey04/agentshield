# AgentShield dashboard

The dashboard is a Next.js 16 App Router application. It calls the gateway at request time and does not need a running gateway during `next build`.

## Environment

Copy `.env.example` to `.env.local` and set:

- `GATEWAY_URL`: gateway base URL. Defaults to `http://127.0.0.1:8787`.
- `AGENTSHIELD_ADMIN_KEY`: admin key configured in the local gateway. This value is read only by server code and is never prefixed with `NEXT_PUBLIC_` or sent to a client component.
- `DASHBOARD_PASSWORD`: password used to sign in to this dashboard.
- `DASHBOARD_SESSION_SECRET`: random HMAC secret used to sign dashboard sessions. Use a long, unique value and keep it private.

## Run locally

Start the gateway with its admin key configured (the gateway defaults to port `8787`), then start the dashboard from the repository root:

```sh
pnpm --filter @agentshield/dashboard dev
```

Open `http://localhost:3100`, sign in with `DASHBOARD_PASSWORD`, and use the dashboard. If the gateway uses a different URL, set `GATEWAY_URL` in `.env.local`.

## Security notes

The gateway admin key is read in `src/lib/gateway.ts`, which is called from server-rendered pages and server actions. It is not passed as a component prop. Login passwords are compared with a constant-time helper. The session cookie is HMAC-SHA256 signed, expires after 12 hours, and uses `HttpOnly`, `SameSite=Strict`, and `Secure` on non-local hosts. Set a strong session secret before exposing the dashboard beyond localhost. The dashboard's CSP blocks framing, plugins, and cross-origin resources.
