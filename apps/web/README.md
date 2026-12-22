# AgentShield web

The product site is a React 19 + Vite static app. The Worker serves the built `apps/web/dist` directory through its static assets binding; the browser calls the same-origin Worker endpoints at `/api/playground/config`, `/api/playground/scan`, and `/api/benchmark`.

## Development

Start the Worker locally on `127.0.0.1:8787`, then run:

```sh
pnpm --filter @agentshield/web dev
```

Vite proxies `/api/*` to `http://127.0.0.1:8787`. The app uses local Inter and Montserrat variable font packages, and does not load fonts or scripts from a CDN. If the Worker has Turnstile enabled, its configured challenge is loaded from Cloudflare as allowed by the Worker CSP.

## Build and checks

```sh
pnpm --filter @agentshield/web typecheck
pnpm --filter @agentshield/web build
pnpm --filter @agentshield/web test
```

`build` writes the static bundle to `apps/web/dist`. The Three.js hero is in a separate lazy chunk and is only requested when the hero is near view, WebGL is available, and reduced motion is off. `test/e2e` contains an optional Playwright + axe smoke test; it is not part of `pnpm test`. Run it separately with `pnpm --filter @agentshield/web test:e2e`.

## Worker integration

The Worker should point its static assets binding at `apps/web/dist` after a production build. Vite emits external scripts and styles only; module-preload's inline polyfill is disabled to fit the Worker strict CSP. The site never inserts API strings as HTML. It parses and renders response text through React nodes.


