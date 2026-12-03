# kata Web Dashboard (Standalone Stateless UI)

A tiny, zero-framework TypeScript + SVG operator dashboard for `kata-control`.
It holds **zero backend state** — it speaks strictly to `kata-control`'s
`/api/v1/*`, `/api/v1/executions/{id}/graph`, and `/api/v1/events` (SSE) APIs.

## Features

- **Animated DAG & Cyclic-Loop Graph View** — automatically lays out non-cyclic
  DAGs, parallel fan-outs, branch arms, and cyclic review loops with animated
  active edges, flowing particles, loop iteration badges (`iter N/max`), and
  pulsing live stage states.
- **Live Telemetry Strip** — running/paused counts, active agents/processes,
  worker pool health + capabilities, pending human gates, and cumulative spend.
- **Manual Controls** — Pause, Resume, Stop (Cancel), Approve, Reject, and
  Promote directly from the browser, plus click-to-inspect stage outputs.

## Enable Opt-In CORS on `kata-control`

CORS is disabled by default. Set `KATA_CORS_ORIGIN` on `kata-control` to the
exact origin serving this dashboard:

```bash
export KATA_CORS_ORIGIN="http://127.0.0.1:4173,https://kata-ui.your-tailnet.ts.net"
```

## Run Privately on Your Tailnet

```bash
cd web
npm install
npm run build
npm run preview   # listens on 127.0.0.1:4173

# Expose strictly inside your private Tailnet (HTTPS with Tailscale certs):
tailscale serve --bg http://127.0.0.1:4173
```

## Deploy Statically to Cloudflare Pages

Build `web/dist/` (`npm run build`) and deploy `web/dist` as a static site
behind Cloudflare Access, pointing the connection bar at your `kata-control`
endpoint and scoped bearer token.
