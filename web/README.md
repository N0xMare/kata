# kata Web Dashboard (Live Execution Cockpit)

A zero-framework TypeScript + SVG Live Execution Cockpit for `kata-control`.
It holds **zero backend state** — it speaks strictly to `kata-control`'s
`/api/v1/*` REST APIs (`/executions/{id}/graph`, `/executions/{id}/timeline`,
`/executions/{id}/diff`, approvals, promote, park) and `/api/v1/events` SSE
stream (`?execution_id=<id>&cockpit=true`).

## Features

- **Animated DAG & Cyclic-Loop Graph View** — automatically lays out non-cyclic
  DAGs, parallel fan-outs, branch arms, and cyclic review loops with animated
  active edges, flowing particles, loop iteration badges (`iter N/max`), and
  pulsing live stage states. Built strictly via DOM/SVG APIs (zero `innerHTML`).
- **Live Streaming Stage Logs & Agent Tool-Call Timeline** — streams live SSE
  stage progress & transition frames alongside durable `SessionEvidence` tool
  calls, model calls, code-mode limits, and bounded per-stage stdout/stderr log
  tails with kind and stage filters.
- **Inline Candidate Diff Preview** — displays syntax-highlighted unified diffs
  (`+`/`-`/`@@` with line numbers, safe `textContent` rendering) and per-file
  filter chips for parked and completed candidates before approving or promoting.
- **Real-Time Slice & Scope Escrow Burn-Rate Bar** — tracks settled + reserved
  spend against ceiling, live `$/min` burn rate, active gateway slices, token
  usage, frozen scope alerts, and per-scope / per-slice tables over live SSE
  `escrow` frames.
- **One-Click Operator Controls** — Approve, Reject, Promote, Park, Pause,
  Resume, and Stop (Cancel) directly from the cockpit with confirmations for
  destructive/mutating actions, blocker tooltips, and automatic state refresh.

## Enable Opt-In CORS on `kata-control`

CORS is disabled by default. Set `KATA_CORS_ORIGIN` on `kata-control` to the
exact origin serving this dashboard:

```bash
export KATA_CORS_ORIGIN="http://127.0.0.1:4173,https://kata-ui.your-tailnet.ts.net"
```

## Build, Test & Run Privately on Your Tailnet

```bash
cd web
npm install
npm test          # unit tests (diff parser, zero-XSS DOM rendering, escrow meter, SSE state)
npm run build     # TypeScript typecheck + Vite production bundle
npm run preview   # listens on 127.0.0.1:4173

# Expose strictly inside your private Tailnet (HTTPS with Tailscale certs):
tailscale serve --bg http://127.0.0.1:4173
```

## Deploy Statically to Cloudflare Pages

Build `web/dist/` (`npm run build`) and deploy `web/dist` as a static site
behind Cloudflare Access, pointing the connection bar at your `kata-control`
endpoint and scoped bearer token.
