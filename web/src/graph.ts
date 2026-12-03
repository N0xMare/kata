import type { ExecutionGraph, GraphNode } from "./api";
import { computeGraphLayout } from "./layout";

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function fmtDuration(ms?: number | null): string {
  if (ms == null || ms < 0) return "—";
  if (ms < 1000) return `${ms}ms`;
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return `${mins}m ${rem}s`;
}

function stateAccent(state: GraphNode["state"]): string {
  switch (state) {
    case "running":
      return "#38bdf8";
    case "awaiting_approval":
      return "#f59e0b";
    case "completed":
      return "#34d399";
    case "failed":
      return "#f87171";
    case "cancelled":
      return "#a78bfa";
    case "skipped":
      return "#64748b";
    default:
      return "#475569";
  }
}

export function renderGraphSvg(
  graph: ExecutionGraph,
  selectedStage: string | null,
): string {
  const layout = computeGraphLayout(graph);

  const defs = `
    <defs>
      <marker id="arrow-normal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#64748b" />
      </marker>
      <marker id="arrow-active" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#38bdf8" />
      </marker>
      <marker id="arrow-loop" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
        <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#f59e0b" />
      </marker>
      <filter id="glow-active" x="-25%" y="-25%" width="150%" height="150%">
        <feGaussianBlur stdDeviation="4" result="blur" />
        <feMerge>
          <feMergeNode in="blur" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
  `;

  const loopBoxesMarkup = layout.loopBoxes
    .map(
      (b) => `
      <g class="loop-frame ${b.loop.active ? "loop-active" : ""}">
        <rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="14" ry="14" />
        <text x="${b.x + 12}" y="${b.y + 15}" class="loop-frame-label">
          LOOP · iter ${b.loop.current_iteration}/${b.loop.max_iterations}
        </text>
      </g>`,
    )
    .join("");

  const edgesMarkup = layout.edges
    .map((pe, idx) => {
      const e = pe.edge;
      const isLoop = e.kind === "loop_back";
      const cls = isLoop
        ? `edge-loop ${e.active ? "edge-flow" : ""}`
        : e.active
          ? "edge-active edge-flow"
          : e.traversed_count > 0
            ? "edge-done"
            : "edge-idle";
      const marker = isLoop
        ? "url(#arrow-loop)"
        : e.active
          ? "url(#arrow-active)"
          : "url(#arrow-normal)";
      const pathId = `edge-path-${idx}`;

      const particle = e.active
        ? `<circle r="4" fill="${isLoop ? "#fbbf24" : "#38bdf8"}" filter="url(#glow-active)">
             <animateMotion dur="${isLoop ? "1.8s" : "1.2s"}" repeatCount="indefinite">
               <mpath href="#${pathId}" />
             </animateMotion>
           </circle>`
        : "";

      const labelText = isLoop
        ? `${e.label ?? "loop"}${e.traversed_count > 0 ? ` · ×${e.traversed_count}` : ""}`
        : e.label ?? "";

      const pill = labelText
        ? `<g transform="translate(${pe.labelX}, ${pe.labelY})">
             <rect x="${-(labelText.length * 3.8 + 10)}" y="-10" width="${labelText.length * 7.6 + 20}" height="19" rx="9" class="${isLoop ? "pill-loop" : "pill-branch"}" />
             <text text-anchor="middle" y="3" class="edge-label">${esc(labelText)}</text>
           </g>`
        : "";

      return `
        <g class="graph-edge">
          <path id="${pathId}" d="${pe.path}" class="${cls}" marker-end="${marker}" fill="none" />
          ${particle}
          ${pill}
        </g>`;
    })
    .join("");

  const nodesMarkup = layout.nodes
    .map((pn) => {
      const n = pn.node;
      const accent = stateAccent(n.state);
      const isSelected = selectedStage === n.id;
      const pulse =
        n.state === "running" || n.state === "awaiting_approval"
          ? `<rect x="${pn.x - 3}" y="${pn.y - 3}" width="${pn.w + 6}" height="${pn.h + 6}" rx="13" ry="13"
               fill="none" stroke="${accent}" stroke-width="2" class="node-pulse" />`
          : "";
      const iterBadge =
        n.iterations > 1
          ? `<g transform="translate(${pn.x + pn.w - 34}, ${pn.y + 10})">
               <rect width="26" height="16" rx="8" fill="#1e293b" stroke="#f59e0b" stroke-width="1" />
               <text x="13" y="11.5" text-anchor="middle" class="node-iter">×${n.iterations}</text>
             </g>`
          : "";
      const metaLeft = `${n.kind}${n.sandbox ? ` · ${n.sandbox}` : ""}`;
      const metaRight = fmtDuration(n.duration_ms);

      return `
        <g class="graph-node state-${n.state} ${isSelected ? "node-selected" : ""}"
           data-stage-id="${esc(n.id)}" role="button" tabindex="0">
          ${pulse}
          <rect x="${pn.x}" y="${pn.y}" width="${pn.w}" height="${pn.h}" rx="10" ry="10"
                class="node-card" stroke="${isSelected ? "#f8fafc" : accent}" />
          <rect x="${pn.x}" y="${pn.y}" width="5" height="${pn.h}" rx="2" fill="${accent}" />
          <text x="${pn.x + 16}" y="${pn.y + 24}" class="node-title">${esc(n.id)}</text>
          ${iterBadge}
          <text x="${pn.x + 16}" y="${pn.y + 44}" class="node-sub">${esc(n.agent)} · ${esc(n.state.replace("_", " "))}</text>
          <text x="${pn.x + 16}" y="${pn.y + 66}" class="node-meta">${esc(metaLeft)}</text>
          <text x="${pn.x + pn.w - 12}" y="${pn.y + 66}" text-anchor="end" class="node-meta">${esc(metaRight)}</text>
        </g>`;
    })
    .join("");

  return `
    <svg class="graph-svg" viewBox="0 0 ${layout.width} ${layout.height}"
         width="${layout.width}" height="${layout.height}" xmlns="http://www.w3.org/2000/svg">
      ${defs}
      ${loopBoxesMarkup}
      ${edgesMarkup}
      ${nodesMarkup}
    </svg>
  `;
}
