import type { ExecutionGraph, GraphNode } from "./api";
import { computeGraphLayout } from "./layout";

const SVG_NS = "http://www.w3.org/2000/svg";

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

function svgEl<K extends keyof SVGElementTagNameMap>(
  doc: Document,
  tag: K,
  attrs: Record<string, string | number> = {},
  text?: string,
): SVGElementTagNameMap[K] {
  const el = doc.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  if (text !== undefined) {
    el.textContent = text;
  }
  return el;
}

/**
 * Build an interactive DAG / cyclic-loop `<svg>` element strictly via
 * `createElementNS` and `textContent` (zero `innerHTML`, zero XSS surface).
 */
export function buildGraphSvgElement(
  doc: Document,
  graph: ExecutionGraph,
  selectedStage: string | null,
  onSelectStage: (stageId: string) => void,
): SVGSVGElement {
  const layout = computeGraphLayout(graph);
  const svg = svgEl(doc, "svg", {
    class: "graph-svg",
    viewBox: `0 0 ${layout.width} ${layout.height}`,
    width: layout.width,
    height: layout.height,
  });

  // Shared defs: arrowheads + active particle glow
  const defs = svgEl(doc, "defs");
  const markerSpecs: Array<[string, string]> = [
    ["arrow-normal", "#64748b"],
    ["arrow-active", "#38bdf8"],
    ["arrow-loop", "#f59e0b"],
  ];
  for (const [id, fill] of markerSpecs) {
    const marker = svgEl(doc, "marker", {
      id,
      viewBox: "0 0 10 10",
      refX: 8,
      refY: 5,
      markerWidth: 7,
      markerHeight: 7,
      orient: "auto-start-reverse",
    });
    marker.appendChild(svgEl(doc, "path", { d: "M 0 1.5 L 9 5 L 0 8.5 z", fill }));
    defs.appendChild(marker);
  }
  const filter = svgEl(doc, "filter", {
    id: "glow-active",
    x: "-25%",
    y: "-25%",
    width: "150%",
    height: "150%",
  });
  filter.appendChild(svgEl(doc, "feGaussianBlur", { stdDeviation: 4, result: "blur" }));
  const merge = svgEl(doc, "feMerge");
  merge.appendChild(svgEl(doc, "feMergeNode", { in: "blur" }));
  merge.appendChild(svgEl(doc, "feMergeNode", { in: "SourceGraphic" }));
  filter.appendChild(merge);
  defs.appendChild(filter);
  svg.appendChild(defs);

  // Cyclic loop group frames
  for (const b of layout.loopBoxes) {
    const g = svgEl(doc, "g", {
      class: `loop-frame ${b.loop.active ? "loop-active" : ""}`,
    });
    g.appendChild(
      svgEl(doc, "rect", {
        x: b.x,
        y: b.y,
        width: b.w,
        height: b.h,
        rx: 14,
        ry: 14,
      }),
    );
    g.appendChild(
      svgEl(
        doc,
        "text",
        { x: b.x + 12, y: b.y + 15, class: "loop-frame-label" },
        `LOOP · iter ${b.loop.current_iteration}/${b.loop.max_iterations}`,
      ),
    );
    svg.appendChild(g);
  }

  // Directed edges + animated flow particles
  layout.edges.forEach((pe, idx) => {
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

    const g = svgEl(doc, "g", { class: "graph-edge" });
    g.appendChild(
      svgEl(doc, "path", {
        id: pathId,
        d: pe.path,
        class: cls,
        "marker-end": marker,
        fill: "none",
      }),
    );

    if (e.active) {
      const circle = svgEl(doc, "circle", {
        r: 4,
        fill: isLoop ? "#fbbf24" : "#38bdf8",
        filter: "url(#glow-active)",
      });
      const motion = svgEl(doc, "animateMotion", {
        dur: isLoop ? "1.8s" : "1.2s",
        repeatCount: "indefinite",
      });
      motion.appendChild(svgEl(doc, "mpath", { href: `#${pathId}` }));
      circle.appendChild(motion);
      g.appendChild(circle);
    }

    const labelText = isLoop
      ? `${e.label ?? "loop"}${e.traversed_count > 0 ? ` · ×${e.traversed_count}` : ""}`
      : e.label ?? "";
    if (labelText) {
      const pill = svgEl(doc, "g", {
        transform: `translate(${pe.labelX}, ${pe.labelY})`,
      });
      pill.appendChild(
        svgEl(doc, "rect", {
          x: -(labelText.length * 3.8 + 10),
          y: -10,
          width: labelText.length * 7.6 + 20,
          height: 19,
          rx: 9,
          class: isLoop ? "pill-loop" : "pill-branch",
        }),
      );
      pill.appendChild(
        svgEl(doc, "text", { "text-anchor": "middle", y: 3, class: "edge-label" }, labelText),
      );
      g.appendChild(pill);
    }
    svg.appendChild(g);
  });

  // Stage nodes
  for (const pn of layout.nodes) {
    const n = pn.node;
    const accent = stateAccent(n.state);
    const isSelected = selectedStage === n.id;

    const g = svgEl(doc, "g", {
      class: `graph-node state-${n.state} ${isSelected ? "node-selected" : ""}`,
      "data-stage-id": n.id,
      role: "button",
      tabindex: 0,
    });

    if (n.state === "running" || n.state === "awaiting_approval") {
      g.appendChild(
        svgEl(doc, "rect", {
          x: pn.x - 3,
          y: pn.y - 3,
          width: pn.w + 6,
          height: pn.h + 6,
          rx: 13,
          ry: 13,
          fill: "none",
          stroke: accent,
          "stroke-width": 2,
          class: "node-pulse",
        }),
      );
    }

    g.appendChild(
      svgEl(doc, "rect", {
        x: pn.x,
        y: pn.y,
        width: pn.w,
        height: pn.h,
        rx: 10,
        ry: 10,
        class: "node-card",
        stroke: isSelected ? "#f8fafc" : accent,
      }),
    );
    g.appendChild(
      svgEl(doc, "rect", {
        x: pn.x,
        y: pn.y,
        width: 5,
        height: pn.h,
        rx: 2,
        fill: accent,
      }),
    );
    g.appendChild(
      svgEl(doc, "text", { x: pn.x + 16, y: pn.y + 24, class: "node-title" }, n.id),
    );

    if (n.iterations > 1) {
      const badge = svgEl(doc, "g", {
        transform: `translate(${pn.x + pn.w - 34}, ${pn.y + 10})`,
      });
      badge.appendChild(
        svgEl(doc, "rect", {
          width: 26,
          height: 16,
          rx: 8,
          fill: "#1e293b",
          stroke: "#f59e0b",
          "stroke-width": 1,
        }),
      );
      badge.appendChild(
        svgEl(
          doc,
          "text",
          { x: 13, y: 11.5, "text-anchor": "middle", class: "node-iter" },
          `×${n.iterations}`,
        ),
      );
      g.appendChild(badge);
    }

    g.appendChild(
      svgEl(
        doc,
        "text",
        { x: pn.x + 16, y: pn.y + 44, class: "node-sub" },
        `${n.agent} · ${n.state.replace("_", " ")}`,
      ),
    );
    const metaLeft = `${n.kind}${n.sandbox ? ` · ${n.sandbox}` : ""}`;
    g.appendChild(
      svgEl(doc, "text", { x: pn.x + 16, y: pn.y + 66, class: "node-meta" }, metaLeft),
    );
    g.appendChild(
      svgEl(
        doc,
        "text",
        {
          x: pn.x + pn.w - 12,
          y: pn.y + 66,
          "text-anchor": "end",
          class: "node-meta",
        },
        fmtDuration(n.duration_ms),
      ),
    );

    g.addEventListener("click", () => onSelectStage(n.id));
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        onSelectStage(n.id);
      }
    });
    svg.appendChild(g);
  }

  return svg;
}
