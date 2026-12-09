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

function stateDotColor(state: GraphNode["state"]): string {
  switch (state) {
    case "running":
      return "#5e6ad2";
    case "awaiting_approval":
      return "#f2c94c";
    case "completed":
      return "#4cb782";
    case "failed":
      return "#eb5757";
    case "cancelled":
      return "#8a8f98";
    case "skipped":
      return "#555a64";
    default:
      return "#6b707a";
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

  // Shared compact arrowheads for cubic bezier connectors
  const defs = svgEl(doc, "defs");
  const markerSpecs: Array<[string, string]> = [
    ["arrow-normal", "rgba(255,255,255,0.22)"],
    ["arrow-done", "rgba(76,183,130,0.6)"],
    ["arrow-active", "#5e6ad2"],
    ["arrow-loop", "#f2c94c"],
  ];
  for (const [id, fill] of markerSpecs) {
    const marker = svgEl(doc, "marker", {
      id,
      viewBox: "0 0 8 8",
      refX: 6.5,
      refY: 4,
      markerWidth: 5.5,
      markerHeight: 5.5,
      orient: "auto-start-reverse",
    });
    marker.appendChild(svgEl(doc, "path", { d: "M 0 1.2 L 7.2 4 L 0 6.8 z", fill }));
    defs.appendChild(marker);
  }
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
        rx: 10,
        ry: 10,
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

  // Smooth cubic bezier connectors + subtle active flow pulse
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
        : e.traversed_count > 0
          ? "url(#arrow-done)"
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
        r: 3,
        fill: isLoop ? "#f2c94c" : "#7c86e8",
      });
      const motion = svgEl(doc, "animateMotion", {
        dur: isLoop ? "1.8s" : "1.3s",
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
          x: -(labelText.length * 3.6 + 9),
          y: -9.5,
          width: labelText.length * 7.2 + 18,
          height: 18,
          rx: 5,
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

  // Refined Linear-esque stage node cards
  for (const pn of layout.nodes) {
    const n = pn.node;
    const dotColor = stateDotColor(n.state);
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
          rx: 11,
          ry: 11,
          fill: "none",
          stroke: dotColor,
          "stroke-width": 1.25,
          class: "node-pulse",
        }),
      );
    }

    const cardStroke = isSelected
      ? "#5e6ad2"
      : n.state === "failed"
        ? "rgba(235, 87, 87, 0.45)"
        : n.state === "running"
          ? "rgba(94, 106, 210, 0.55)"
          : n.state === "awaiting_approval"
            ? "rgba(242, 201, 76, 0.45)"
            : "rgba(255, 255, 255, 0.08)";

    g.appendChild(
      svgEl(doc, "rect", {
        x: pn.x,
        y: pn.y,
        width: pn.w,
        height: pn.h,
        rx: 8,
        ry: 8,
        class: "node-card",
        stroke: cardStroke,
      }),
    );

    // Crisp 6px status indicator dot
    g.appendChild(
      svgEl(doc, "circle", {
        cx: pn.x + 15,
        cy: pn.y + 20,
        r: 3,
        fill: dotColor,
      }),
    );

    g.appendChild(
      svgEl(doc, "text", { x: pn.x + 25, y: pn.y + 24, class: "node-title" }, n.id),
    );

    if (n.iterations > 1) {
      const badge = svgEl(doc, "g", {
        transform: `translate(${pn.x + pn.w - 34}, ${pn.y + 11})`,
      });
      badge.appendChild(
        svgEl(doc, "rect", {
          width: 24,
          height: 16,
          rx: 4,
          fill: "rgba(242, 201, 76, 0.1)",
          stroke: "rgba(242, 201, 76, 0.35)",
          "stroke-width": 1,
        }),
      );
      badge.appendChild(
        svgEl(
          doc,
          "text",
          { x: 12, y: 11.5, "text-anchor": "middle", class: "node-iter" },
          `×${n.iterations}`,
        ),
      );
      g.appendChild(badge);
    }

    g.appendChild(
      svgEl(
        doc,
        "text",
        { x: pn.x + 13, y: pn.y + 44, class: "node-sub" },
        `${n.agent} · ${n.state.replace("_", " ")}`,
      ),
    );
    const metaLeft = `${n.kind}${n.sandbox ? ` · ${n.sandbox}` : ""}`;
    g.appendChild(
      svgEl(doc, "text", { x: pn.x + 13, y: pn.y + 66, class: "node-meta" }, metaLeft),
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
