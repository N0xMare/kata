import type { ExecutionGraph, GraphNode } from "./api";
import { formatSandboxBadge } from "./cockpit";
import { computeGraphLayout, isCompactJoinNode } from "./layout";

const SVG_NS = "http://www.w3.org/2000/svg";

export function fmtDuration(ms?: number | null): string {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(1)}s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  if (mins < 60) return `${mins}m ${rem}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function truncateText(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(1, maxChars - 1))}…`;
}

function stateDotColor(state: GraphNode["state"]): string {
  switch (state) {
    case "running":
      return "#6c78e0";
    case "awaiting_approval":
      return "#e6b84c";
    case "completed":
      return "#3fb984";
    case "failed":
      return "#e55c5c";
    case "cancelled":
      return "#757b88";
    case "skipped":
      return "#4d525d";
    default:
      return "#5c6270";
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
  livePreviews?: Record<string, string[]>,
): { svg: SVGSVGElement; width: number; height: number } {
  const layout = computeGraphLayout(graph);
  const svg = svgEl(doc, "svg", {
    class: "graph-svg",
    viewBox: `0 0 ${layout.width} ${layout.height}`,
    width: layout.width,
    height: layout.height,
  });

  // Compact arrowheads
  const defs = svgEl(doc, "defs");
  const markerSpecs: Array<[string, string]> = [
    ["arrow-normal", "rgba(255,255,255,0.2)"],
    ["arrow-done", "rgba(63,185,132,0.58)"],
    ["arrow-active", "#6c78e0"],
    ["arrow-loop", "#e6b84c"],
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
    marker.appendChild(svgEl(doc, "path", { d: "M 0 1.3 L 7.2 4 L 0 6.7 z", fill }));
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
        rx: 12,
        ry: 12,
      }),
    );
    const iterLabel = `LOOP  ·  iter ${b.loop.current_iteration} / ${b.loop.max_iterations}`;
    const pillW = iterLabel.length * 6.4 + 20;
    g.appendChild(
      svgEl(doc, "rect", {
        x: b.x + 12,
        y: b.y - 10,
        width: pillW,
        height: 20,
        rx: 6,
        class: b.loop.active ? "loop-pill active" : "loop-pill",
      }),
    );
    g.appendChild(
      svgEl(
        doc,
        "text",
        { x: b.x + 22, y: b.y + 3.5, class: "loop-frame-label" },
        iterLabel,
      ),
    );
    svg.appendChild(g);
  }

  // Smooth cubic bezier edges (pulse dot ONLY when edge.active is true)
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
        fill: isLoop ? "#e6b84c" : "#8892f0",
      });
      const motion = svgEl(doc, "animateMotion", {
        dur: isLoop ? "1.9s" : "1.35s",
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
      const w = labelText.length * 6.5 + 18;
      pill.appendChild(
        svgEl(doc, "rect", {
          x: -w / 2,
          y: -9.5,
          width: w,
          height: 19,
          rx: 5,
          class: isLoop ? "pill-loop" : "pill-branch",
        }),
      );
      pill.appendChild(
        svgEl(doc, "text", { "text-anchor": "middle", y: 3.5, class: "edge-label" }, labelText),
      );
      g.appendChild(pill);
    }
    svg.appendChild(g);
  });

  // Stage nodes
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

    if (isCompactJoinNode(n)) {
      g.appendChild(
        svgEl(doc, "rect", {
          x: pn.x,
          y: pn.y,
          width: pn.w,
          height: pn.h,
          rx: 18,
          ry: 18,
          class: "join-pill",
          stroke: isSelected ? "#6c78e0" : n.state === "completed" ? "rgba(63,185,132,0.4)" : "rgba(255,255,255,0.12)",
        }),
      );
      g.appendChild(
        svgEl(doc, "circle", {
          cx: pn.x + 17,
          cy: pn.y + pn.h / 2,
          r: 3.2,
          fill: dotColor,
        }),
      );
      g.appendChild(
        svgEl(
          doc,
          "text",
          { x: pn.x + 28, y: pn.y + pn.h / 2 + 4, class: "join-label" },
          "Join",
        ),
      );
    } else {
      if (n.state === "running" || n.state === "awaiting_approval") {
        g.appendChild(
          svgEl(doc, "rect", {
            x: pn.x - 3.5,
            y: pn.y - 3.5,
            width: pn.w + 7,
            height: pn.h + 7,
            rx: 13,
            ry: 13,
            fill: "none",
            stroke: dotColor,
            "stroke-width": 1.4,
            class: "node-pulse",
          }),
        );
      }

      const cardStroke = isSelected
        ? "#6c78e0"
        : n.state === "failed"
          ? "rgba(229, 92, 92, 0.52)"
          : n.state === "running"
            ? "rgba(108, 120, 224, 0.62)"
            : n.state === "awaiting_approval"
              ? "rgba(230, 184, 76, 0.55)"
              : "rgba(255, 255, 255, 0.085)";

      g.appendChild(
        svgEl(doc, "rect", {
          x: pn.x,
          y: pn.y,
          width: pn.w,
          height: pn.h,
          rx: 10,
          ry: 10,
          class: "node-card",
          stroke: cardStroke,
        }),
      );

      // Status dot
      g.appendChild(
        svgEl(doc, "circle", {
          cx: pn.x + 16,
          cy: pn.y + 22,
          r: 3.5,
          fill: dotColor,
        }),
      );

      // Stage name
      const maxTitleChars = n.iterations > 1 ? 18 : 22;
      g.appendChild(
        svgEl(
          doc,
          "text",
          { x: pn.x + 28, y: pn.y + 26, class: "node-title" },
          truncateText(n.id, maxTitleChars),
        ),
      );

      // Loop iteration pill (only when > 1)
      if (n.iterations > 1) {
        const badgeText = `×${n.iterations}`;
        const bw = Math.max(26, badgeText.length * 7 + 10);
        const badge = svgEl(doc, "g", {
          transform: `translate(${pn.x + pn.w - bw - 10}, ${pn.y + 12})`,
        });
        badge.appendChild(
          svgEl(doc, "rect", {
            width: bw,
            height: 18,
            rx: 5,
            fill: "rgba(230, 184, 76, 0.12)",
            stroke: "rgba(230, 184, 76, 0.36)",
            "stroke-width": 1,
          }),
        );
        badge.appendChild(
          svgEl(
            doc,
            "text",
            { x: bw / 2, y: 12.5, "text-anchor": "middle", class: "node-iter" },
            badgeText,
          ),
        );
        g.appendChild(badge);
      }

      // Middle line: model/agent or live streaming activity snippet
      const liveArr = livePreviews?.[n.id];
      const liveLine =
        n.state === "running"
          ? (liveArr && liveArr.length > 0 ? liveArr[liveArr.length - 1] : n.live_preview)
          : null;
      const sandboxLabel = formatSandboxBadge(n.sandbox);
      const subText =
        liveLine && liveLine.trim().length > 0
          ? truncateText(liveLine.trim(), 29)
          : n.state === "awaiting_approval"
            ? "Awaiting approval"
            : truncateText(
                `${n.agent || n.kind}${sandboxLabel ? ` · ${sandboxLabel}` : ""}`,
                29,
              );

      g.appendChild(
        svgEl(
          doc,
          "text",
          {
            x: pn.x + 14,
            y: pn.y + 49,
            class: liveLine ? "node-live" : "node-sub",
          },
          subText,
        ),
      );

      // Bottom row: worker host on left, duration on right
      const workerText = n.worker_id
        ? truncateText(n.worker_id, 18)
        : n.state === "pending"
          ? "pending"
          : n.kind;
      g.appendChild(
        svgEl(doc, "text", { x: pn.x + 14, y: pn.y + 72, class: "node-meta" }, workerText),
      );
      g.appendChild(
        svgEl(
          doc,
          "text",
          {
            x: pn.x + pn.w - 13,
            y: pn.y + 72,
            "text-anchor": "end",
            class: "node-dur",
          },
          fmtDuration(n.duration_ms),
        ),
      );
    }

    g.addEventListener("click", (ev) => {
      ev.stopPropagation();
      onSelectStage(n.id);
    });
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        onSelectStage(n.id);
      }
    });
    svg.appendChild(g);
  }

  return { svg, width: layout.width, height: layout.height };
}
