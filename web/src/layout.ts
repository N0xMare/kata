import type { ExecutionGraph, GraphEdge, GraphLoop, GraphNode } from "./api";

export const NODE_W = 216;
export const NODE_H = 84;
export const JOIN_W = 84;
export const JOIN_H = 34;
const COL_GAP = 56;
const ROW_GAP = 28;
const PAD_X = 32;
const PAD_Y = 48;

export interface PositionedNode {
  node: GraphNode;
  x: number;
  y: number;
  w: number;
  h: number;
  layer: number;
}

export interface PositionedEdge {
  edge: GraphEdge;
  path: string;
  labelX: number;
  labelY: number;
}

export interface LoopBox {
  loop: GraphLoop;
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface GraphLayout {
  width: number;
  height: number;
  nodes: PositionedNode[];
  edges: PositionedEdge[];
  loopBoxes: LoopBox[];
}

export function isCompactJoinNode(node: GraphNode): boolean {
  return node.kind === "join" || node.id.startsWith("__parallel_join_");
}

/**
 * Deterministic left-to-right layered layout supporting acyclic DAGs, parallel
 * fan-out/fan-in joins, and cyclic review loops (`loop_back` edges are ignored
 * during layering and drawn as smooth sweeping return arcs underneath).
 */
export function computeGraphLayout(graph: ExecutionGraph): GraphLayout {
  const nodeMap = new Map<string, GraphNode>();
  for (const n of graph.nodes) nodeMap.set(n.id, n);

  const forwardEdges = graph.edges.filter((e) => e.kind !== "loop_back");
  const inDegree = new Map<string, number>();
  const outgoing = new Map<string, string[]>();
  for (const n of graph.nodes) {
    inDegree.set(n.id, 0);
    outgoing.set(n.id, []);
  }
  for (const e of forwardEdges) {
    if (!nodeMap.has(e.from) || !nodeMap.has(e.to)) continue;
    outgoing.get(e.from)!.push(e.to);
    inDegree.set(e.to, (inDegree.get(e.to) ?? 0) + 1);
  }

  // Kahn longest-path layering
  const layerOf = new Map<string, number>();
  const queue: string[] = [];
  for (const [id, deg] of inDegree) {
    if (deg === 0) {
      queue.push(id);
      layerOf.set(id, 0);
    }
  }
  const visited = new Set<string>();
  while (queue.length > 0) {
    const cur = queue.shift()!;
    visited.add(cur);
    const curLayer = layerOf.get(cur) ?? 0;
    for (const next of outgoing.get(cur) ?? []) {
      layerOf.set(next, Math.max(layerOf.get(next) ?? 0, curLayer + 1));
      const rem = (inDegree.get(next) ?? 1) - 1;
      inDegree.set(next, rem);
      if (rem === 0) queue.push(next);
    }
  }
  for (const n of graph.nodes) {
    if (!visited.has(n.id)) {
      layerOf.set(n.id, layerOf.get(n.id) ?? 0);
    }
  }

  // Group nodes by layer (sorted deterministically so fan-out lanes stay ordered)
  const columns = new Map<number, GraphNode[]>();
  let maxLayer = 0;
  for (const n of graph.nodes) {
    const l = layerOf.get(n.id) ?? 0;
    if (l > maxLayer) maxLayer = l;
    const list = columns.get(l) ?? [];
    list.push(n);
    columns.set(l, list);
  }

  const colWidths: number[] = [];
  const colHeights: number[] = [];
  let contentHeight = NODE_H;
  for (let col = 0; col <= maxLayer; col++) {
    const list = columns.get(col) ?? [];
    let cw = 0;
    let ch = 0;
    list.forEach((n, idx) => {
      const compact = isCompactJoinNode(n);
      cw = Math.max(cw, compact ? JOIN_W : NODE_W);
      ch += compact ? JOIN_H : NODE_H;
      if (idx > 0) ch += ROW_GAP;
    });
    colWidths.push(cw || NODE_W);
    colHeights.push(ch);
    contentHeight = Math.max(contentHeight, ch);
  }

  const colX: number[] = [];
  let cursorX = PAD_X;
  for (let col = 0; col <= maxLayer; col++) {
    colX.push(cursorX);
    cursorX += colWidths[col] + COL_GAP;
  }

  const posById = new Map<string, PositionedNode>();
  const positionedNodes: PositionedNode[] = [];
  for (let col = 0; col <= maxLayer; col++) {
    const list = columns.get(col) ?? [];
    const offsetY = PAD_Y + (contentHeight - colHeights[col]) / 2;
    let cursorY = offsetY;
    for (const node of list) {
      const compact = isCompactJoinNode(node);
      const w = compact ? JOIN_W : NODE_W;
      const h = compact ? JOIN_H : NODE_H;
      const x = colX[col] + (colWidths[col] - w) / 2;
      const pn: PositionedNode = { node, x, y: cursorY, w, h, layer: col };
      posById.set(node.id, pn);
      positionedNodes.push(pn);
      cursorY += h + ROW_GAP;
    }
  }

  // Loop group frames (include all stages tagged with this loop id as well as worker/reviewer)
  const loopBoxes: LoopBox[] = [];
  for (const loop of graph.loops) {
    const members: PositionedNode[] = [];
    for (const pn of positionedNodes) {
      if (
        pn.node.in_loop === loop.id ||
        pn.node.id === loop.worker_stage ||
        pn.node.id === loop.reviewer_stage
      ) {
        members.push(pn);
      }
    }
    if (members.length === 0) continue;
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const m of members) {
      minX = Math.min(minX, m.x);
      maxX = Math.max(maxX, m.x + m.w);
      minY = Math.min(minY, m.y);
      maxY = Math.max(maxY, m.y + m.h);
    }
    loopBoxes.push({
      loop,
      x: minX - 22,
      y: minY - 34,
      w: maxX - minX + 44,
      h: maxY - minY + 56,
    });
  }

  let extraBottom = 0;
  const positionedEdges: PositionedEdge[] = [];
  for (const edge of graph.edges) {
    const from = posById.get(edge.from);
    const to = posById.get(edge.to);
    if (!from || !to) continue;

    if (edge.kind === "loop_back") {
      const startX = from.x + from.w / 2;
      const startY = from.y + from.h;
      const endX = to.x + to.w / 2;
      const endY = to.y + to.h;
      const arcDepth = 74;
      const ctrlY = Math.max(startY, endY) + arcDepth;
      extraBottom = Math.max(extraBottom, arcDepth + 44);
      const path = `M ${startX} ${startY} C ${startX} ${ctrlY}, ${endX} ${ctrlY}, ${endX} ${endY + 5}`;
      positionedEdges.push({
        edge,
        path,
        labelX: (startX + endX) / 2,
        labelY: ctrlY - 12,
      });
    } else {
      const startX = from.x + from.w;
      const startY = from.y + from.h / 2;
      const endX = to.x;
      const endY = to.y + to.h / 2;
      const dx = Math.max(40, Math.abs(endX - startX) * 0.48);
      const path = `M ${startX} ${startY} C ${startX + dx} ${startY}, ${endX - dx} ${endY}, ${endX - 4} ${endY}`;
      positionedEdges.push({
        edge,
        path,
        labelX: (startX + endX) / 2,
        labelY: (startY + endY) / 2 - 11,
      });
    }
  }

  const totalW =
    graph.nodes.length === 0
      ? 640
      : Math.max(520, cursorX - COL_GAP + PAD_X);
  const totalH = Math.max(300, PAD_Y * 2 + contentHeight + extraBottom);

  return {
    width: totalW,
    height: totalH,
    nodes: positionedNodes,
    edges: positionedEdges,
    loopBoxes,
  };
}
