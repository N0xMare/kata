import type { ExecutionGraph, GraphEdge, GraphLoop, GraphNode } from "./api";

export const NODE_W = 204;
export const NODE_H = 82;
const COL_GAP = 88;
const ROW_GAP = 42;
const PAD_X = 48;
const PAD_Y = 54;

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

/**
 * Deterministic left-to-right layered layout supporting both acyclic DAGs and
 * cyclic review loops (`loop_back` edges are ignored during layering and drawn
 * as smooth sweeping return arcs underneath the loop span).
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
  // Fallback for any disconnected or cycle-locked node
  for (const n of graph.nodes) {
    if (!visited.has(n.id)) {
      layerOf.set(n.id, layerOf.get(n.id) ?? 0);
    }
  }

  // Group nodes by layer
  const columns = new Map<number, GraphNode[]>();
  let maxLayer = 0;
  for (const n of graph.nodes) {
    const l = layerOf.get(n.id) ?? 0;
    if (l > maxLayer) maxLayer = l;
    const list = columns.get(l) ?? [];
    list.push(n);
    columns.set(l, list);
  }

  let maxRows = 1;
  for (const list of columns.values()) {
    if (list.length > maxRows) maxRows = list.length;
  }

  const contentHeight = maxRows * NODE_H + (maxRows - 1) * ROW_GAP;
  const posById = new Map<string, PositionedNode>();
  const positionedNodes: PositionedNode[] = [];

  for (let col = 0; col <= maxLayer; col++) {
    const list = columns.get(col) ?? [];
    const colHeight = list.length * NODE_H + Math.max(0, list.length - 1) * ROW_GAP;
    const offsetY = PAD_Y + (contentHeight - colHeight) / 2;
    list.forEach((node, idx) => {
      const x = PAD_X + col * (NODE_W + COL_GAP);
      const y = offsetY + idx * (NODE_H + ROW_GAP);
      const pn: PositionedNode = { node, x, y, w: NODE_W, h: NODE_H, layer: col };
      posById.set(node.id, pn);
      positionedNodes.push(pn);
    });
  }

  // Loop group frames
  const loopBoxes: LoopBox[] = [];
  for (const loop of graph.loops) {
    const wNode = posById.get(loop.worker_stage);
    const rNode = posById.get(loop.reviewer_stage);
    if (!wNode || !rNode) continue;
    const minX = Math.min(wNode.x, rNode.x) - 18;
    const maxX = Math.max(wNode.x + wNode.w, rNode.x + rNode.w) + 18;
    const minY = Math.min(wNode.y, rNode.y) - 24;
    const maxY = Math.max(wNode.y + wNode.h, rNode.y + rNode.h) + 18;
    loopBoxes.push({
      loop,
      x: minX,
      y: minY,
      w: maxX - minX,
      h: maxY - minY,
    });
  }

  let extraBottom = 0;
  const positionedEdges: PositionedEdge[] = [];
  for (const edge of graph.edges) {
    const from = posById.get(edge.from);
    const to = posById.get(edge.to);
    if (!from || !to) continue;

    if (edge.kind === "loop_back") {
      // Smooth curved arc sweeping underneath from reviewer -> worker
      const startX = from.x + from.w / 2;
      const startY = from.y + from.h;
      const endX = to.x + to.w / 2;
      const endY = to.y + to.h;
      const arcDepth = 68;
      const ctrlY = Math.max(startY, endY) + arcDepth;
      extraBottom = Math.max(extraBottom, arcDepth + 36);
      const path = `M ${startX} ${startY} C ${startX} ${ctrlY}, ${endX} ${ctrlY}, ${endX} ${endY + 4}`;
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
      const dx = Math.max(42, Math.abs(endX - startX) * 0.48);
      const path = `M ${startX} ${startY} C ${startX + dx} ${startY}, ${endX - dx} ${endY}, ${endX - 4} ${endY}`;
      positionedEdges.push({
        edge,
        path,
        labelX: (startX + endX) / 2,
        labelY: (startY + endY) / 2 - 10,
      });
    }
  }

  const width = Math.max(
    640,
    PAD_X * 2 + (maxLayer + 1) * NODE_W + maxLayer * COL_GAP,
  );
  const height = Math.max(320, PAD_Y * 2 + contentHeight + extraBottom);

  return {
    width,
    height,
    nodes: positionedNodes,
    edges: positionedEdges,
    loopBoxes,
  };
}
