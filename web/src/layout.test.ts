import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { computeGraphLayout, JOIN_H, JOIN_W, NODE_H, NODE_W } from "./layout.ts";
import type { ExecutionGraph, GraphNode } from "./api.ts";

function makeNode(id: string, overrides: Partial<GraphNode> = {}): GraphNode {
  return {
    id,
    kind: "shell",
    agent: "shell",
    state: "pending",
    iterations: 0,
    duration_ms: null,
    worker_id: null,
    sandbox: "oci",
    approval_required: false,
    in_loop: null,
    ...overrides,
  };
}

describe("computeGraphLayout", () => {
  it("lays out an acyclic fan-out/fan-in DAG into non-overlapping layers", () => {
    const graph: ExecutionGraph = {
      execution_id: "exec-dag",
      workflow_name: "sweep",
      status: "running",
      paused: false,
      pause_reason: null,
      submitted_at_ms: 1000,
      started_at_ms: 1050,
      finished_at_ms: null,
      elapsed_ms: 1200,
      running_cost_micro_usd: 0,
      error: null,
      is_cyclic: false,
      nodes: [
        makeNode("build", { state: "completed" }),
        makeNode("test", { state: "running" }),
        makeNode("lint", { state: "completed" }),
        makeNode("summary", { state: "pending" }),
      ],
      edges: [
        { from: "build", to: "summary", kind: "normal", label: null, active: false, traversed_count: 1 },
        { from: "test", to: "summary", kind: "normal", label: null, active: true, traversed_count: 0 },
        { from: "lint", to: "summary", kind: "normal", label: null, active: false, traversed_count: 1 },
      ],
      loops: [],
      pending_approvals: [],
      stats: {
        total_stages: 4,
        active_stages: 1,
        completed_stages: 2,
        failed_stages: 0,
        workers_alive: 1,
        slots_total: 2,
        active_assignments: 1,
      },
    };

    const layout = computeGraphLayout(graph);
    assert.equal(layout.nodes.length, 4);
    assert.equal(layout.edges.length, 3);
    assert.equal(layout.loopBoxes.length, 0);

    const byId = new Map(layout.nodes.map((n) => [n.node.id, n]));
    assert.equal(byId.get("build")!.layer, 0);
    assert.equal(byId.get("test")!.layer, 0);
    assert.equal(byId.get("lint")!.layer, 0);
    assert.equal(byId.get("summary")!.layer, 1);
    assert.ok(byId.get("summary")!.x > byId.get("build")!.x + NODE_W);

    // Parallel lanes in layer 0 must not vertically overlap.
    const ys = ["build", "test", "lint"]
      .map((id) => byId.get(id)!.y)
      .sort((a, b) => a - b);
    assert.ok(ys[1] - ys[0] >= NODE_H);
    assert.ok(ys[2] - ys[1] >= NODE_H);

    for (const edge of layout.edges) {
      assert.match(edge.path, /^M .* C /);
    }
  });

  it("ignores loop_back edges during layering and draws return arcs and loop boxes", () => {
    const graph: ExecutionGraph = {
      execution_id: "exec-loop",
      workflow_name: "implement",
      status: "running",
      paused: false,
      pause_reason: null,
      submitted_at_ms: 1000,
      started_at_ms: 1050,
      finished_at_ms: null,
      elapsed_ms: 4200,
      running_cost_micro_usd: 15000,
      error: null,
      is_cyclic: true,
      nodes: [
        makeNode("implement", { kind: "agent", agent: "default", state: "completed", iterations: 2, in_loop: "implement_loop" }),
        makeNode("verify", { kind: "shell", agent: "shell", state: "running", iterations: 2, in_loop: "implement_loop" }),
        makeNode("commit", { kind: "effect", agent: "workspace_effect", state: "pending", approval_required: true }),
      ],
      edges: [
        { from: "implement", to: "verify", kind: "normal", label: null, active: true, traversed_count: 2 },
        { from: "verify", to: "implement", kind: "loop_back", label: "refine", active: true, traversed_count: 1 },
        { from: "verify", to: "commit", kind: "normal", label: null, active: false, traversed_count: 0 },
      ],
      loops: [
        {
          id: "implement_loop",
          worker_stage: "implement",
          reviewer_stage: "verify",
          current_iteration: 2,
          max_iterations: 5,
          active: true,
        },
      ],
      pending_approvals: [],
      stats: {
        total_stages: 3,
        active_stages: 1,
        completed_stages: 1,
        failed_stages: 0,
        workers_alive: 1,
        slots_total: 2,
        active_assignments: 1,
      },
    };

    const layout = computeGraphLayout(graph);
    const byId = new Map(layout.nodes.map((n) => [n.node.id, n]));
    assert.equal(byId.get("implement")!.layer, 0);
    assert.equal(byId.get("verify")!.layer, 1);
    assert.equal(byId.get("commit")!.layer, 2);

    const loopEdge = layout.edges.find((e) => e.edge.kind === "loop_back");
    assert.ok(loopEdge, "expected loop_back edge");
    assert.match(loopEdge.path, /^M .* C /);
    assert.ok(
      loopEdge.labelY > byId.get("verify")!.y + NODE_H,
      "loop_back return arc should sweep underneath the loop stages",
    );

    assert.equal(layout.loopBoxes.length, 1);
    const box = layout.loopBoxes[0];
    assert.ok(box.x < byId.get("implement")!.x);
    assert.ok(box.x + box.w > byId.get("verify")!.x + NODE_W);
  });

  it("handles empty graphs safely", () => {
    const graph: ExecutionGraph = {
      execution_id: "exec-empty",
      workflow_name: "empty",
      status: "pending",
      paused: false,
      pause_reason: null,
      submitted_at_ms: 1000,
      started_at_ms: null,
      finished_at_ms: null,
      elapsed_ms: 0,
      running_cost_micro_usd: 0,
      error: null,
      is_cyclic: false,
      nodes: [],
      edges: [],
      loops: [],
      pending_approvals: [],
      stats: {
        total_stages: 0,
        active_stages: 0,
        completed_stages: 0,
        failed_stages: 0,
        workers_alive: 1,
        slots_total: 2,
        active_assignments: 0,
      },
    };

    const layout = computeGraphLayout(graph);
    assert.equal(layout.nodes.length, 0);
    assert.equal(layout.edges.length, 0);
    assert.ok(layout.width > 0 && layout.height > 0);
  });

  it("renders synthetic parallel join nodes using compact pill geometry", () => {
    const graph: ExecutionGraph = {
      execution_id: "exec-join",
      workflow_name: "fanout",
      status: "completed",
      paused: false,
      pause_reason: null,
      submitted_at_ms: 1000,
      started_at_ms: 1000,
      finished_at_ms: 2000,
      elapsed_ms: 1000,
      running_cost_micro_usd: 0,
      error: null,
      is_cyclic: false,
      nodes: [
        makeNode("lane_0", { state: "completed" }),
        makeNode("lane_1", { state: "completed" }),
        makeNode("__parallel_join_0", { kind: "join", state: "completed" }),
      ],
      edges: [
        { from: "lane_0", to: "__parallel_join_0", kind: "normal", label: null, active: false, traversed_count: 1 },
        { from: "lane_1", to: "__parallel_join_0", kind: "normal", label: null, active: false, traversed_count: 1 },
      ],
      loops: [],
      pending_approvals: [],
      stats: {
        total_stages: 3,
        active_stages: 0,
        completed_stages: 3,
        failed_stages: 0,
        workers_alive: 1,
        slots_total: 2,
        active_assignments: 0,
      },
    };

    const layout = computeGraphLayout(graph);
    const join = layout.nodes.find((n) => n.node.id === "__parallel_join_0")!;
    assert.equal(join.w, JOIN_W);
    assert.equal(join.h, JOIN_H);
    assert.equal(join.layer, 1);
  });
});
