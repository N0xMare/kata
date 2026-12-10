//! Deterministic stage placement engine (ADR 0006, ADR 0007, ADR 0008).
//!
//! Enforces fail-closed:
//! - Certified containment and non-revoked, non-lapsed live slot availability.
//! - `IsolationClass` (`Oci` vs `MicroVm`).
//! - Typed `BUILD_CACHE_CAPABILITY` (`build_cache_available`) for build-cache stages.
//! - ADR 0008 `Intermittent` offline-only boundary (`always_on_worker_unavailable`
//!   for every `Agent` or `EgressShell` stage).

use std::cmp::Reverse;

use serde::{Deserialize, Serialize};

use crate::node::{NodeAvailability, NodeIsolationClass};

/// Capability constant matching `kata-workflow`'s `BUILD_CACHE_CAPABILITY`.
pub const BUILD_CACHE_CAPABILITY: &str = "build_cache";

/// Named refusal when no eligible worker advertises `build_cache`.
pub const BUILD_CACHE_WORKER_UNAVAILABLE: &str = "build_cache_worker_unavailable";

/// Named refusal when an `Agent` or `Egress` stage matches only `Intermittent` workers.
pub const ALWAYS_ON_WORKER_UNAVAILABLE: &str = "always_on_worker_unavailable";

/// Named refusal when no live certified worker matches the requested `IsolationClass`.
pub const ISOLATION_WORKER_UNAVAILABLE: &str = "isolation_worker_unavailable";

/// Named refusal when no live certified worker meets the stage's declared memory box.
pub const MEMORY_CEILING_WORKER_UNAVAILABLE: &str = "memory_ceiling_worker_unavailable";

/// Named refusal when no live certified worker with free capacity exists.
pub const NO_ELIGIBLE_WORKER: &str = "no_eligible_worker";

/// Stage workload class governing ADR 0008 intermittent-node eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageWorkKind {
    /// Pure `NetPolicy::Offline` non-agent shell capsule: eligible for `AlwaysOn` or `Intermittent`.
    OfflineShell,
    /// Shell capsule with `NetPolicy::Egress`: MUST land on `AlwaysOn` only.
    EgressShell,
    /// Agent stage (Model Gateway backed): MUST land on `AlwaysOn` only.
    Agent,
}

impl StageWorkKind {
    /// True iff this workload is allowed to run on an `Intermittent` node (ADR 0008).
    #[must_use]
    pub const fn allows_intermittent(self) -> bool {
        matches!(self, Self::OfflineShell)
    }
}

/// Candidate node snapshot evaluated by [`place_stage`].
// Wire JSON snapshot matching ControlDO's node inventory fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementNode {
    pub node_id: String,
    pub node_name: String,
    pub online: bool,
    pub revoked: bool,
    pub lease_lapsed: bool,
    pub containment_certified: bool,
    pub isolation_class: NodeIsolationClass,
    pub build_cache_available: bool,
    pub availability: NodeAvailability,
    pub slots: u32,
    pub active_attempts: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Optional per-capsule memory ceiling advertised by this worker node (`DeploymentFacts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_capsule_memory_bytes: Option<u64>,
}

/// Stage placement demand evaluated against candidate nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementRequest {
    pub stage_id: String,
    pub work_kind: StageWorkKind,
    pub required_isolation: NodeIsolationClass,
    #[serde(default)]
    pub requires_build_cache: bool,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    /// Optional authored capsule memory requirement (`image.memory_mb` in bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_memory_bytes: Option<u64>,
}

/// Placement result returned by [`place_stage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PlacementDecision {
    Placed {
        node_id: String,
        node_name: String,
        isolation_class: NodeIsolationClass,
        availability: NodeAvailability,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Deterministically select an eligible worker node or return a named refusal.
#[must_use]
pub fn place_stage(req: &PlacementRequest, nodes: &[PlacementNode]) -> PlacementDecision {
    let live: Vec<&PlacementNode> = nodes
        .iter()
        .filter(|n| {
            n.online
                && !n.revoked
                && !n.lease_lapsed
                && n.containment_certified
                && n.slots > 0
                && n.active_attempts < n.slots
        })
        .collect();

    if live.is_empty() {
        return PlacementDecision::Refused {
            code: NO_ELIGIBLE_WORKER.to_owned(),
            reason: format!(
                "stage {:?} cannot be placed: zero live certified workers with free slots",
                req.stage_id
            ),
        };
    }

    let iso_matched: Vec<&PlacementNode> = live
        .into_iter()
        .filter(|n| n.isolation_class == req.required_isolation)
        .collect();
    if iso_matched.is_empty() {
        return PlacementDecision::Refused {
            code: ISOLATION_WORKER_UNAVAILABLE.to_owned(),
            reason: format!(
                "stage {:?} requires isolation {:?} but no live certified worker advertises it",
                req.stage_id, req.required_isolation
            ),
        };
    }

    let cache_matched: Vec<&PlacementNode> = if req.requires_build_cache {
        iso_matched
            .into_iter()
            .filter(|n| n.build_cache_available)
            .collect()
    } else {
        iso_matched
    };
    if cache_matched.is_empty() {
        return PlacementDecision::Refused {
            code: BUILD_CACHE_WORKER_UNAVAILABLE.to_owned(),
            reason: format!(
                "stage {:?} requires {BUILD_CACHE_CAPABILITY} on {:?} but no live worker has build cache configured",
                req.stage_id, req.required_isolation
            ),
        };
    }

    let avail_matched: Vec<&PlacementNode> = if req.work_kind.allows_intermittent() {
        cache_matched
    } else {
        cache_matched
            .into_iter()
            .filter(|n| n.availability == NodeAvailability::AlwaysOn)
            .collect()
    };
    if avail_matched.is_empty() {
        return PlacementDecision::Refused {
            code: ALWAYS_ON_WORKER_UNAVAILABLE.to_owned(),
            reason: format!(
                "stage {:?} ({:?}) cannot run on intermittent workers; no always_on worker available",
                req.stage_id, req.work_kind
            ),
        };
    }

    let mem_matched: Vec<&PlacementNode> = if let Some(req_mem) = req.required_memory_bytes {
        avail_matched
            .into_iter()
            .filter(|n| n.max_capsule_memory_bytes.is_none_or(|cap| cap >= req_mem))
            .collect()
    } else {
        avail_matched
    };
    if mem_matched.is_empty() {
        return PlacementDecision::Refused {
            code: MEMORY_CEILING_WORKER_UNAVAILABLE.to_owned(),
            reason: format!(
                "stage {:?} requires {} bytes memory but no live eligible worker satisfies that ceiling",
                req.stage_id,
                req.required_memory_bytes.unwrap_or(0)
            ),
        };
    }

    let mut eligible: Vec<&PlacementNode> = mem_matched
        .into_iter()
        .filter(|n| {
            req.required_capabilities.iter().all(|cap| {
                if cap == BUILD_CACHE_CAPABILITY {
                    n.build_cache_available
                } else {
                    n.capabilities.iter().any(|c| c == cap)
                }
            })
        })
        .collect();

    if eligible.is_empty() {
        return PlacementDecision::Refused {
            code: NO_ELIGIBLE_WORKER.to_owned(),
            reason: format!(
                "stage {:?} required capabilities {:?} matched no eligible worker",
                req.stage_id, req.required_capabilities
            ),
        };
    }

    // Deterministic tie-break: prefer AlwaysOn over Intermittent when load is equal,
    // then fewest active attempts, most remaining free slots, then lexicographic node_id.
    eligible.sort_by_key(|n| {
        let avail_rank = match n.availability {
            NodeAvailability::AlwaysOn => 0u8,
            NodeAvailability::Intermittent => 1u8,
        };
        let free = n.slots.saturating_sub(n.active_attempts);
        (
            n.active_attempts,
            Reverse(free),
            avail_rank,
            n.node_id.as_str(),
        )
    });

    let chosen = eligible[0];
    PlacementDecision::Placed {
        node_id: chosen.node_id.clone(),
        node_name: chosen.node_name.clone(),
        isolation_class: chosen.isolation_class,
        availability: chosen.availability,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(
        id: &str,
        iso: NodeIsolationClass,
        cache: bool,
        avail: NodeAvailability,
    ) -> PlacementNode {
        PlacementNode {
            node_id: id.to_owned(),
            node_name: id.to_owned(),
            online: true,
            revoked: false,
            lease_lapsed: false,
            containment_certified: true,
            isolation_class: iso,
            build_cache_available: cache,
            availability: avail,
            slots: 4,
            active_attempts: 0,
            capabilities: Vec::new(),
            max_capsule_memory_bytes: None,
        }
    }

    #[test]
    fn enforces_isolation_build_cache_and_intermittent_offline_boundary() {
        let intermittent_oci = node(
            "n-laptop",
            NodeIsolationClass::Oci,
            true,
            NodeAvailability::Intermittent,
        );
        let always_on_microvm = node(
            "n-kvm",
            NodeIsolationClass::MicroVm,
            false,
            NodeAvailability::AlwaysOn,
        );

        // Agent on OCI with only intermittent OCI worker -> always_on_worker_unavailable.
        let agent_refused = place_stage(
            &PlacementRequest {
                stage_id: "agent".to_owned(),
                work_kind: StageWorkKind::Agent,
                required_isolation: NodeIsolationClass::Oci,
                requires_build_cache: false,
                required_capabilities: Vec::new(),
                required_memory_bytes: None,
            },
            &[intermittent_oci.clone(), always_on_microvm.clone()],
        );
        assert!(matches!(
            agent_refused,
            PlacementDecision::Refused { ref code, .. } if code == ALWAYS_ON_WORKER_UNAVAILABLE
        ));

        // Egress on OCI with only intermittent OCI worker -> always_on_worker_unavailable.
        let egress_refused = place_stage(
            &PlacementRequest {
                stage_id: "egress".to_owned(),
                work_kind: StageWorkKind::EgressShell,
                required_isolation: NodeIsolationClass::Oci,
                requires_build_cache: false,
                required_capabilities: Vec::new(),
                required_memory_bytes: None,
            },
            std::slice::from_ref(&intermittent_oci),
        );
        assert!(matches!(
            egress_refused,
            PlacementDecision::Refused { ref code, .. } if code == ALWAYS_ON_WORKER_UNAVAILABLE
        ));

        // OfflineShell on OCI with intermittent worker -> Placed on laptop!
        let offline_ok = place_stage(
            &PlacementRequest {
                stage_id: "test".to_owned(),
                work_kind: StageWorkKind::OfflineShell,
                required_isolation: NodeIsolationClass::Oci,
                requires_build_cache: true,
                required_capabilities: Vec::new(),
                required_memory_bytes: None,
            },
            &[intermittent_oci],
        );
        assert!(matches!(
            offline_ok,
            PlacementDecision::Placed { ref node_id, .. } if node_id == "n-laptop"
        ));

        // MicroVm build_cache without build_cache_available -> build_cache_worker_unavailable.
        let cache_refused = place_stage(
            &PlacementRequest {
                stage_id: "build".to_owned(),
                work_kind: StageWorkKind::OfflineShell,
                required_isolation: NodeIsolationClass::MicroVm,
                requires_build_cache: true,
                required_capabilities: Vec::new(),
                required_memory_bytes: None,
            },
            &[always_on_microvm],
        );
        assert!(matches!(
            cache_refused,
            PlacementDecision::Refused { ref code, .. } if code == BUILD_CACHE_WORKER_UNAVAILABLE
        ));
    }

    #[test]
    fn enforces_node_capsule_memory_ceiling_fail_closed() {
        let mut small = node(
            "n-small",
            NodeIsolationClass::Oci,
            false,
            NodeAvailability::AlwaysOn,
        );
        small.max_capsule_memory_bytes = Some(2048 * 1024 * 1024);
        let mut big = node(
            "n-big",
            NodeIsolationClass::Oci,
            false,
            NodeAvailability::AlwaysOn,
        );
        big.max_capsule_memory_bytes = Some(8192 * 1024 * 1024);

        let req = PlacementRequest {
            stage_id: "rust-agent".to_owned(),
            work_kind: StageWorkKind::Agent,
            required_isolation: NodeIsolationClass::Oci,
            requires_build_cache: false,
            required_capabilities: Vec::new(),
            required_memory_bytes: Some(4096 * 1024 * 1024),
        };
        let refused = place_stage(&req, std::slice::from_ref(&small));
        assert!(matches!(
            refused,
            PlacementDecision::Refused { ref code, .. } if code == MEMORY_CEILING_WORKER_UNAVAILABLE
        ));
        let placed = place_stage(&req, &[small, big]);
        assert!(matches!(
            placed,
            PlacementDecision::Placed { ref node_id, .. } if node_id == "n-big"
        ));
    }
}
