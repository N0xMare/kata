//! Offline durable-authority administration operations owned by `kata-control`.
//!
//! Every mutating operation (`restore`, `upgrade --apply`, `repair-nucleus`,
//! `node environment release`) contends on the exact same kernel `flock(2)`
//! (`<data_dir>/main.lock`) held by `kata-control serve`, so maintenance can
//! never race a live control-plane server.

pub mod backup;
pub mod config_check;
pub mod node_environment;
pub mod repair_nucleus;
pub mod upgrade;

use kata_types::KataConfig;

/// Install node-scoped policy facts from a loaded `KataConfig` so the CHECK,
/// `config check`, and authorization doors agree on what this control plane
/// declares.
pub fn install_node_facts_from_config(cfg: &KataConfig) {
    kata_types::containment_policy::install_node_containment_policy(cfg.containment);
    kata_types::node_profile::mark_node_installed();
    kata_types::node_profile::install_node_budget_ceilings(
        kata_types::node_profile::NodeBudgetCeilings {
            output_bytes: cfg.node.output_bytes_ceiling,
            work_delta_bytes: cfg.node.work_delta_bytes_ceiling,
            work_delta_entries: cfg.node.work_delta_entries_ceiling,
            capsule_memory_bytes: cfg.node.capsule_memory_bytes_ceiling,
            capsule_process_count: cfg.node.capsule_process_count_ceiling,
        },
    );
    kata_types::node_profile::install_node_profile_ceilings(cfg.node.profile_ceilings.clone());
    kata_types::node_profile::install_node_agents(cfg.agents.clone());
    let egress_allow = cfg
        .node
        .egress_allow
        .iter()
        .filter_map(|spelling| {
            kata_types::execution_contract::EgressAuthority::from_authority_str(spelling).ok()
        })
        .collect::<std::collections::BTreeSet<_>>();
    kata_types::node_profile::install_node_egress_allow(egress_allow);
}
