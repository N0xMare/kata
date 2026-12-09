//! The capsule rules the CHECK and capsule assembly share.
//!
//! Pure rules live in [`kata_program_ir::capsule_rules`] and are re-exported
//! here; the check-face helpers ([`checked_capsule_networks`],
//! [`checked_capsule_networks_with_facts`]) remain in `kata-program` beside
//! `crate::preflight::CheckedCapsuleNetwork`.

pub use kata_program_ir::capsule_rules::*;
use kata_types::KataResult;

use crate::execution_program::ExecutionProgramStage;

/// What each capsule `stage` can run WILL get as its network on this node, as
/// every check face states it — [`capsule_network_for`] over the installed node
/// facts, labelled by
/// [`kata_types::execution_contract::CapsuleNetworkPosture::of`].
///
/// One row per capsule the stage can dispatch: a shell stage's one capsule
/// (no agent); an agent stage's primary, then — for a fallback panel — every
/// later member, in panel order, because a failure retry advances to each
/// one. A member is judged exactly as the CHECK's agent door judges it: the
/// stage with its `agent_label` set to that member.
///
/// Empty for a stage that runs no capsule (an in-process workspace effect or
/// forge export, a main-resolved wait, join or invocation — every stage whose
/// class is not `Contained`) and on a process with no installed node, where
/// the agent block and the node's `egress_allow` are unknown (`kata check`
/// reports those facts DEFERRED).
///
/// It is the prediction for a dispatch under the node as installed now: the
/// capsule's network is minted at assembly from the same facts, and the
/// execution record states what each declared capsule actually got.
///
/// # Errors
///
/// `adapter_undeclared` / `adapter_unqualified` / `credential_undeclared` (and
/// the launch's other doors) for an agent member whose block cannot name an
/// adapter or a credential — each one the `oci` CHECK refuses first, for the
/// primary and every panel member.
pub fn checked_capsule_networks(
    stage: &ExecutionProgramStage,
    profiles: &std::collections::BTreeMap<String, kata_types::sandbox::SandboxProfile>,
) -> KataResult<Vec<crate::preflight::CheckedCapsuleNetwork>> {
    let installed = kata_types::deployment_facts::DeploymentFacts::from_installed_process();
    checked_capsule_networks_with_facts(stage, profiles, installed.as_ref())
}

/// Pure form of [`checked_capsule_networks`] taking an explicit
/// [`DeploymentFacts`](kata_types::deployment_facts::DeploymentFacts) snapshot
/// rather than reading process globals. `None` represents a node-less check and
/// returns an empty list (those facts are deferred).
pub fn checked_capsule_networks_with_facts(
    stage: &ExecutionProgramStage,
    profiles: &std::collections::BTreeMap<String, kata_types::sandbox::SandboxProfile>,
    facts: Option<&kata_types::deployment_facts::DeploymentFacts>,
) -> KataResult<Vec<crate::preflight::CheckedCapsuleNetwork>> {
    use kata_types::execution_contract::CapsuleNetworkPosture;
    let Some(facts) = facts else {
        return Ok(Vec::new());
    };
    if stage.execution_class.containment != kata_types::execution_class::Containment::Contained {
        return Ok(Vec::new());
    }
    let Some(net) = authored_net(stage, profiles) else {
        return Ok(Vec::new());
    };
    let network = capsule_network_for(&net, facts.egress_allow());
    if is_shell_class(stage) {
        return Ok(vec![crate::preflight::CheckedCapsuleNetwork {
            agent: None,
            network: CapsuleNetworkPosture::of(&network),
        }]);
    }
    let mut members = vec![stage.clone()];
    for fallback in stage.op.agent_panel.iter().skip(1) {
        let mut member = stage.clone();
        member.op.agent_label = Some(fallback.clone());
        members.push(member);
    }
    members
        .iter()
        .map(|member| {
            checked_agent_block(member, facts)?;
            Ok(crate::preflight::CheckedCapsuleNetwork {
                agent: Some(stage_agent_label(member).to_owned()),
                network: CapsuleNetworkPosture::of(&network),
            })
        })
        .collect()
}

/// One agent member's `[agents.<label>]` block at CHECK: it names an
/// adapter this build carries, launches, and declares a credential that adapter
/// can be served by.
fn checked_agent_block(
    member: &ExecutionProgramStage,
    facts: &kata_types::deployment_facts::DeploymentFacts,
) -> KataResult<()> {
    let label = stage_agent_label(member);
    let config = facts.agent(label).ok_or_else(|| {
        refused(&format!(
            "adapter_undeclared: stage {} selects agent `{label}`, and this node declares no \
             `[agents.{label}]` block at all",
            member.stage_id.0,
        ))
    })?;
    let adapter = config.capsule_launch().map_err(|problem| {
        refused(&format!(
            "{}: stage {} selects agent `{label}`, whose `[agents.{label}]` {}",
            problem.door(),
            member.stage_id.0,
            problem.describe(),
        ))
    })?;
    capsule_credential(member, config, adapter)?;
    Ok(())
}
