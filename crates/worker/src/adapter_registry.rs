//! The production agent-adapter registry: one adapter per
//! [`AdapterKind`](kata_types::agent::AdapterKind), keyed by the kind that
//! declares it.
//!
//! All three agent kinds (`nanocode_openai`, `nanocode_anthropic`,
//! `nanocode_antigravity`) are served through [`CapsuleHarnessAdapter`], which
//! drives the in-capsule `kata-harness` child over Toolhost Protocol v3 +
//! Harness Protocol v2 and relays model calls from the worker host through
//! [`crate::harness_relay::HarnessModelRelay`] (ADR 0003 Stage S4).
//!
//! `kata-worker` links ZERO `nanocode-*`, `djs-*`, or `kata-code-mode-host`
//! crates: Code Mode limits and execution belong strictly inside in-capsule
//! `kata-harness`.

use std::sync::Arc;

use kata_agent::adapter::AgentAdapter;
use kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry;

use crate::harness_adapter::CapsuleHarnessAdapter;

/// One adapter per kind (`the_registry_serves_every_kind`).
#[must_use]
pub fn production() -> StaticAgentAdapterRegistry {
    StaticAgentAdapterRegistry::new([
        Arc::new(harness(CapsuleHarnessAdapter::openai())) as Arc<dyn AgentAdapter>,
        Arc::new(harness(CapsuleHarnessAdapter::anthropic())),
        Arc::new(harness(CapsuleHarnessAdapter::antigravity())),
    ])
}

/// A shipped build's capsule-harness adapter: its host-side Model Relay talks
/// strictly to canonical provider/gateway endpoints, and no configuration names
/// an arbitrary endpoint.
#[cfg(not(feature = "test-support"))]
const fn harness(adapter: CapsuleHarnessAdapter) -> CapsuleHarnessAdapter {
    adapter
}

/// TEST SUPPORT — a `test-support` build (never a shipped one: only
/// dev-dependencies enable the feature) points a kind's host-side Model Relay
/// at the URL in `KATA_TEST_NANOCODE_OPENAI_URL` (Responses base, `…/v1`),
/// `KATA_TEST_NANOCODE_ANTHROPIC_URL` (Messages URL), or
/// `KATA_TEST_NANOCODE_ANTIGRAVITY_URL` (Gemini/Antigravity base) when this
/// process's environment sets it, and logs that it did. Unset, the adapter is
/// the shipped one.
#[cfg(feature = "test-support")]
fn harness(adapter: CapsuleHarnessAdapter) -> CapsuleHarnessAdapter {
    use kata_agent::adapter::AgentAdapter as _;
    let kind = adapter.kind();
    let var = match kind {
        kata_types::agent::AdapterKind::NanocodeAnthropic => "KATA_TEST_NANOCODE_ANTHROPIC_URL",
        kata_types::agent::AdapterKind::NanocodeOpenai => "KATA_TEST_NANOCODE_OPENAI_URL",
        kata_types::agent::AdapterKind::NanocodeAntigravity => "KATA_TEST_NANOCODE_ANTIGRAVITY_URL",
    };
    let Some(url) = std::env::var_os(var).and_then(|url| url.into_string().ok()) else {
        return adapter;
    };
    tracing::warn!(
        "test-support: {} model requests go to {url} (`{var}`)",
        kind.as_label()
    );
    adapter.with_endpoint(crate::harness_relay::TestEndpoint {
        url,
        websocket_url: None,
    })
}

#[cfg(test)]
mod tests {
    use kata_agent::adapter::capsule_registry::AgentAdapterRegistry;
    use kata_types::agent::AdapterKind;

    /// The production registry serves an adapter for every kind, each its
    /// own: the CHECK admits every kind, so a kind with no adapter would pass
    /// it and be refused `adapter_unavailable` at dispatch. A new kind cannot
    /// land without registering its adapter (`AdapterKind::ALL` is the sweep).
    ///
    /// **Would red if:** a kind were left out of `production()` (watched:
    /// `nanocode_openai` unregistered).
    #[test]
    fn the_registry_serves_every_kind() {
        let registry = super::production();
        for kind in AdapterKind::ALL {
            let adapter = registry.adapter(kind).unwrap_or_else(|| {
                panic!("{}: the production registry serves it", kind.as_label())
            });
            assert_eq!(adapter.kind(), kind, "the adapter serves its own kind");
        }
    }

    /// Two adapters declaring one kind are refused at construction, not kept
    /// last-wins.
    #[test]
    #[should_panic(expected = "a kind is registered exactly once")]
    fn a_kind_registered_twice_panics() {
        use std::sync::Arc;
        let _ = kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([
            Arc::new(crate::harness_adapter::CapsuleHarnessAdapter::openai())
                as Arc<dyn kata_agent::adapter::AgentAdapter>,
            Arc::new(crate::harness_adapter::CapsuleHarnessAdapter::openai()),
        ]);
    }
}
