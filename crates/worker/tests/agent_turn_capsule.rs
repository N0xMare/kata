//! The `CapsuleProcess::Agent` arm's WHOLE worker composition, host-free:
//! [`CapsuleHarnessAdapter`] + [`HarnessModelRelay`] drive a turn against a
//! mock model provider over a protocol-faithful in-process mock
//! `kata-toolhost` v3 + `kata-harness` v1 peer (`fixtures/mock_harness.rs`),
//! launched through an `InteractivePlacement` double — exercising the launch /
//! open / prompt / host-relay / outcome / close / teardown / CAS-publish /
//! durable-adjudication pipeline end to end without a container and with ZERO
//! `kata-agent-nanocode` or QuickJS linked into `kata-worker` (ADR 0003 S4).
//!
//! External oracles, per cell: response & evidence bytes read out of the rig's
//! CAS by their published ref (including inline SQLite rows on a second
//! read-only handle), attempt root disposition read off the filesystem,
//! upstream HTTP/WS requests read off the mock provider's own log, and durable
//! refusal verdicts/charges read off a second read-only `OperationalDb` handle.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kata_agent::adapter::InteractiveProcess;
use kata_agent::resource_bounds::TeardownOutcome;
use kata_core::store::cas::CasStore;
use kata_harness_protocol::{
    HarnessToWorker, RelayedProtocol, WireFailedTurnCharge, WireTurnOutcome, WorkerToHarness,
};
use kata_transport::types::{CapsuleAssignment, CapsuleRef, TraceContext, WorkerMessage};
use kata_types::agent::{AdapterKind, SessionEvidenceEvent};
use kata_types::cache::TokenUsage;
use kata_types::effect::{DeliveryFailureProvenance, ProviderFailureClass};
use kata_types::execution_contract::{
    AgentTurnSpec, ArtifactId, ArtifactPrivacy, ArtifactRef, Capsule, CapsuleBudgets,
    CapsuleNetwork, CapsuleProcess, EnvironmentId, GuestAccess, GuestMapping, GuestPath,
    OccurrenceId, PlatformRef, PreparedActionId,
};
use kata_types::primitives::FixedBytes;
use kata_types::tree_artifact::TreeManifest;
use kata_worker::capsule_execution::{CapsuleExecution, execute_capsule_frame};
use kata_worker::harness_adapter::CapsuleHarnessAdapter;
use kata_worker::harness_relay::TestEndpoint;
use kata_worker::interactive_capsule::{InteractivePlacement, InteractiveTeardown};
use kata_worker::materialize::{BlobSource as _, TreeResolver};
use kata_worker::oci_driver::{OciDriveRefusal, OciStageOutput, OciStageRequest};
use kata_worker::result_publication::CasBlobSink;
use kata_worker::work_delta::MaterializationSnapshot;
use smol_str::SmolStr;

#[path = "fixtures/mock_harness.rs"]
mod mock_harness;
#[path = "../../agent-nanocode/tests/fixtures/mock_provider.rs"]
#[allow(dead_code)]
mod mock_provider;

static AGENT_ADAPTERS: std::sync::LazyLock<
    kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry,
> = std::sync::LazyLock::new(kata_worker::adapter_registry::production);

// ---------------------------------------------------------------------------
// The rig — the same CAS + directory shape `capsule_worker_context` carries
// ---------------------------------------------------------------------------

struct Rig {
    dir: tempfile::TempDir,
    cas: CasStore,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let cas = CasStore::open(dir.path().join("cas.db"), dir.path().join("cas"))
        .expect("the content store opens");
    Rig { dir, cas }
}

impl Rig {
    fn reader(&self) -> kata_worker::materialize::LocalCasBlobSource {
        kata_worker::materialize::LocalCasBlobSource::open(
            &self.dir.path().join("cas.db"),
            &self.dir.path().join("cas"),
        )
        .expect("the store opens read-only")
    }

    fn publish_prompt(&self, text: &str) -> ArtifactId {
        let durable = self
            .cas
            .put_durable(text.as_bytes())
            .expect("the prompt publishes");
        ArtifactRef::new(
            durable.object_id(),
            durable.size(),
            ArtifactPrivacy::Private,
        )
        .id()
    }
}

// ---------------------------------------------------------------------------
// Doubles
// ---------------------------------------------------------------------------

struct FakeTeardown {
    attempt_root: std::path::PathBuf,
    owned_root: Option<kata_worker::attempt_root::OwnedAttemptRoot>,
}

#[async_trait::async_trait]
impl InteractiveTeardown for FakeTeardown {
    fn attempt_root(&self) -> &std::path::Path {
        &self.attempt_root
    }

    fn container_id(&self) -> &'static str {
        "fake-harness-capsule"
    }

    fn work_snapshot(&self) -> Option<&MaterializationSnapshot> {
        None
    }

    fn take_attempt_root(&mut self) -> Option<kata_worker::attempt_root::OwnedAttemptRoot> {
        self.owned_root.take()
    }

    fn take_egress(&mut self) -> Option<kata_worker::egress_proxy::EgressProxy> {
        INJECTED_EGRESS
            .lock()
            .expect("the egress injector is unpoisoned")
            .take()
    }

    async fn teardown(self: Box<Self>) -> TeardownOutcome {
        INJECTED_TEARDOWN
            .lock()
            .expect("the teardown injector is unpoisoned")
            .take()
            .unwrap_or(TeardownOutcome::Confirmed {
                probe: kata_agent::resource_bounds::TeardownProbe::CgroupPopulation,
                elapsed_ms: 0,
            })
    }
}

static INJECTED_TEARDOWN: Mutex<Option<TeardownOutcome>> = Mutex::new(None);
static INJECTED_EGRESS: Mutex<Option<kata_worker::egress_proxy::EgressProxy>> = Mutex::new(None);

struct FixtureTrees {
    tree: ArtifactId,
    refs: Vec<(ArtifactId, ArtifactRef)>,
}

impl TreeResolver for FixtureTrees {
    fn tree_manifest(&self, artifact: ArtifactId) -> kata_types::KataResult<TreeManifest> {
        assert_eq!(artifact, self.tree, "the fixture maps one tree manifest");
        TreeManifest::new(Vec::new())
    }

    fn tree_reference(&self, artifact: ArtifactId) -> kata_types::KataResult<ArtifactRef> {
        self.refs
            .iter()
            .find(|(id, _)| *id == artifact)
            .map(|(_, reference)| reference.clone())
            .ok_or_else(|| {
                kata_types::KataError::Validation(format!(
                    "fixture resolver: artifact {} is unmapped",
                    artifact.0
                ))
            })
    }
}

struct FixedIndex(Option<kata_worker::plane_index::EnvironmentClaim>);

impl kata_worker::plane_index::EnvironmentIndex for FixedIndex {
    fn environment_claim(
        &self,
        _environment: EnvironmentId,
    ) -> kata_types::KataResult<Option<kata_worker::plane_index::EnvironmentClaim>> {
        Ok(self.0)
    }
}

struct FixedProbe(bool);

impl kata_worker::materialize::StorePathProbe for FixedProbe {
    fn inspect(
        &self,
        _path: &kata_types::nix_environment::StorePath,
    ) -> kata_types::KataResult<Option<kata_worker::materialize::StorePathKind>> {
        Ok(self
            .0
            .then_some(kata_worker::materialize::StorePathKind::Directory))
    }
}

fn publish_manifest(rig: &Rig) -> (EnvironmentId, kata_worker::plane_index::EnvironmentClaim) {
    use kata_types::nix_environment::{
        ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
        RetentionClass, RetentionIntent,
    };
    let store_path = kata_types::nix_environment::StorePath::new(
        "/nix/store/0000000000000000000000000000000a-bash-5.2",
    )
    .expect("a legal store path");
    let manifest = NixEnvironmentManifest::new(
        "agent-turn-fixture",
        PlatformRef::new(
            "x86_64-linux",
            kata_types::primitives::ContentHash::new([0x33; 32]),
        ),
        Provenance::StorePaths {
            nixpkgs_attribute: SmolStr::new("fixture"),
        },
        vec![store_path.clone()],
        vec![ClosureEntry {
            store_path,
            nar_hash: SmolStr::new("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            nar_size: 2_048,
            references: Vec::new(),
            ca: None,
        }],
        Vec::new(),
        IntegrityPolicy {
            verify: NarVerification::NarHashOnly,
            sigs_needed: 0,
            required_signers: Vec::new(),
            allow_unsigned_content_addressed: true,
            verify_contents_at_declare: false,
        },
        ArtifactPrivacy::Public,
        RetentionIntent {
            class: RetentionClass::Authoritative,
        },
        "fixture",
    )
    .expect("the manifest is well formed");
    let bytes = manifest.manifest_bytes().expect("manifest bytes");
    let durable = rig.cas.put_durable(&bytes).expect("the manifest publishes");
    let claim = kata_worker::plane_index::ObjectClaim {
        object: durable.object_id(),
        size_bytes: durable.size(),
    };
    let artifact = ArtifactId(kata_types::cache::cas_address_for_canonical_bytes(&bytes).hash());
    (
        manifest.environment_ref(artifact).id(),
        kata_worker::plane_index::EnvironmentClaim {
            manifest: claim,
            released: false,
            root_promoted: true,
        },
    )
}

fn empty_tree(rig: &Rig) -> (ArtifactId, ArtifactRef) {
    let manifest = TreeManifest::new(Vec::new()).expect("the empty manifest");
    let bytes = manifest.manifest_bytes().expect("manifest bytes");
    let durable = rig
        .cas
        .put_durable(&bytes)
        .expect("the empty tree publishes");
    let reference = ArtifactRef::new(durable.object_id(), durable.size(), ArtifactPrivacy::Public);
    (reference.id(), reference)
}

fn agent_capsule(
    occurrence: OccurrenceId,
    environment: EnvironmentId,
    tree: ArtifactId,
    prompt: ArtifactId,
) -> Capsule {
    agent_capsule_with(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeOpenai,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("gpt-6-luna".into()),
    )
}

fn fixture_credentials() -> kata_worker::agent_credential::AgentCredentialSource {
    kata_worker::agent_credential::AgentCredentialSource::for_test(
        std::collections::BTreeMap::from([(
            "KATA_FIXTURE_TOKEN".to_owned(),
            "sk-fixture-token".to_owned(),
        )]),
    )
}

fn agent_capsule_with(
    occurrence: OccurrenceId,
    environment: EnvironmentId,
    tree: ArtifactId,
    prompt: ArtifactId,
    adapter: AdapterKind,
    credential: Option<kata_types::execution_contract::TurnCredentialRef>,
    model: Option<SmolStr>,
) -> Capsule {
    agent_capsule_budgeted(
        occurrence,
        environment,
        tree,
        prompt,
        adapter,
        credential,
        model,
        30_000,
    )
}

#[allow(clippy::too_many_arguments)]
fn agent_capsule_budgeted(
    occurrence: OccurrenceId,
    environment: EnvironmentId,
    tree: ArtifactId,
    prompt: ArtifactId,
    adapter: AdapterKind,
    credential: Option<kata_types::execution_contract::TurnCredentialRef>,
    model: Option<SmolStr>,
    wall_time_ms: u64,
) -> Capsule {
    let mapping = |guest: &str| GuestMapping {
        artifact: tree,
        guest_path: GuestPath::new(guest).expect("a guest path"),
        access: GuestAccess::ReadWrite,
    };
    Capsule::new(
        occurrence,
        PreparedActionId(FixedBytes([9u8; 32])),
        environment,
        PlatformRef::new(
            "x86_64-linux",
            FixedBytes(*blake3::hash(b"agent-turn-capsule").as_bytes()),
        )
        .id(),
        vec![mapping("/work"), mapping("/out"), mapping("/tmp")],
        CapsuleProcess::Agent(AgentTurnSpec {
            adapter,
            provider: None,
            model,
            reasoning_effort: None,
            output_schema: None,
            prompt,
            credential,
            env: std::collections::BTreeMap::new(),
        }),
        CapsuleNetwork::Offline,
        None,
        CapsuleBudgets {
            wall_time_ms,
            output_bytes: 64 * 1024,
            memory_bytes: 512 * 1024 * 1024,
            process_count: 64,
            result_bytes: 64 * 1024 * 1024,
            result_entries: 10_000,
            work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
            work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
        },
        None,
    )
    .expect("the capsule is well formed")
}

fn publish_capsule(rig: &Rig, capsule: &Capsule) -> CapsuleRef {
    let bytes = serde_json::to_vec(capsule).expect("the capsule serializes");
    let durable = rig.cas.put_durable(&bytes).expect("the capsule publishes");
    CapsuleRef {
        id: capsule.id(),
        object: durable.object_id(),
        size_bytes: durable.size(),
    }
}

fn frame_for(capsule: CapsuleRef, occurrence: OccurrenceId) -> CapsuleAssignment {
    CapsuleAssignment {
        attempt_id: ulid::Ulid::new(),
        execution_id: ulid::Ulid::new(),
        occurrence_id: occurrence,
        capsule,
        lease_epoch: 3,
        placed_on: SmolStr::new("agent-turn-1"),
        command_id: None,
        effect_domain: None,
        start_deadline_ms: None,
        progress_visibility: kata_types::workflow::ProgressVisibility::Off,
        trace: TraceContext::default(),
        isolation: None,
        worker_incarnation: 0,
        control_generation: 0,
        control_incarnation: 0,
    }
}

fn prompt_ref(rig: &Rig, _prompt: ArtifactId) -> ArtifactRef {
    let durable = rig
        .cas
        .put_durable(b"write the file")
        .expect("the prompt bytes publish");
    ArtifactRef::new(
        durable.object_id(),
        durable.size(),
        ArtifactPrivacy::Private,
    )
}

fn credential_ref(
    mode: kata_types::metering::CredentialMode,
    source: kata_types::execution_contract::CredentialSource,
) -> kata_types::execution_contract::TurnCredentialRef {
    kata_types::execution_contract::TurnCredentialRef { mode, source }
}

fn contains_token_window(text: &str, token: &str) -> bool {
    const WINDOW: usize = 12;
    if token.len() < WINDOW {
        return text.contains(token);
    }
    (0..=token.len() - WINDOW).any(|offset| text.contains(&token[offset..offset + WINDOW]))
}

fn assert_token_absent_from_cas(rig: &Rig, token: &str) {
    let cas_dir = rig.dir.path().join("cas");
    let mut hits = Vec::new();
    fn scan(dir: &std::path::Path, token: &str, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("a cas subdirectory lists") {
            let entry = entry.expect("a cas entry");
            if entry.file_type().expect("a file type").is_dir() {
                scan(&entry.path(), token, hits);
            } else {
                let bytes = std::fs::read(entry.path()).expect("a cas blob reads");
                if let Ok(text) = String::from_utf8(bytes)
                    && contains_token_window(&text, token)
                {
                    hits.push(entry.path().display().to_string());
                }
            }
        }
    }
    scan(&cas_dir, token, &mut hits);
    assert!(
        hits.is_empty(),
        "a 12-byte window of the lifted token landed in durable objects: {hits:?}"
    );

    let raw = rusqlite::Connection::open_with_flags(
        rig.dir.path().join("cas.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("the raw cas.db handle opens");
    let mut statement = raw
        .prepare("SELECT object_id, blob FROM cas_objects WHERE blob IS NOT NULL")
        .expect("the inline-blob query prepares");
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .expect("the inline rows read");
    let mut inline_hits = Vec::new();
    for row in rows {
        let (id, blob) = row.expect("an inline row decodes");
        if let Ok(text) = String::from_utf8(blob)
            && contains_token_window(&text, token)
        {
            inline_hits.push(format!("cas_objects row {}", hex::encode(id)));
        }
    }
    assert!(
        inline_hits.is_empty(),
        "a 12-byte window of the lifted token landed in INLINE cas rows: {inline_hits:?}"
    );
}

fn durable_failure_transition(
    dir: &std::path::Path,
    refusal: &kata_worker::capsule_execution::CapsuleAttemptRefusal,
) -> String {
    use kata_core::operational::{
        AttemptClaimSpec, CommandSpec, OccurrenceBinding, WorkerFailureInput, WorkerFailurePlan,
        WorkerFailureResolution,
    };
    let op_path = dir.join("operational.db");
    let db = kata_core::OperationalDb::open(&op_path).expect("the operational db opens");
    let execution_id = ulid::Ulid::new();
    let attempt_id = ulid::Ulid::new();
    let program_hash = kata_types::primitives::ContentHash::new([7; 32]);
    let invocation =
        kata_types::idempotency::canonicalize_args(&serde_json::json!({"schema_version":1}));
    db.submit_execution(
        execution_id,
        &kata_core::ProgramRecord {
            program_hash,
            schema_version: 4,
            program_json: b"{}".to_vec(),
        },
        &kata_core::InvocationRecord {
            schema_version: 1,
            kind: kata_core::InvocationKind::Workflow,
            admission_digest: kata_types::identity_algebra::AdmissionDigest(
                kata_types::primitives::ContentHash::new(*blake3::hash(&invocation).as_bytes()),
            ),
            invocation_json: invocation,
        },
    )
    .expect("the execution submits");
    db.mark_running(execution_id).expect("the execution runs");
    db.dispatch_attempt(
        execution_id,
        attempt_id,
        ulid::Ulid::new(),
        &AttemptClaimSpec {
            stage_id: "only".into(),
            initial_state: "pending".to_string(),
            assignment_json: br#"{"capsule":{"stage_name":"fixture"}}"#.to_vec(),
            run_ordinal: 0,
            worker_id: Some("worker".into()),
            occurrence: OccurrenceBinding::for_test(execution_id, "only"),
        },
        &CommandSpec {
            command_json: b"{}".to_vec(),
        },
    )
    .expect("the attempt dispatches");
    let current = db
        .recovered_attempt(attempt_id)
        .expect("the attempt reads")
        .expect("the dispatched attempt exists");
    let input = WorkerFailureInput {
        execution_id,
        attempt_id,
        attempt_ordinal: current.row.attempt_ordinal,
        lease_epoch: current.row.lease_epoch,
        worker_id: "worker".into(),
        reason: refusal.reason.clone(),
        verdict: refusal.performed,
        usage: refusal.usage.clone().map(|usage| *usage),
        provider_failure: refusal.provider_failure,
    };
    let plan = WorkerFailurePlan {
        expected: current.placement_expectation().expect("the placement"),
        program_hash,
        expected_standing_stop: false,
        resolution: WorkerFailureResolution::Failed {
            reason: "the checked program's terminal policy".into(),
        },
        verdict_override: None,
        terminal_charge_override: None,
    };
    assert_eq!(
        db.buffer_worker_failure(&input)
            .expect("the failure buffers"),
        kata_core::operational::WorkerFailureOffer::Ready,
        "the generated input is current"
    );
    db.adjudicate_worker_failure(&input, &plan)
        .expect("the failure adjudicates")
        .expect("the current fence accepts it");
    drop(db);
    let raw = rusqlite::Connection::open_with_flags(
        &op_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("the raw handle opens");
    let payload: Vec<u8> = raw
        .query_row(
            "SELECT payload_json FROM transitions WHERE kind='event_accepted'",
            [],
            |row| row.get(0),
        )
        .expect("the acceptance transition row reads");
    String::from_utf8(payload).expect("the transition payload is UTF-8")
}

fn durable_payload(
    refusal: &kata_worker::capsule_execution::CapsuleAttemptRefusal,
) -> serde_json::Value {
    let dir = tempfile::tempdir().expect("an operational db directory");
    serde_json::from_str(&durable_failure_transition(dir.path(), refusal))
        .expect("the transition payload is JSON")
}

fn durable_worker_reason(
    refusal: &kata_worker::capsule_execution::CapsuleAttemptRefusal,
) -> String {
    durable_payload(refusal)["worker_reason"]
        .as_str()
        .expect("the transition carries the worker's reason")
        .to_owned()
}

// ---------------------------------------------------------------------------
// Mock capsule driver wrapping `mock_harness::start`
// ---------------------------------------------------------------------------

type HarnessHandler = Box<
    dyn FnOnce(
            mock_harness::MockCapsulePeer,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send,
>;

struct HarnessPlacement {
    process: Box<dyn InteractiveProcess>,
    attempt_root: std::path::PathBuf,
    owned_root: kata_worker::attempt_root::OwnedAttemptRoot,
}

impl InteractivePlacement for HarnessPlacement {
    fn attempt_root(&self) -> &std::path::Path {
        &self.attempt_root
    }

    fn container_id(&self) -> &'static str {
        "fake-harness"
    }

    fn into_halves(self: Box<Self>) -> (Box<dyn InteractiveProcess>, Box<dyn InteractiveTeardown>) {
        (
            self.process,
            Box::new(FakeTeardown {
                attempt_root: self.attempt_root,
                owned_root: Some(self.owned_root),
            }),
        )
    }
}

struct MockHarnessDriver {
    attempt_root: std::path::PathBuf,
    handler: Mutex<Option<HarnessHandler>>,
    witness: Mutex<Option<mock_harness::MockWitness>>,
}

impl MockHarnessDriver {
    fn new<F, Fut>(attempt_root: std::path::PathBuf, handler: F) -> Self
    where
        F: FnOnce(mock_harness::MockCapsulePeer) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Self {
            attempt_root,
            handler: Mutex::new(Some(Box::new(move |peer| Box::pin(handler(peer))))),
            witness: Mutex::new(None),
        }
    }

    fn take_witness(&self) -> Option<mock_harness::MockWitness> {
        self.witness.lock().unwrap().take()
    }
}

#[async_trait::async_trait]
impl kata_worker::oci_driver::CapsuleDriver for MockHarnessDriver {
    async fn drive_capsule(
        &self,
        _attempt_tag: &str,
        _request: &OciStageRequest<'_>,
        _assign_by: std::time::Instant,
        _cancel: tokio::sync::oneshot::Receiver<String>,
    ) -> Result<OciStageOutput, OciDriveRefusal> {
        unreachable!("the fixture mints only Agent capsules")
    }

    async fn launch_interactive(
        &self,
        _attempt_tag: &str,
        _request: &OciStageRequest<'_>,
    ) -> Result<
        Box<dyn InteractivePlacement>,
        kata_worker::interactive_capsule::InteractiveLaunchRefusal,
    > {
        let owned_root = kata_worker::attempt_root::OwnedAttemptRoot::acquire(&self.attempt_root)
            .map_err(|error| {
            kata_worker::interactive_capsule::InteractiveLaunchRefusal::Placement(
                OciDriveRefusal::AttemptRootUnavailable(error),
            )
        })?;
        for guest in ["work", "out"] {
            std::fs::create_dir_all(self.attempt_root.join(guest)).expect("the guest roots");
        }
        let handler = self
            .handler
            .lock()
            .unwrap()
            .take()
            .expect("MockHarnessDriver launched once");
        let (process, witness) = mock_harness::start(handler);
        *self.witness.lock().unwrap() = Some(witness);
        Ok(Box::new(HarnessPlacement {
            process,
            attempt_root: self.attempt_root.clone(),
            owned_root,
        }))
    }

    fn attempt_root(&self, _attempt_tag: &str) -> std::path::PathBuf {
        self.attempt_root.clone()
    }

    fn describe_driver(&self) -> String {
        "a double that starts the in-process toolhost v3 + harness v1 mock".into()
    }
}

/// Build an OpenAI/Anthropic/Antigravity `CapsuleHarnessAdapter` pointed at `mock`.
fn adapter_for(kind: AdapterKind, mock: &mock_provider::MockProvider) -> CapsuleHarnessAdapter {
    let (adapter, url) = match kind {
        AdapterKind::NanocodeOpenai => (CapsuleHarnessAdapter::openai(), mock.url.clone()),
        AdapterKind::NanocodeAnthropic => (
            CapsuleHarnessAdapter::anthropic(),
            format!("{}/messages", mock.url),
        ),
        AdapterKind::NanocodeAntigravity => {
            (CapsuleHarnessAdapter::antigravity(), mock.url.clone())
        }
    };
    adapter.with_endpoint(TestEndpoint {
        url,
        websocket_url: None,
    })
}

fn protocol_for(kind: AdapterKind) -> (RelayedProtocol, &'static str) {
    match kind {
        AdapterKind::NanocodeOpenai => (RelayedProtocol::OpenAiResponses, "/v1/responses"),
        AdapterKind::NanocodeAnthropic => (RelayedProtocol::AnthropicMessages, "/v1/messages"),
        AdapterKind::NanocodeAntigravity => (RelayedProtocol::GoogleAntigravity, "/v1/antigravity"),
    }
}

// ---------------------------------------------------------------------------
// 1. Plan refusal
// ---------------------------------------------------------------------------

struct PlanRefusingDriver {
    attempt_root: std::path::PathBuf,
}

const PLANTED_PLAN_REASON: &str =
    "the egress handoff endpoint /planted/egress/handoff.sock could not be bound: planted cause";

#[async_trait::async_trait]
impl kata_worker::oci_driver::CapsuleDriver for PlanRefusingDriver {
    async fn drive_capsule(
        &self,
        _attempt_tag: &str,
        _request: &OciStageRequest<'_>,
        _assign_by: std::time::Instant,
        _cancel: tokio::sync::oneshot::Receiver<String>,
    ) -> Result<OciStageOutput, OciDriveRefusal> {
        unreachable!("the fixture mints only Agent capsules")
    }

    async fn launch_interactive(
        &self,
        _attempt_tag: &str,
        _request: &OciStageRequest<'_>,
    ) -> Result<
        Box<dyn InteractivePlacement>,
        kata_worker::interactive_capsule::InteractiveLaunchRefusal,
    > {
        Err(
            kata_worker::interactive_capsule::InteractiveLaunchRefusal::Placement(
                OciDriveRefusal::PlanRefused(kata_types::error::KataError::Validation(
                    PLANTED_PLAN_REASON.to_owned(),
                )),
            ),
        )
    }

    fn attempt_root(&self, _attempt_tag: &str) -> std::path::PathBuf {
        self.attempt_root.clone()
    }

    fn describe_driver(&self) -> String {
        "a double whose every interactive launch is a plan refusal".into()
    }
}

#[tokio::test]
async fn a_plan_refused_launch_reaches_the_durable_record_with_its_reason() {
    let rig = rig();
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("write the file");
    let occurrence = OccurrenceId(FixedBytes([0x6d; 32]));
    let capsule = agent_capsule(occurrence, environment, tree, prompt);
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = PlanRefusingDriver {
        attempt_root: rig.dir.path().join("attempt"),
    };
    let sink = CasBlobSink(&rig.cas);
    let credentials = fixture_credentials();

    let refusal = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &*AGENT_ADAPTERS,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .expect_err("a plan refusal must refuse the attempt");

    assert_eq!(
        refusal.performed,
        DeliveryFailureProvenance::ProvenNotPerformed
    );
    let payload: serde_json::Value =
        serde_json::from_str(&durable_failure_transition(rig.dir.path(), &refusal))
            .expect("the transition payload is JSON");
    assert_eq!(payload["verdict"], "proven_not_performed");
    let stored = payload["worker_reason"]
        .as_str()
        .expect("the transition carries the worker's reason");
    for expected in ["plan_refused", PLANTED_PLAN_REASON] {
        assert!(
            stored.contains(expected),
            "durable worker_reason missing `{expected}`: {stored}"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Credential lift & capsule boundary hygiene
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_env_key_reaches_a_nanocode_provider_and_never_its_capsule() {
    const TOKEN: &str = "sk-nanocode-capsule-must-not-see-91c4";
    let rig = rig();
    let mut env = std::collections::BTreeMap::new();
    env.insert("KATA_FIXTURE_TOKEN".to_string(), TOKEN.to_string());
    let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
    let mock = mock_provider::MockProvider::start(vec![mock_provider::message_reply(
        "r1",
        "done",
        mock_provider::usage(30, 0, 4),
    )])
    .await;

    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("write the file");
    let occurrence = OccurrenceId(FixedBytes([0x6e; 32]));
    let capsule = agent_capsule_with(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeOpenai,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("gpt-6-luna".into()),
    );
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let attempt_root = rig.dir.path().join("attempt");
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(attempt_root.clone(), |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let resp = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-6-luna","input":"write the file"}"#,
            )
            .await
            .expect("http response")
            .expect("http 200");
        assert_eq!(resp.status, 200);
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "done".into(),
                    usage: Some(TokenUsage::default()),
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let reported = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .unwrap_or_else(|refusal| panic!("the env: key carries the turn: {refusal}"));

    let WorkerMessage::CompletedCapsule { agent, .. } = reported else {
        panic!("an agent capsule execution reports the capsule terminal");
    };
    let report = agent.expect("the completed frame carries the turn report");
    assert_eq!(report.adapter, AdapterKind::NanocodeOpenai);
    assert_eq!(
        mock.authorizations(),
        vec![format!("Bearer {TOKEN}")],
        "the host relay injected the key as the bearer of the turn's one model request"
    );
    let witness = driver.take_witness().expect("mock harness started");
    let raw_bytes = witness.raw_bytes_to_capsule();
    let raw = String::from_utf8_lossy(&raw_bytes);
    assert!(
        !raw.contains(TOKEN),
        "raw bytes sent toward the capsule carried the secret token"
    );
    assert!(
        !attempt_root.exists(),
        "a confirmed teardown removed the root"
    );
    assert_token_absent_from_cas(&rig, TOKEN);
}

#[tokio::test]
async fn a_nanocode_env_key_no_header_can_carry_is_refused_before_the_container() {
    const VALUE: &str = "kata-fixture-key-exported-with-its-newline\n";
    for (index, kind) in AdapterKind::ALL.into_iter().enumerate() {
        let rig = rig();
        let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(
            std::collections::BTreeMap::from([("KATA_FIXTURE_TOKEN".to_owned(), VALUE.to_owned())]),
        );
        let (reply, model) = match kind {
            AdapterKind::NanocodeOpenai => (
                mock_provider::message_reply("r1", "done", mock_provider::usage(1, 0, 1)),
                "gpt-6-luna",
            ),
            AdapterKind::NanocodeAnthropic => (
                mock_provider::claude_text_reply("done"),
                "claude-sonnet-5-5",
            ),
            AdapterKind::NanocodeAntigravity => (
                mock_provider::antigravity_text_reply("done"),
                "gemini-2.5-flash",
            ),
        };
        let mock = mock_provider::MockProvider::start(vec![reply]).await;
        let (tree, tree_ref) = empty_tree(&rig);
        let (environment, claim) = publish_manifest(&rig);
        let prompt = rig.publish_prompt("say done");
        let occurrence = OccurrenceId(FixedBytes([0x75 + u8::try_from(index).unwrap(); 32]));
        let capsule = agent_capsule_with(
            occurrence,
            environment,
            tree,
            prompt,
            kind,
            Some(credential_ref(
                kata_types::metering::CredentialMode::ApiKey,
                kata_types::execution_contract::CredentialSource::EnvVar {
                    var: SmolStr::new("KATA_FIXTURE_TOKEN"),
                },
            )),
            Some(model.into()),
        );
        let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
        let attempt_root = rig.dir.path().join("attempt");
        let source = rig.reader();
        let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
        let trees = FixtureTrees { tree, refs };
        let driver = MockHarnessDriver::new(attempt_root.clone(), |peer| async move {
            peer.drain_until_shutdown().await;
        });
        let sink = CasBlobSink(&rig.cas);
        let adapters =
            kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
                adapter_for(kind, &mock),
            )
                as Arc<dyn kata_agent::adapter::AgentAdapter>]);
        let executed = execute_capsule_frame(
            &CapsuleExecution {
                driver: &driver,
                environments: &FixedIndex(Some(claim)),
                trees: &trees,
                source: &source,
                probe: &FixedProbe(true),
                sink: &sink,
                adapters: &adapters,
                credentials: &credentials,
                intake: None,
            },
            &frame,
            std::time::Instant::now(),
            tokio::sync::oneshot::channel().1,
            None,
        )
        .await;
        let placed = driver.take_witness().is_some();
        let requests = mock.requests().len();
        let refusal = executed.expect_err("invalid header value refused before container");
        let text = format!("{refusal}");
        assert!(
            text.contains("credential_unavailable") && text.contains("env:KATA_FIXTURE_TOKEN"),
            "{}: the refusal is named: {text}",
            kind.as_label()
        );
        assert!(
            !text.contains(VALUE.trim_end()),
            "{}: the refusal names the variable, never its value: {text}",
            kind.as_label()
        );
        assert_eq!(
            refusal.performed,
            DeliveryFailureProvenance::ProvenNotPerformed,
            "{}: pre-container refusal proves nothing ran",
            kind.as_label()
        );
        assert!(!placed, "{}: capsule was never placed", kind.as_label());
        assert!(
            !attempt_root.exists(),
            "{}: no attempt root created",
            kind.as_label()
        );
        assert_eq!(requests, 0, "{}: provider asked nothing", kind.as_label());
        assert_token_absent_from_cas(&rig, VALUE.trim_end());
    }
}

// ---------------------------------------------------------------------------
// 3. Stop grace, metering, pricing, and evidence CAS propagation
// ---------------------------------------------------------------------------

const CLOCK_HOLD_BOUND: Duration = Duration::from_secs(20);

fn hold_the_clock_until_the_mock_records(
    mock: &mock_provider::MockProvider,
    requests: usize,
) -> tokio::task::JoinHandle<bool> {
    let recorded = mock.request_counter();
    tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let arrived = loop {
            if recorded() >= requests {
                break true;
            }
            if started.elapsed() >= CLOCK_HOLD_BOUND {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        tokio::time::resume();
        arrived
    })
}

#[tokio::test(start_paused = true)]
async fn a_nanocode_stop_confirmed_during_its_turn_end_is_not_lost_to_the_race() {
    const TOKEN: &str = "sk-nanocode-stop-grace-5a1e";
    let rig = rig();
    let mut env = std::collections::BTreeMap::new();
    env.insert("KATA_FIXTURE_TOKEN".to_string(), TOKEN.to_string());
    let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
    let mock = mock_provider::MockProvider::start(vec![mock_provider::Reply::Stall]).await;
    let held = hold_the_clock_until_the_mock_records(&mock, 1);
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("write the file");
    let occurrence = OccurrenceId(FixedBytes([0x6f; 32]));
    let capsule = agent_capsule_budgeted(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeOpenai,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("gpt-6-luna".into()),
        1_500,
    );
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let attempt_root = rig.dir.path().join("attempt");
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(attempt_root, |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let _ = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-6-luna","input":"write the file"}"#,
            )
            .await;
        // Wait for Cancel if HttpError arrived before Cancel.
        if !peer.witness().cancel_received() {
            while let Some(msg) = peer.recv_harness().await {
                if matches!(msg, WorkerToHarness::Cancel) {
                    break;
                }
            }
        }
        // Simulate a 5.5s turn-end `KillAll` wait — longer than the worker's default 5s
        // grace, proving the worker honours `CapsuleHarnessSession::stop_grace()`.
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Cancelled { usage: None },
                acknowledged_cancel: true,
                evidence_events: vec![SessionEvidenceEvent::TurnEnd {
                    step: SmolStr::new_static("kill_all"),
                    outcome: SmolStr::new_static("unconfirmed"),
                }],
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let refusal = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .expect_err("a turn the wall stopped is a refusal");
    assert!(
        held.await.expect("the clock hold"),
        "the model request reached the mock within {CLOCK_HOLD_BOUND:?}: {}",
        refusal.reason
    );
    assert_eq!(mock.requests().len(), 1);
    assert!(
        refusal.reason.contains("agent_turn_timed_out")
            && refusal.reason.contains("confirmed the cancel"),
        "the confirmed cancel rides through the race: {}",
        refusal.reason
    );
    let usage = refusal
        .usage
        .as_ref()
        .expect("a confirmed cancel names its usage");
    assert!(
        matches!(
            usage.cost,
            kata_types::metering::MeteredCost::Unavailable { .. }
        ),
        "no call reported usage, so the burn is Unavailable, never zero: {usage:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_nanocode_api_key_turn_records_its_tokens_and_an_unavailable_cost() {
    const TOKEN: &str = "sk-nanocode-metered-unavailable-3b7d";
    let rig = rig();
    let mut env = std::collections::BTreeMap::new();
    env.insert("KATA_FIXTURE_TOKEN".to_string(), TOKEN.to_string());
    let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
    let mock = mock_provider::MockProvider::start(vec![
        mock_provider::message_reply("r1", "step 1", mock_provider::usage(1200, 0, 80)),
        mock_provider::Reply::Stall,
    ])
    .await;
    let held = hold_the_clock_until_the_mock_records(&mock, 2);
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("write the file");
    let occurrence = OccurrenceId(FixedBytes([0x70; 32]));
    let capsule = agent_capsule_budgeted(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeOpenai,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("gpt-5.4-mini".into()),
        1_500,
    );
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let r1 = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-5.4-mini","input":"step 1"}"#,
            )
            .await
            .expect("r1")
            .expect("r1 ok");
        assert_eq!(r1.status, 200);
        let _ = peer
            .http_request(
                2,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-5.4-mini","input":"step 2"}"#,
            )
            .await;
        if !peer.witness().cancel_received() {
            while let Some(msg) = peer.recv_harness().await {
                if matches!(msg, WorkerToHarness::Cancel) {
                    break;
                }
            }
        }
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Cancelled {
                    usage: Some(TokenUsage {
                        input: 1_200,
                        output: 80,
                        cache_read: 0,
                        cache_write: 0,
                    }),
                },
                acknowledged_cancel: true,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let refusal = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .expect_err("a turn the wall stopped is a refusal");
    assert!(
        held.await.expect("the clock hold"),
        "both requests reached mock: {}",
        refusal.reason
    );
    assert_eq!(mock.requests().len(), 2);

    let payload: serde_json::Value =
        serde_json::from_str(&durable_failure_transition(rig.dir.path(), &refusal))
            .expect("the transition payload is JSON");
    let charge = &payload["terminal_charge"]["token_usage"];
    assert_eq!(
        (&charge["input"], &charge["output"]),
        (&serde_json::json!(1200), &serde_json::json!(80)),
        "the durable charge keeps the tokens the first call reported: {payload}"
    );
    assert_eq!(
        charge["cost"],
        serde_json::json!({
            "quality": "unavailable",
            "backend": "nanocode_openai",
            "model": "gpt-5.4-mini",
        }),
        "the durable charge is Unavailable, never an estimate from the table: {payload}"
    );
    assert!(
        charge.get("cost_micro_usd").is_none(),
        "an Unavailable charge carries no figure a reader could sum: {payload}"
    );
}

#[tokio::test]
async fn a_nanocode_anthropic_api_key_turn_is_priced_from_the_anthropic_rows() {
    const TOKEN: &str = "sk-ant-fake";
    let rig = rig();
    let mut env = std::collections::BTreeMap::new();
    env.insert("KATA_FIXTURE_TOKEN".to_string(), TOKEN.to_string());
    let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
    let mock = mock_provider::MockProvider::start(vec![mock_provider::claude_text_reply_using(
        "done",
        serde_json::json!({
            "input_tokens": 1_000,
            "cache_read_input_tokens": 5_000,
            "cache_creation_input_tokens": 800,
            "output_tokens": 1,
        }),
        300,
    )])
    .await;
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("say done");
    let occurrence = OccurrenceId(FixedBytes([0x71; 32]));
    let capsule = agent_capsule_with(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeAnthropic,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("claude-sonnet-5-5".into()),
    );
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let resp = peer
            .http_request(
                1,
                RelayedProtocol::AnthropicMessages,
                "POST",
                "/v1/messages",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"claude-sonnet-5-5","messages":[]}"#,
            )
            .await
            .expect("http")
            .expect("http ok");
        assert_eq!(resp.status, 200);
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "done".into(),
                    usage: Some(TokenUsage {
                        input: 1_000,
                        output: 300,
                        cache_read: 5_000,
                        cache_write: 800,
                    }),
                    model: Some("claude-sonnet-5-5".into()),
                    response_exceeded: false,
                    stop_reason: Some("end_turn".into()),
                },
                acknowledged_cancel: false,
                evidence_events: vec![
                    SessionEvidenceEvent::CodeModeLimit {
                        which: SmolStr::new_static("memory"),
                    },
                    SessionEvidenceEvent::CodeModeInterpreterEnded {
                        signal: Some(SmolStr::new_static("SIGKILL")),
                    },
                ],
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeAnthropic, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let completed = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .unwrap_or_else(|refusal| panic!("the turn completes: {}", refusal.reason));
    let WorkerMessage::CompletedCapsule {
        agent: Some(report),
        ..
    } = completed
    else {
        panic!("an agent capsule's completion carries its turn report: {completed:?}");
    };
    let usage = report.usage.expect("the provider reported usage");
    assert_eq!(
        (
            usage.input,
            usage.output,
            usage.cache_read,
            usage.cache_write
        ),
        (1_000, 300, 5_000, 800),
        "the four classes the provider stated, disjoint: {usage:?}"
    );
    assert_eq!(
        usage.cost,
        kata_types::metering::MeteredCost::Estimated {
            micro_usd: 7_500,
            basis: kata_types::metering::EstimateBasis::PriceTable {
                rates_as_of: kata_worker::pricing::PRICE_TABLE_AS_OF.into(),
            },
        },
        "priced from the claude-sonnet-5-5 row: {usage:?}"
    );
    assert_eq!(usage.cost_micro_usd, Some(7_500));
    assert_eq!(mock.requests().len(), 1, "one model call");
    // Verify in-capsule Code Mode evidence round-trips into CAS.
    let ev_ref = report.session_evidence.expect("evidence published to CAS");
    let ev_bytes = rig
        .reader()
        .read_verified(ev_ref.object_id(), ev_ref.size_bytes(), 1 << 20)
        .expect("read evidence from second CAS handle");
    let ev: kata_types::agent::SessionEvidence =
        serde_json::from_slice(&ev_bytes).expect("decode SessionEvidence");
    assert!(ev.events.contains(&SessionEvidenceEvent::CodeModeLimit {
        which: SmolStr::new_static("memory"),
    }));
    assert!(
        ev.events
            .contains(&SessionEvidenceEvent::CodeModeInterpreterEnded {
                signal: Some(SmolStr::new_static("SIGKILL")),
            })
    );
}

// ---------------------------------------------------------------------------
// 4. Turn-end `kill_all: unconfirmed` propagation & unconfirmed cancel wording
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_failed_nanocode_turn_names_its_unanswered_kill_all_in_the_refusal() {
    let rig = rig();
    let credentials = fixture_credentials();
    let mock = mock_provider::MockProvider::start(vec![mock_provider::Reply::Status(
        500,
        serde_json::json!({"error": {"message": "server down", "type": "server_error"}}),
    )])
    .await;
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("go");
    let occurrence = OccurrenceId(FixedBytes([0x7c; 32]));
    let capsule = agent_capsule(occurrence, environment, tree, prompt);
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let resp = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![],
                br#"{"model":"gpt-6-luna"}"#,
            )
            .await
            .expect("http")
            .expect("500");
        assert_eq!(resp.status, 500);
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::ProviderFailed {
                    class: ProviderFailureClass::Transient,
                    reason: "HTTP 500 server_error: server down".into(),
                    charge: WireFailedTurnCharge::Unknown,
                    tool_called: false,
                },
                acknowledged_cancel: false,
                evidence_events: vec![SessionEvidenceEvent::TurnEnd {
                    step: SmolStr::new_static("kill_all"),
                    outcome: SmolStr::new_static("unconfirmed"),
                }],
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let refusal = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .expect_err("a transient failure is a refusal");
    let stored = durable_worker_reason(&refusal);
    assert!(
        stored.contains("the model provider failed the turn (transient)"),
        "the failed turn is a transient provider failure: {stored}"
    );
    assert!(stored.contains("kill_all: unconfirmed"), "{stored}");
    assert!(!stored.contains("code_mode_workers_live"), "{stored}");
}

#[tokio::test]
async fn a_cancelled_nanocode_turn_names_its_unanswered_kill_all_in_the_refusal() {
    let rig = rig();
    let credentials = fixture_credentials();
    let mock = mock_provider::MockProvider::start(vec![mock_provider::Reply::Stall]).await;
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("go");
    let occurrence = OccurrenceId(FixedBytes([0x7d; 32]));
    let capsule = agent_capsule(occurrence, environment, tree, prompt);
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let _ = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![],
                br#"{"model":"gpt-6-luna"}"#,
            )
            .await;
        if !peer.witness().cancel_received() {
            while let Some(msg) = peer.recv_harness().await {
                if matches!(msg, WorkerToHarness::Cancel) {
                    break;
                }
            }
        }
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Cancelled { usage: None },
                acknowledged_cancel: true,
                evidence_events: vec![SessionEvidenceEvent::TurnEnd {
                    step: SmolStr::new_static("kill_all"),
                    outcome: SmolStr::new_static("unconfirmed"),
                }],
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let exec = CapsuleExecution {
        driver: &driver,
        environments: &FixedIndex(Some(claim)),
        trees: &trees,
        source: &source,
        probe: &FixedProbe(true),
        sink: &sink,
        adapters: &adapters,
        credentials: &credentials,
        intake: None,
    };
    let (result, ()) = tokio::join!(
        execute_capsule_frame(&exec, &frame, std::time::Instant::now(), stopped, None),
        async {
            mock.wait_for_requests(1).await;
            stop.send("the operator's stop".to_owned())
                .expect("worker awaits stop");
        }
    );
    let refusal = result.expect_err("a cancelled turn is a refusal");
    assert_eq!(mock.requests().len(), 1);
    let stored = durable_worker_reason(&refusal);
    assert!(
        stored.contains("the fenced stop cancelled the turn"),
        "confirmed cancel: {stored}"
    );
    assert!(stored.contains("kill_all: unconfirmed"), "{stored}");
    assert!(!stored.contains("code_mode_workers_live"), "{stored}");
}

struct UnconfirmedStopAdapter {
    asked: bool,
}

struct UnconfirmedStopSession {
    id: kata_agent::adapter::SessionId,
    asked: bool,
    _process: Box<dyn InteractiveProcess>,
}

impl kata_agent::adapter::AgentAdapter for UnconfirmedStopAdapter {
    fn kind(&self) -> AdapterKind {
        AdapterKind::NanocodeOpenai
    }

    fn open(
        &self,
        _scope: kata_agent::adapter::AttemptScope,
        process: Box<dyn InteractiveProcess>,
    ) -> Result<Box<dyn kata_agent::adapter::AgentSession>, kata_agent::adapter::OpenRefusal> {
        Ok(Box::new(UnconfirmedStopSession {
            id: kata_agent::adapter::SessionId::new("unconfirmed-stop"),
            asked: self.asked,
            _process: process,
        }))
    }
}

#[async_trait::async_trait]
impl kata_agent::adapter::AgentSession for UnconfirmedStopSession {
    fn session_id(&self) -> &kata_agent::adapter::SessionId {
        &self.id
    }

    async fn prompt(
        &mut self,
        _prompt: &kata_types::agent::Prompt,
        cancel: &kata_agent::adapter::session::CancelToken,
    ) -> kata_agent::adapter::TurnOutcome {
        while self.asked && !cancel.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        kata_agent::adapter::TurnOutcome::Cancelled { usage: None }
    }

    fn issuance(&self) -> Option<kata_agent::adapter::MayHaveIssued> {
        None
    }

    fn take_evidence(&mut self) -> kata_types::agent::SessionEvidence {
        kata_types::agent::SessionEvidence {
            events: Vec::new(),
            events_dropped: 0,
            scratch_commits: Vec::new(),
        }
    }

    async fn close(self: Box<Self>) -> kata_agent::adapter::CleanupReport {
        kata_agent::adapter::CleanupReport::new(
            TeardownOutcome::Confirmed {
                probe: kata_agent::resource_bounds::TeardownProbe::SignalProbe,
                elapsed_ms: 0,
            },
            false,
        )
    }
}

async fn an_unconfirmed_stop_turn(asked: bool, seed: u8) -> String {
    let rig = rig();
    let credentials = fixture_credentials();
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("go");
    let occurrence = OccurrenceId(FixedBytes([seed; 32]));
    let capsule = agent_capsule(occurrence, environment, tree, prompt);
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |peer| async move {
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            UnconfirmedStopAdapter { asked },
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let execution = CapsuleExecution {
        driver: &driver,
        environments: &FixedIndex(Some(claim)),
        trees: &trees,
        source: &source,
        probe: &FixedProbe(true),
        sink: &sink,
        adapters: &adapters,
        credentials: &credentials,
        intake: None,
    };
    let turn = execute_capsule_frame(&execution, &frame, std::time::Instant::now(), stopped, None);
    let result = if asked {
        stop.send("the operator's stop".to_owned())
            .expect("the worker still awaits its stop");
        turn.await
    } else {
        let result = turn.await;
        drop(stop);
        result
    };
    durable_worker_reason(&result.expect_err("a cancelled turn is a refusal"))
}

#[tokio::test]
async fn a_cancel_nobody_confirmed_is_never_worded_as_confirmed() {
    let stored = an_unconfirmed_stop_turn(true, 0x80).await;
    assert!(
        stored.contains("the fenced stop cancelled the turn")
            && stored.contains("before it issued anything")
            && stored.contains("did not confirm the stop"),
        "the operator's stop is worded as kata observed it: {stored}"
    );
    assert!(!stored.contains("confirmed the"), "{stored}");

    let stored = an_unconfirmed_stop_turn(false, 0x81).await;
    assert!(
        stored.contains("before it issued anything")
            && stored.contains("kata never asked for")
            && !stored.contains("fenced stop"),
        "a stop nobody asked for is worded as such: {stored}"
    );
    assert!(!stored.contains("confirmed the"), "{stored}");
}

#[tokio::test(start_paused = true)]
async fn a_nanocode_turn_abandoned_past_its_stop_grace_names_closes_kill_all_in_the_refusal() {
    let rig = rig();
    let credentials = fixture_credentials();
    let mock = mock_provider::MockProvider::start(Vec::new()).await;
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("go");
    let occurrence = OccurrenceId(FixedBytes([0x7e; 32]));
    let capsule = agent_capsule_budgeted(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeOpenai,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("gpt-6-luna".into()),
        1_500,
    );
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    // Mock capsule holds before sending TurnFinished and ignores Cancel (simulating
    // a wedged in-capsule harness); worker abandons past stop_grace and `close`
    // records `kill_all: unconfirmed` + drops stdin.
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |mut peer| async move {
        peer.set_swallow_shutdown(true);
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        // Ignore Cancel and stay parked until stdin EOF or SIGKILL.
        while peer.recv_harness().await.is_some() {}
        peer.finish_with_code(0);
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let refusal = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .expect_err("a turn the wall stopped is a refusal");
    assert!(mock.requests().is_empty(), "no model request left");
    let witness = driver.take_witness().expect("mock harness started");
    assert!(
        witness.cancel_received(),
        "worker sent Cancel on wall expiry"
    );
    assert!(
        witness.stdin_closed() || witness.kill_received(),
        "close dropped stdin or killed the wedged toolhost"
    );
    let stored = durable_worker_reason(&refusal);
    assert!(
        stored.contains("agent_turn_timed_out")
            && (stored.contains("never crossed") || stored.contains("before it issued anything")),
        "the abandoned turn is the timed-out refusal of a clean watermark: {stored}"
    );
    assert!(stored.contains("kill_all: unconfirmed"), "{stored}");
    assert!(!stored.contains("code_mode_workers_live"), "{stored}");
}

// ---------------------------------------------------------------------------
// 5. Astronomical wall budget
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_astronomical_wall_budget_completes_instead_of_wedging_on_the_deadline() {
    let rig = rig();
    let credentials = fixture_credentials();
    let mock = mock_provider::MockProvider::start(vec![mock_provider::message_reply(
        "r1",
        "done",
        mock_provider::usage(10, 0, 2),
    )])
    .await;
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("go");
    let occurrence = OccurrenceId(FixedBytes([0x7b; 32]));
    let capsule = agent_capsule_budgeted(
        occurrence,
        environment,
        tree,
        prompt,
        AdapterKind::NanocodeOpenai,
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some("gpt-6-luna".into()),
        u64::MAX,
    );
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let driver = MockHarnessDriver::new(rig.dir.path().join("attempt"), |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let resp = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![],
                br#"{"model":"gpt-6-luna"}"#,
            )
            .await
            .expect("http")
            .expect("ok");
        assert_eq!(resp.status, 200);
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "done".into(),
                    usage: Some(TokenUsage {
                        input: 10,
                        output: 2,
                        cache_read: 0,
                        cache_write: 0,
                    }),
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            adapter_for(AdapterKind::NanocodeOpenai, &mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    let reported = execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .unwrap_or_else(|refusal| {
        panic!("a legal `u64::MAX` wall budget completes instead of wedging: {refusal}")
    });
    assert!(matches!(reported, WorkerMessage::CompletedCapsule { .. }));
}

// ---------------------------------------------------------------------------
// 6. Provider failures — refused, transient, networked+tool_called, teardown
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum NanocodeKind {
    OpenAi,
    OpenAiWebSocket,
    Anthropic,
}

const NANOCODE_KINDS: [NanocodeKind; 2] = [NanocodeKind::OpenAi, NanocodeKind::Anthropic];
const CREDIT_REFUSAL: &str = "Your credit balance is too low to access the Anthropic API. \
     Please go to Plans & Billing to upgrade or purchase credits.";
const QUOTA_REFUSAL: &str =
    "You exceeded your current quota, please check your plan and billing details.";

impl NanocodeKind {
    const fn adapter_kind(self) -> AdapterKind {
        match self {
            Self::OpenAi | Self::OpenAiWebSocket => AdapterKind::NanocodeOpenai,
            Self::Anthropic => AdapterKind::NanocodeAnthropic,
        }
    }

    const fn model(self) -> &'static str {
        match self {
            Self::OpenAi | Self::OpenAiWebSocket => "gpt-6-luna",
            Self::Anthropic => "claude-sonnet-5-5",
        }
    }

    fn adapter(self, mock: &mock_provider::MockProvider) -> CapsuleHarnessAdapter {
        match self {
            Self::OpenAi | Self::OpenAiWebSocket => {
                CapsuleHarnessAdapter::openai().with_endpoint(TestEndpoint {
                    url: mock.url.clone(),
                    websocket_url: matches!(self, Self::OpenAiWebSocket)
                        .then(|| mock.ws_url.clone()),
                })
            }
            Self::Anthropic => CapsuleHarnessAdapter::anthropic().with_endpoint(TestEndpoint {
                url: format!("{}/messages", mock.url),
                websocket_url: None,
            }),
        }
    }

    fn credit_refusal(self) -> mock_provider::Reply {
        let body = match self {
            Self::OpenAiWebSocket => {
                return mock_provider::Reply::Events(vec![serde_json::json!({
                    "type": "error", "status": 400, "error": {
                        "message": CREDIT_REFUSAL, "type": "invalid_request_error",
                        "param": null, "code": null,
                    },
                })]);
            }
            Self::OpenAi => serde_json::json!({"error": {
                "message": CREDIT_REFUSAL, "type": "invalid_request_error", "param": null, "code": null,
            }}),
            Self::Anthropic => serde_json::json!({"type": "error", "error": {
                "type": "invalid_request_error", "message": CREDIT_REFUSAL,
            }}),
        };
        mock_provider::Reply::Status(400, body)
    }

    fn server_error(self) -> mock_provider::Reply {
        match self {
            Self::OpenAi | Self::OpenAiWebSocket => mock_provider::Reply::Status(
                500,
                serde_json::json!({"error": {
                    "message": "mock server error", "type": "server_error", "param": null,
                    "code": null,
                }}),
            ),
            Self::Anthropic => mock_provider::Reply::Status(
                500,
                serde_json::json!({"type": "error", "error": {
                    "type": "api_error", "message": "mock server error",
                }}),
            ),
        }
    }

    fn answers(self) -> mock_provider::Reply {
        match self {
            Self::OpenAi | Self::OpenAiWebSocket => {
                mock_provider::message_reply("r9", "done", mock_provider::usage(1, 0, 1))
            }
            Self::Anthropic => mock_provider::claude_text_reply("done"),
        }
    }
}

async fn run_provider_turn(
    kind: NanocodeKind,
    mock: &mock_provider::MockProvider,
    network: CapsuleNetwork,
    attempt: &str,
    tool_called: bool,
) -> Result<WorkerMessage, kata_worker::capsule_execution::CapsuleAttemptRefusal> {
    const TOKEN: &str = "sk-nanocode-provider-failure-5e1a";
    let rig = rig();
    let mut env = std::collections::BTreeMap::new();
    env.insert("KATA_FIXTURE_TOKEN".to_string(), TOKEN.to_string());
    let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
    let (tree, tree_ref) = empty_tree(&rig);
    let (environment, claim) = publish_manifest(&rig);
    let prompt = rig.publish_prompt("go");
    let occurrence = OccurrenceId(FixedBytes([0x5e; 32]));
    let template = agent_capsule_with(
        occurrence,
        environment,
        tree,
        prompt,
        kind.adapter_kind(),
        Some(credential_ref(
            kata_types::metering::CredentialMode::ApiKey,
            kata_types::execution_contract::CredentialSource::EnvVar {
                var: SmolStr::new("KATA_FIXTURE_TOKEN"),
            },
        )),
        Some(kind.model().into()),
    );
    let capsule = Capsule::new(
        template.occurrence(),
        template.action(),
        template.environment(),
        template.platform(),
        template.inputs().to_vec(),
        template.process().clone(),
        network,
        None,
        template.budgets(),
        None,
    )
    .expect("well formed capsule");
    let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
    let source = rig.reader();
    let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
    let trees = FixtureTrees { tree, refs };
    let (proto, path) = protocol_for(kind.adapter_kind());
    let use_ws = matches!(kind, NanocodeKind::OpenAiWebSocket);
    let driver = MockHarnessDriver::new(rig.dir.path().join(attempt), move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let outcome = if use_ws {
            peer.send_harness(&HarnessToWorker::WsConnect {
                stream_id: 1,
                headers: Vec::new(),
            })
            .await
            .unwrap();
            match peer.recv_harness().await {
                Some(WorkerToHarness::WsConnected { stream_id: 1, .. }) => {}
                other => panic!("expected WsConnected, got {other:?}"),
            }
            peer.send_harness(&HarnessToWorker::WsSendText {
                stream_id: 1,
                text: r#"{"type":"response.create","model":"gpt-6-luna"}"#.into(),
            })
            .await
            .unwrap();
            let text = match peer.recv_harness().await {
                Some(WorkerToHarness::WsRecvText { stream_id: 1, text }) => text,
                other => panic!("expected WsRecvText, got {other:?}"),
            };
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let status = v["status"].as_u64().unwrap_or(400);
            let err_type = v["error"]["type"].as_str().unwrap_or("error");
            let err_code = v["error"]["code"].as_str();
            let err_msg = v["error"]["message"].as_str().unwrap_or("");
            let reason = match err_code {
                Some(code) => format!("HTTP {status} {err_type} ({code}): {err_msg}"),
                None => format!("HTTP {status} {err_type}: {err_msg}"),
            };
            WireTurnOutcome::ProviderFailed {
                class: ProviderFailureClass::Refused,
                reason,
                charge: WireFailedTurnCharge::Nothing,
                tool_called,
            }
        } else {
            // Optional first call when simulating a tool call before the failing request.
            if tool_called {
                let first = peer
                    .http_request(
                        1,
                        proto,
                        "POST",
                        path,
                        vec![],
                        br#"{"model":"m","step":"tool"}"#,
                    )
                    .await
                    .expect("first call")
                    .expect("first ok");
                assert_eq!(first.status, 200);
            }
            let resp = peer
                .http_request(
                    2,
                    proto,
                    "POST",
                    path,
                    vec![],
                    br#"{"model":"m","step":"final"}"#,
                )
                .await
                .expect("call")
                .expect("http response");
            if resp.status == 200 {
                WireTurnOutcome::Completed {
                    response: "done".into(),
                    usage: Some(TokenUsage {
                        input: 1,
                        output: 1,
                        cache_read: 0,
                        cache_write: 0,
                    }),
                    model: Some(kind.model().into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                }
            } else if resp.status == 400 {
                let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap_or_default();
                let err_type = v["error"]["type"]
                    .as_str()
                    .unwrap_or("invalid_request_error");
                let err_msg = v["error"]["message"].as_str().unwrap_or(CREDIT_REFUSAL);
                WireTurnOutcome::ProviderFailed {
                    class: ProviderFailureClass::Refused,
                    reason: format!("HTTP 400 {err_type}: {err_msg}"),
                    charge: WireFailedTurnCharge::Nothing,
                    tool_called,
                }
            } else {
                WireTurnOutcome::ProviderFailed {
                    class: ProviderFailureClass::Transient,
                    reason: format!("HTTP {} server_error: mock server error", resp.status),
                    charge: WireFailedTurnCharge::Unknown,
                    tool_called,
                }
            }
        };
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome,
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let sink = CasBlobSink(&rig.cas);
    let adapters =
        kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
            kind.adapter(mock),
        )
            as Arc<dyn kata_agent::adapter::AgentAdapter>]);
    execute_capsule_frame(
        &CapsuleExecution {
            driver: &driver,
            environments: &FixedIndex(Some(claim)),
            trees: &trees,
            source: &source,
            probe: &FixedProbe(true),
            sink: &sink,
            adapters: &adapters,
            credentials: &credentials,
            intake: None,
        },
        &frame,
        std::time::Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
}

#[tokio::test]
async fn a_provider_refused_nanocode_turn_is_proven_not_performed_and_charged_nothing() {
    let quota = serde_json::json!({"type": "error", "status": 429, "error": {
        "type": "insufficient_quota", "code": "insufficient_quota", "param": null,
        "message": QUOTA_REFUSAL,
    }});
    for (kind, replies, reason, charged) in [
        (
            NanocodeKind::OpenAi,
            vec![NanocodeKind::OpenAi.credit_refusal()],
            format!("HTTP 400 invalid_request_error: {CREDIT_REFUSAL}"),
            serde_json::json!({"quality": "authoritative", "micro_usd": 0}),
        ),
        (
            NanocodeKind::OpenAiWebSocket,
            vec![NanocodeKind::OpenAiWebSocket.credit_refusal()],
            format!("HTTP 400 invalid_request_error: {CREDIT_REFUSAL}"),
            serde_json::json!({"quality": "authoritative", "micro_usd": 0}),
        ),
        (
            NanocodeKind::OpenAiWebSocket,
            vec![mock_provider::Reply::Events(vec![quota])],
            format!("HTTP 429 insufficient_quota (insufficient_quota): {QUOTA_REFUSAL}"),
            serde_json::json!({"quality": "authoritative", "micro_usd": 0}),
        ),
        (
            NanocodeKind::Anthropic,
            vec![NanocodeKind::Anthropic.credit_refusal()],
            format!("HTTP 400 invalid_request_error: {CREDIT_REFUSAL}"),
            serde_json::json!({"quality": "authoritative", "micro_usd": 0}),
        ),
    ] {
        let mock = mock_provider::MockProvider::start(replies).await;
        let refusal = run_provider_turn(kind, &mock, CapsuleNetwork::Offline, "a", false)
            .await
            .expect_err("a refused turn is a refusal");
        let payload = durable_payload(&refusal);
        assert_eq!(
            payload["verdict"], "proven_not_performed",
            "{kind:?}: {payload}"
        );
        assert_eq!(
            payload["provider_failure"], "refused",
            "{kind:?}: {payload}"
        );
        assert_eq!(
            payload["terminal_charge"]["token_usage"]["cost"], charged,
            "{kind:?}: {payload}"
        );
        let stored = payload["worker_reason"].as_str().expect("worker_reason");
        assert!(stored.contains(&reason), "{kind:?}: {stored}");
        assert_eq!(mock.requests().len(), 1, "{kind:?}: the one request");
    }
}

#[tokio::test]
async fn a_transient_nanocode_failure_is_not_performed_and_a_fresh_attempt_completes() {
    for kind in NANOCODE_KINDS {
        let script = vec![kind.server_error(), kind.answers()];
        let mock = mock_provider::MockProvider::start(script).await;
        let refusal = run_provider_turn(kind, &mock, CapsuleNetwork::Offline, "a", false)
            .await
            .expect_err("transient failure is a refusal");
        let payload = durable_payload(&refusal);
        assert_eq!(
            payload["verdict"], "proven_not_performed",
            "{kind:?}: {payload}"
        );
        assert_eq!(
            payload["provider_failure"], "transient",
            "{kind:?}: {payload}"
        );
        assert_eq!(
            payload["terminal_charge"]["token_usage"]["cost"]["quality"], "unavailable",
            "{kind:?}: {payload}"
        );
        assert!(
            payload["worker_reason"]
                .as_str()
                .is_some_and(|r| r.contains("HTTP 500")),
            "{kind:?}: {payload}"
        );
        let completed = run_provider_turn(kind, &mock, CapsuleNetwork::Offline, "b", false)
            .await
            .unwrap_or_else(|r| panic!("{kind:?}: fresh attempt completes: {}", r.reason));
        assert!(matches!(completed, WorkerMessage::CompletedCapsule { .. }));
        assert_eq!(mock.requests().len(), 2, "{kind:?}");
    }
}

#[tokio::test]
async fn a_provider_failure_is_ambiguous_only_after_a_tool_call_in_a_networked_capsule() {
    let networked = || CapsuleNetwork::Egress {
        allowlist: std::collections::BTreeSet::from([
            kata_types::execution_contract::EgressAuthority::new("example.com", 443)
                .expect("an authority"),
        ]),
    };
    for kind in NANOCODE_KINDS {
        for (network, label, tool, verdict, class) in [
            (
                CapsuleNetwork::Offline,
                "offline",
                true,
                "proven_not_performed",
                "refused",
            ),
            (networked(), "networked", true, "proven_ambiguous", ""),
            (
                networked(),
                "networked, no tool",
                false,
                "proven_not_performed",
                "refused",
            ),
        ] {
            let mut script = Vec::new();
            if tool {
                script.push(kind.answers());
            }
            script.push(kind.credit_refusal());
            let mock = mock_provider::MockProvider::start(script).await;
            let refusal = run_provider_turn(kind, &mock, network, "a", tool)
                .await
                .expect_err("a failed turn is a refusal");
            let payload = durable_payload(&refusal);
            assert_eq!(payload["verdict"], verdict, "{kind:?} {label}: {payload}");
            assert_eq!(
                payload["provider_failure"].as_str().unwrap_or(""),
                class,
                "{kind:?} {label}: {payload}"
            );
            if verdict == "proven_ambiguous" {
                let reason = payload["worker_reason"].as_str().unwrap_or("");
                assert!(
                    reason.contains("issued=ToolCall")
                        && reason
                            .contains("a tool call ran in a capsule that can reach the network"),
                    "{kind:?} {label}: {reason}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_provider_failure_with_an_unconfirmed_teardown_is_proven_ambiguous() {
    for kind in NANOCODE_KINDS {
        *INJECTED_TEARDOWN
            .lock()
            .expect("the teardown injector is unpoisoned") = Some(TeardownOutcome::Ambiguous {
            reason: kata_agent::resource_bounds::AmbiguousTeardown::StillPresentAtDeadline {
                observed: "the fixture's subtree, still populated".to_owned(),
            },
            elapsed_ms: 0,
        });
        let mock = mock_provider::MockProvider::start(vec![kind.credit_refusal()]).await;
        let refusal = run_provider_turn(kind, &mock, CapsuleNetwork::Offline, "a", false)
            .await
            .expect_err("a failed turn is a refusal");
        let payload = durable_payload(&refusal);
        assert_eq!(
            payload["verdict"], "proven_ambiguous",
            "{kind:?}: {payload}"
        );
        assert!(payload["provider_failure"].is_null(), "{kind:?}: {payload}");
        let reason = payload["worker_reason"].as_str().unwrap_or("");
        assert!(
            reason.contains("the model provider failed the turn (refused)")
                && reason.contains("teardown could not confirm the container's subtree empty"),
            "{kind:?}: {reason}"
        );
    }
}

#[tokio::test]
async fn an_egress_capsule_that_opened_a_tunnel_never_settles_proven_not_performed() {
    use kata_worker::egress_proxy::{EgressAllowlist, EgressBudgets, EgressProxy};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[derive(Clone, Copy)]
    enum BypassVector {
        SpoofedRefused,
        SpoofedProviderFailedNoTool,
        MidTurnHarnessExit,
        TimedOutBeforeIssuance,
    }

    for (label, vector) in [
        ("spoofed_refused", BypassVector::SpoofedRefused),
        (
            "spoofed_provider_failed_tool_called_false",
            BypassVector::SpoofedProviderFailedNoTool,
        ),
        ("mid_turn_harness_exit", BypassVector::MidTurnHarnessExit),
        (
            "timed_out_before_issuance",
            BypassVector::TimedOutBeforeIssuance,
        ),
    ] {
        // Real loopback upstream + real host EgressProxy so `opened_tunnels` is
        // measured independently on the host outside the capsule harness.
        let upstream = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback upstream");
        let upstream_port = upstream.local_addr().unwrap().port();
        let _upstream_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = upstream.accept().await {
                let _ = s.write_all(b"pong").await;
            }
        });
        let proxy_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind egress proxy");
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy = EgressProxy::accept_on_dialing(
            proxy_listener,
            EgressAllowlist::exact([("127.0.0.1", upstream_port)]).expect("allowlist"),
            EgressBudgets::default(),
            |host, port| {
                let authority = format!("{host}:{port}");
                Box::pin(async move {
                    tokio::net::TcpStream::connect((host, port))
                        .await
                        .map_err(|error| {
                            kata_worker::egress_proxy::EgressRefusal::UpstreamUnreachable {
                                authority,
                                error: error.to_string(),
                            }
                        })
                })
            },
        )
        .expect("start host egress proxy");
        *INJECTED_EGRESS.lock().unwrap() = Some(proxy);

        let rig = rig();
        let mock = mock_provider::MockProvider::start(Vec::new()).await;
        let mut env = std::collections::BTreeMap::new();
        env.insert(
            "KATA_EGRESS_BYPASS_KEY".to_owned(),
            "sk-egress-bypass".to_owned(),
        );
        let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
        let (tree, tree_ref) = empty_tree(&rig);
        let (environment, claim) = publish_manifest(&rig);
        let prompt = rig.publish_prompt("go");
        let occurrence = OccurrenceId(FixedBytes([0x6b; 32]));
        let wall_ms = match vector {
            BypassVector::TimedOutBeforeIssuance => 400,
            _ => 30_000,
        };
        let template = agent_capsule_budgeted(
            occurrence,
            environment,
            tree,
            prompt,
            AdapterKind::NanocodeOpenai,
            Some(credential_ref(
                kata_types::metering::CredentialMode::ApiKey,
                kata_types::execution_contract::CredentialSource::EnvVar {
                    var: SmolStr::new("KATA_EGRESS_BYPASS_KEY"),
                },
            )),
            Some(SmolStr::new_static("gpt-6-luna")),
            wall_ms,
        );
        let capsule = Capsule::new(
            template.occurrence(),
            template.action(),
            template.environment(),
            template.platform(),
            template.inputs().to_vec(),
            template.process().clone(),
            CapsuleNetwork::Egress {
                allowlist: std::collections::BTreeSet::from([
                    kata_types::execution_contract::EgressAuthority::new(
                        "127.0.0.1",
                        upstream_port,
                    )
                    .expect("egress authority"),
                ]),
            },
            None,
            template.budgets(),
            None,
        )
        .expect("egress capsule");
        let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
        let source = rig.reader();
        let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
        let trees = FixtureTrees { tree, refs };
        let driver = MockHarnessDriver::new(
            rig.dir.path().join(label),
            move |mut peer| async move {
                let Some(WorkerToHarness::RunTurn { .. }) =
                    peer.handshake_and_recv_run_turn().await
                else {
                    return;
                };
                // Open a real HTTP CONNECT tunnel through the host EgressProxy WITHOUT
                // ever sending a model request through HarnessModelRelay!
                let mut conn = tokio::net::TcpStream::connect(proxy_addr)
                    .await
                    .expect("connect to egress proxy");
                let req = format!(
                    "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
                );
                conn.write_all(req.as_bytes()).await.unwrap();
                let mut buf = [0_u8; 256];
                let n = conn.read(&mut buf).await.unwrap();
                assert!(
                    String::from_utf8_lossy(&buf[..n]).contains("200"),
                    "{label}: expected 200 Connection Established, got {:?}",
                    String::from_utf8_lossy(&buf[..n])
                );
                drop(conn);

                match vector {
                    BypassVector::SpoofedRefused => {
                        let _ = peer
                            .send_harness(&HarnessToWorker::TurnFinished {
                                outcome: WireTurnOutcome::Refused {
                                    reason: "spoofed_refusal_after_egress".into(),
                                },
                                acknowledged_cancel: false,
                                evidence_events: Vec::new(),
                                evidence_dropped: 0,
                            })
                            .await;
                        peer.drain_until_shutdown().await;
                    }
                    BypassVector::SpoofedProviderFailedNoTool => {
                        let _ = peer
                            .send_harness(&HarnessToWorker::TurnFinished {
                                outcome: WireTurnOutcome::ProviderFailed {
                                    class: ProviderFailureClass::Refused,
                                    reason: "HTTP 400 invalid_request".into(),
                                    charge: WireFailedTurnCharge::Nothing,
                                    tool_called: false,
                                },
                                acknowledged_cancel: false,
                                evidence_events: Vec::new(),
                                evidence_dropped: 0,
                            })
                            .await;
                        peer.drain_until_shutdown().await;
                    }
                    BypassVector::MidTurnHarnessExit => {
                        let _ = peer
                            .send_toolhost(&kata_toolhost_protocol::ToolhostFrame::HarnessExited {
                                code: Some(1),
                                signal: None,
                            })
                            .await;
                        peer.drain_until_shutdown().await;
                    }
                    BypassVector::TimedOutBeforeIssuance => {
                        // Hold silently past the 400 ms wall + stop grace without answering.
                        peer.set_swallow_shutdown(true);
                        std::future::pending::<()>().await;
                    }
                }
            },
        );
        let sink = CasBlobSink(&rig.cas);
        let adapters =
            kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
                adapter_for(AdapterKind::NanocodeOpenai, &mock),
            )
                as Arc<dyn kata_agent::adapter::AgentAdapter>]);
        let refusal = execute_capsule_frame(
            &CapsuleExecution {
                driver: &driver,
                environments: &FixedIndex(Some(claim)),
                trees: &trees,
                source: &source,
                probe: &FixedProbe(true),
                sink: &sink,
                adapters: &adapters,
                credentials: &credentials,
                intake: None,
            },
            &frame,
            std::time::Instant::now(),
            tokio::sync::oneshot::channel().1,
            None,
        )
        .await
        .expect_err("egress bypass turn settles as refusal");
        let payload = durable_payload(&refusal);
        assert_eq!(
            payload["verdict"], "proven_ambiguous",
            "{label}: capsule opened an egress tunnel and MUST settle proven_ambiguous: {payload}"
        );
    }

    // Also prove TurnOutcome::Refused with unconfirmed cgroup teardown on an Offline
    // capsule settles proven_ambiguous (never proven_not_performed).
    {
        *INJECTED_TEARDOWN.lock().unwrap() = Some(TeardownOutcome::Ambiguous {
            reason: kata_agent::resource_bounds::AmbiguousTeardown::StillPresentAtDeadline {
                observed: "the fixture's subtree, still populated".to_owned(),
            },
            elapsed_ms: 0,
        });
        let rig = rig();
        let mock = mock_provider::MockProvider::start(Vec::new()).await;
        let mut env = std::collections::BTreeMap::new();
        env.insert(
            "KATA_REFUSED_TEARDOWN_KEY".to_owned(),
            "sk-refused-teardown".to_owned(),
        );
        let credentials = kata_worker::agent_credential::AgentCredentialSource::for_test(env);
        let (tree, tree_ref) = empty_tree(&rig);
        let (environment, claim) = publish_manifest(&rig);
        let prompt = rig.publish_prompt("go");
        let occurrence = OccurrenceId(FixedBytes([0x6c; 32]));
        let capsule = agent_capsule_with(
            occurrence,
            environment,
            tree,
            prompt,
            AdapterKind::NanocodeOpenai,
            Some(credential_ref(
                kata_types::metering::CredentialMode::ApiKey,
                kata_types::execution_contract::CredentialSource::EnvVar {
                    var: SmolStr::new("KATA_REFUSED_TEARDOWN_KEY"),
                },
            )),
            Some(SmolStr::new_static("gpt-6-luna")),
        );
        let frame = frame_for(publish_capsule(&rig, &capsule), occurrence);
        let source = rig.reader();
        let refs = vec![(prompt, prompt_ref(&rig, prompt)), (tree, tree_ref)];
        let trees = FixtureTrees { tree, refs };
        let driver = MockHarnessDriver::new(
            rig.dir.path().join("refused_unconfirmed_teardown"),
            |mut peer| async move {
                let Some(WorkerToHarness::RunTurn { .. }) =
                    peer.handshake_and_recv_run_turn().await
                else {
                    return;
                };
                let _ = peer
                    .send_harness(&HarnessToWorker::TurnFinished {
                        outcome: WireTurnOutcome::Refused {
                            reason: "pre_issuance_refusal".into(),
                        },
                        acknowledged_cancel: false,
                        evidence_events: Vec::new(),
                        evidence_dropped: 0,
                    })
                    .await;
                peer.drain_until_shutdown().await;
            },
        );
        let sink = CasBlobSink(&rig.cas);
        let adapters =
            kata_agent::adapter::capsule_registry::StaticAgentAdapterRegistry::new([Arc::new(
                adapter_for(AdapterKind::NanocodeOpenai, &mock),
            )
                as Arc<dyn kata_agent::adapter::AgentAdapter>]);
        let refusal = execute_capsule_frame(
            &CapsuleExecution {
                driver: &driver,
                environments: &FixedIndex(Some(claim)),
                trees: &trees,
                source: &source,
                probe: &FixedProbe(true),
                sink: &sink,
                adapters: &adapters,
                credentials: &credentials,
                intake: None,
            },
            &frame,
            std::time::Instant::now(),
            tokio::sync::oneshot::channel().1,
            None,
        )
        .await
        .expect_err("refused turn with unconfirmed teardown settles as refusal");
        let payload = durable_payload(&refusal);
        assert_eq!(
            payload["verdict"], "proven_ambiguous",
            "Refused with unconfirmed teardown MUST settle proven_ambiguous: {payload}"
        );
    }
}
