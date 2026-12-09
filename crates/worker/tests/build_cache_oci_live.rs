//! End-to-end Starlark -> `kata-program` -> `capsule_assembly` -> `OciStageDriver`
//! -> real rootless `youki` `Offline` container proof for ADR 0007 (Scoped Hermetic
//! Capsule Build-Cache Proxy).
//!
//! # What this proves
//!
//! 1. **Host-free lowering & OCI bundle contract (`starlark_build_cache_lowers_to_capsule_and_offline_oci_bundle_hooks`):**
//!    A real Starlark workflow declaring `build_cache(...)` compiles through
//!    `kata-program`, assembles through `kata_workflow::capsule_assembly`, and renders
//!    an `Offline` OCI bundle carrying `hooks.createContainer = [loopback-up,
//!    hand-listener --port 19201 --to .../build-cache/handoff.sock]` plus the three
//!    scoped build-cache guest environment variables (and ZERO egress proxy variables).
//! 2. **Live inside-youki proof (`starlark_build_cache_roundtrip_isolation_and_readonly_enforcement_inside_youki_live`):**
//!    Drives three consecutive real rootless `youki` `Offline` containers on the
//!    production `OciStageDriver::with_build_cache_store(...)` path:
//!    - **Container 1 (`mode = "read_write"`):** Inside an empty network namespace
//!      with zero external internet egress, writes CAS (`/cas/<sha256>`) and WebDAV
//!      (`/webdav/...`) artifacts over the `SCM_RIGHTS`-handed `127.0.0.1:19201`
//!      listener, proves CAS digest mismatch returns `400`, and persists verified blobs
//!      into `LocalBuildCacheStore`.
//!    - **Container 2 (`mode = "read_only"`):** Fresh container on the same scope hits
//!      Container 1's CAS and WebDAV artifacts (`200 OK`, byte-exact SHA-256 match,
//!      `hits >= 2`, `misses == 0`), is refused `403 Forbidden` on `PUT` / `MKCOL`
//!      (leaving the host store untouched, `refused_writes >= 3`), and is refused
//!      `405` / `400` on `CONNECT` and raw-wire `/webdav/../../etc/passwd` traversal.
//!    - **Container 3 (`build_cache = None`):** Fresh container on the same driver has
//!      `KATA_BUILD_CACHE_URL`, `SCCACHE_WEBDAV_ENDPOINT`, and `SCCACHE_WEBDAV_RW_MODE`
//!      completely unset and gets connection-refused on `127.0.0.1:19201`.
//! 3. **Real inside-youki `rustc` + `sccache` proof
//!    (`starlark_build_cache_accelerates_real_rustc_sccache_inside_youki_live`):**
//!    Compiles a real multi-module Rust workspace (`katalib` + `katautil` + `demo`)
//!    via `sccache rustc` inside two consecutive rootless `youki` `Offline` containers
//!    (`read_write` -> `read_only`) over the scoped WebDAV build-cache proxy, proving
//!    real WebDAV cache population, zero-write read-only cache hits (`hits > 0`,
//!    `refused_writes == 0`), and deterministic compiled binary execution.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use kata_content_plane::build_cache::{
    BuildCacheKey, BuildCacheNamespace, BuildCacheObjectMeta, BuildCacheStore,
    BuildCacheStoreError, LocalBuildCacheStore,
};
use kata_content_plane::r2_sigv4::sha256_hex;
use kata_program::execution_program::{
    ExecutionProgram, compile_starlark_execution_program, lower_stage_operation,
};
use kata_provider_protocol::{OciHookMode, PinnedRuntime};
use kata_types::error::KataResult;
use kata_types::execution_contract::{
    ArtifactId, ArtifactPrivacy, BuildCacheMode, Capsule, EnvironmentId, GuestPath, OccurrenceId,
    PlatformRef,
};
use kata_types::nix_environment::{
    ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
    RetentionClass, RetentionIntent, StorePath,
};
use kata_types::primitives::{ContentHash, ObjectId};
use kata_types::sandbox::{ExecBackend, FsPolicy, NetPolicy, SandboxDirective};
use kata_types::tree_artifact::TreeManifest;
use kata_types::workflow::StageId;
use kata_types::youki_pin::YoukiPin;
use kata_worker::build_cache_bridge::{
    BUILD_CACHE_GUEST_PORT, KATA_BUILD_CACHE_URL_ENV, SCCACHE_WEBDAV_ENDPOINT_ENV,
    SCCACHE_WEBDAV_RW_MODE_ENV,
};
use kata_worker::execution_route::{ExternalProviderAddress, OciRoute};
use kata_worker::materialize::{BlobSource, LocalStorePathProbe, StorePathProbe, TreeResolver};
use kata_worker::oci_bundle::{BundleMounts, spec_for_as};
use kata_worker::oci_cgroup::AttemptContainment;
use kata_worker::oci_driver::{
    OCI_PROVIDER_NAME, OciDriveRefusal, OciProviderInstallation, OciStageDriver, OciStageRequest,
    build_cache_attempt,
};
use kata_worker::oci_runtime::certify_youki;
use kata_workflow::capsule_assembly::{
    NodeBudgetDefaults, RenderedCommand, assemble_capsule, empty_tree_artifact,
};
use parking_lot::Mutex;
use serde::Deserialize;
use smol_str::SmolStr;
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::SubscriberExt as _;

/// The same pinned static busybox closure every OCI live binary uses.
const BUSYBOX: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";
const BUSYBOX_NAR_HASH: &str = "sha256-d7JNm1d4Wo1oSA2pvoRLt1vqyAhSlIsjE0GckcLiSeA=";
const BUSYBOX_NAR_SIZE: u64 = 1_495_056;

const SCOPE: &str = "oci-live-proj";
const CAS_PAYLOAD: &str = "kata-oci-live-cas-compiled-rlib-v1:0123456789abcdef\n";
const WEBDAV_PAYLOAD: &str = "kata-oci-live-webdav-sccache-entry-v1:fedcba9876543210\n";

fn hash(byte: u8) -> ContentHash {
    ContentHash::new([byte; 32])
}

fn environment() -> NixEnvironmentManifest {
    NixEnvironmentManifest::new(
        "build-cache-busybox",
        PlatformRef::new("x86_64-linux", hash(11)),
        Provenance::StorePaths {
            nixpkgs_attribute: "nixpkgs#pkgsStatic.busybox".into(),
        },
        vec![StorePath::new(BUSYBOX).expect("a real store path")],
        vec![ClosureEntry {
            store_path: StorePath::new(BUSYBOX).expect("a real store path"),
            nar_hash: BUSYBOX_NAR_HASH.into(),
            nar_size: BUSYBOX_NAR_SIZE,
            references: vec![],
            ca: None,
        }],
        vec![GuestPath::new(format!("{BUSYBOX}/bin")).expect("the closure's bin directory")],
        IntegrityPolicy {
            verify: NarVerification::NarHashAndSignatures,
            sigs_needed: 1,
            required_signers: vec!["cache.nixos.org-1".into()],
            allow_unsigned_content_addressed: false,
            verify_contents_at_declare: false,
        },
        ArtifactPrivacy::Public,
        RetentionIntent {
            class: RetentionClass::Cache,
        },
        "nix-store --realise",
    )
    .expect("the fixture environment is well formed")
}

fn offline_directive() -> SandboxDirective {
    SandboxDirective {
        exec: ExecBackend::Oci,
        fs: FsPolicy::WorkspaceRw,
        net: NetPolicy::Offline,
        env: BTreeMap::new(),
        secret_tokens: BTreeMap::new(),
        image: None,
        confine_to_declared_inputs: false,
        content_cacheable: false,
        read_closure: Vec::new(),
        write_closure: Vec::new(),
        determinism_pinned: false,
    }
}

fn assemble_stage_capsule(
    program: &ExecutionProgram,
    stage_name: &str,
    occurrence_byte: u8,
) -> Capsule {
    assemble_stage_capsule_with_budgets(
        program,
        stage_name,
        occurrence_byte,
        NodeBudgetDefaults {
            memory_bytes: 512 * 1024 * 1024,
            process_count: 64,
        },
    )
}

fn assemble_stage_capsule_with_budgets(
    program: &ExecutionProgram,
    stage_name: &str,
    occurrence_byte: u8,
    budgets: NodeBudgetDefaults,
) -> Capsule {
    let stage_id = StageId(SmolStr::new(stage_name));
    let stage = program
        .stages
        .get(&stage_id)
        .unwrap_or_else(|| panic!("stage {stage_name:?} must exist"));
    let lowered = lower_stage_operation(program, &stage_id).expect("stage lowers to operation");
    let empty_tree = empty_tree_artifact().expect("empty tree artifact").id();
    let command = RenderedCommand::rendered(stage.op.prompt_template.clone());
    let (_, capsule) = assemble_capsule(
        &lowered,
        OccurrenceId(hash(occurrence_byte)),
        stage,
        &offline_directive(),
        &command,
        EnvironmentId(hash(3)),
        PlatformRef::new("x86_64-linux", hash(11)).id(),
        empty_tree,
        budgets,
        None,
        None,
    )
    .unwrap_or_else(|err| panic!("stage {stage_name:?} capsule assembly failed: {err}"));
    capsule
}

/// Every mapped tree is empty; these proofs exercise the Starlark -> capsule ->
/// rootless `youki` `Offline` build-cache boundary without unrelated workspace files.
struct EmptyTrees;

impl TreeResolver for EmptyTrees {
    fn tree_manifest(&self, _artifact: ArtifactId) -> KataResult<TreeManifest> {
        TreeManifest::new(vec![])
    }

    fn tree_reference(
        &self,
        artifact: ArtifactId,
    ) -> KataResult<kata_types::execution_contract::ArtifactRef> {
        panic!("empty-tree fixture resolves manifests only ({artifact:?})");
    }
}

struct BytesForbidden;

impl BlobSource for BytesForbidden {
    fn read_verified(
        &self,
        object: ObjectId,
        _expected: u64,
        _maximum: u64,
    ) -> KataResult<Vec<u8>> {
        panic!("every mapped tree is empty; no member bytes should be read ({object:?})")
    }
}

struct RealStore;

impl StorePathProbe for RealStore {
    fn inspect(
        &self,
        path: &StorePath,
    ) -> KataResult<Option<kata_worker::materialize::StorePathKind>> {
        Ok(Path::new(path.as_str())
            .is_dir()
            .then_some(kata_worker::materialize::StorePathKind::Directory))
    }
}

/// Independent store-side observer wrapping the real `LocalBuildCacheStore` so
/// every host assertion verifies backend operations independently of the guest.
struct ObservingBuildCacheStore {
    inner: Arc<LocalBuildCacheStore>,
    gets_hit: AtomicU64,
    gets_miss: AtomicU64,
    puts: AtomicU64,
}

impl ObservingBuildCacheStore {
    fn new(inner: Arc<LocalBuildCacheStore>) -> Self {
        Self {
            inner,
            gets_hit: AtomicU64::new(0),
            gets_miss: AtomicU64::new(0),
            puts: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.gets_hit.load(Ordering::SeqCst),
            self.gets_miss.load(Ordering::SeqCst),
            self.puts.load(Ordering::SeqCst),
        )
    }
}

#[async_trait]
impl BuildCacheStore for ObservingBuildCacheStore {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    async fn head(
        &self,
        key: &BuildCacheKey,
    ) -> Result<Option<BuildCacheObjectMeta>, BuildCacheStoreError> {
        self.inner.head(key).await
    }

    async fn get(
        &self,
        key: &BuildCacheKey,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, BuildCacheStoreError> {
        let res = self.inner.get(key, max_bytes).await?;
        if res.is_some() {
            self.gets_hit.fetch_add(1, Ordering::SeqCst);
        } else {
            self.gets_miss.fetch_add(1, Ordering::SeqCst);
        }
        Ok(res)
    }

    async fn put(&self, key: &BuildCacheKey, bytes: Vec<u8>) -> Result<(), BuildCacheStoreError> {
        self.inner.put(key, bytes).await?;
        self.puts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Count regular files and total bytes beneath `dir` directly off the filesystem.
fn walk_files(dir: &Path) -> (usize, u64) {
    if !dir.exists() {
        return (0, 0);
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in std::fs::read_dir(&cur).expect("read cache dir") {
            let entry = entry.expect("dir entry");
            let meta = entry.metadata().expect("metadata");
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                count += 1;
                bytes += meta.len();
            }
        }
    }
    (count, bytes)
}

/// Metrics recorded by `OciStageDriver`'s proxy-shutdown structured tracing event.
#[derive(Clone, Debug, Default)]
struct CapturedProxyMetrics {
    attempt: String,
    hits: u64,
    misses: u64,
    puts: u64,
    bytes_read: u64,
    bytes_written: u64,
    refused_writes: u64,
    corrupt_reads: u64,
}

#[derive(Default)]
struct MetricsEventVisitor {
    message: String,
    metrics: CapturedProxyMetrics,
}

impl Visit for MetricsEventVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "hits" => self.metrics.hits = value,
            "misses" => self.metrics.misses = value,
            "puts" => self.metrics.puts = value,
            "bytes_read" => self.metrics.bytes_read = value,
            "bytes_written" => self.metrics.bytes_written = value,
            "refused_writes" => self.metrics.refused_writes = value,
            "corrupt_reads" => self.metrics.corrupt_reads = value,
            _ => {}
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => value.clone_into(&mut self.message),
            "attempt" => value.clone_into(&mut self.metrics.attempt),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }
}

#[derive(Clone, Default)]
struct MetricsCaptureLayer {
    captured: Arc<Mutex<Vec<CapturedProxyMetrics>>>,
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for MetricsCaptureLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = MetricsEventVisitor::default();
        event.record(&mut visitor);
        if visitor
            .message
            .contains("scoped build-cache proxy shut down")
        {
            self.captured.lock().push(visitor.metrics);
        }
    }
}

fn guest_wrote(out: &Path, name: &str) -> String {
    std::fs::read_to_string(out.join(name))
        .unwrap_or_else(|error| panic!("the guest did not leave {name} in /out ({error})"))
}

const INNER_ENV: &str = "KATA_LIVE_BUILD_CACHE_DELEGATED_INNER";

fn delegated<F>(test: &'static str, body: F)
where
    F: std::future::Future<Output = ()>,
{
    if std::env::var(INNER_ENV).as_deref() == Ok(test) {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a tokio runtime inside the delegated scope")
            .block_on(body);
        return;
    }
    let exe = std::env::current_exe().expect("the test binary's own path");
    let output = std::process::Command::new("systemd-run")
        .args(kata_test_utils::delegated_scope::systemd_run_args())
        .arg(&exe)
        .args([
            "--exact",
            test,
            "--include-ignored",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(INNER_ENV, test)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "re-exec of `{test}` inside `systemd-run --user --scope -p Delegate=yes` could not \
                 be spawned ({error}). A delegated scope is required for rootless cgroup limits."
            )
        });
    eprintln!(
        "--- delegated inner run of `{test}` stdout ---\n{}\n--- stderr ---\n{}\n---",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    kata_test_utils::delegated_scope::assert_inner_ran_the_one_test(test, &output);
}

fn workspace_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let mut cur = exe.parent();
    while let Some(dir) = cur {
        let candidate = dir.join(name);
        if candidate.is_file() {
            common::require_current_provider_protocol("build-cache rig", name, &candidate);
            return candidate;
        }
        if dir.file_name().and_then(|n| n.to_str()) == Some("target") {
            break;
        }
        cur = dir.parent();
    }
    panic!(
        "`{name}` is not next to the test binary. Build it first with \
         `cargo build -p kata-provider-youki -p kata-oci-hook`."
    );
}

fn install_provider(root: &Path) -> OciProviderInstallation {
    let provider = workspace_bin("kata-provider-youki");
    let hook = workspace_bin("kata-oci-hook");
    let source = root.join("provider-src");
    std::fs::create_dir_all(&source).expect("provider source dir");
    std::fs::copy(
        &provider,
        source.join(format!("kata-provider-{OCI_PROVIDER_NAME}")),
    )
    .expect("copy provider");
    std::fs::copy(&hook, source.join("kata-oci-hook")).expect("copy hook");
    let store_root = root.join("provider-store");
    let provisioned = kata_worker::ProviderStore::new(&store_root)
        .provision(OCI_PROVIDER_NAME, &source)
        .expect("provision provider into by-hash store");
    OciProviderInstallation::new(
        store_root,
        ExternalProviderAddress::parse(&provisioned.address.to_string()).expect("parse address"),
    )
}

fn route() -> OciRoute {
    let certification = certify_youki(YoukiPin::embedded()).unwrap_or_else(|refusal| {
        panic!(
            "this host cannot deliver the rootless-OCI prerequisite: {refusal}. \
             Run `just _containment-preconditions` for diagnosis."
        )
    });
    assert!(
        Path::new(BUSYBOX).join("bin/busybox").is_file(),
        "pinned busybox closure is not realised at {BUSYBOX}"
    );
    OciRoute::new(certification)
}

// ---------------------------------------------------------------------------
// Host-free proof: Starlark -> ExecutionProgram -> Capsule -> OCI bundle plan
// ---------------------------------------------------------------------------

#[test]
fn starlark_build_cache_lowers_to_capsule_and_offline_oci_bundle_hooks() {
    let pack = r#"
warm = stage(
    id = "warm",
    agent = "shell",
    run = "echo warm",
    timeout_ms = 30000,
    build_cache = build_cache(scope = "ci-rust", mode = "read_write", max_object_bytes = 2097152, max_write_bytes = 8388608),
)
check = stage(
    id = "check",
    agent = "shell",
    run = "echo check",
    timeout_ms = 30000,
    build_cache = build_cache(scope = "ci-rust", mode = "read_only"),
)
plain = stage(
    id = "plain",
    agent = "shell",
    run = "echo plain",
    timeout_ms = 30000,
)
workflow("bc-plan", root = [warm, check, plain])
"#;
    let program =
        compile_starlark_execution_program(pack, "bc-plan.star", &[]).expect("pack compiles");
    let warm_cap = assemble_stage_capsule(&program, "warm", 1);
    let check_cap = assemble_stage_capsule(&program, "check", 2);
    let plain_cap = assemble_stage_capsule(&program, "plain", 3);

    assert_eq!(
        warm_cap.build_cache().map(|p| (p.scope(), p.mode())),
        Some(("ci-rust", BuildCacheMode::ReadWrite))
    );
    assert_eq!(
        check_cap.build_cache().map(|p| (p.scope(), p.mode())),
        Some(("ci-rust", BuildCacheMode::ReadOnly))
    );
    assert_eq!(plain_cap.build_cache(), None);

    let dir = tempfile::tempdir().expect("tempdir");
    let store: Arc<dyn BuildCacheStore> =
        Arc::new(LocalBuildCacheStore::new(dir.path().join("store")).expect("local store"));
    let env = environment();
    let hook = PinnedRuntime {
        store_path: "/nix/store/00000000000000000000000000000000-kata-oci-hook".to_owned(),
        sha256: "a".repeat(64),
    };
    let containment_for = |attempt_root: &Path, tag: &str| {
        AttemptContainment::new(
            PathBuf::from(format!(
                "/sys/fs/cgroup/kata.test/kata.provider.youki.1/kata.oci.{tag}"
            )),
            attempt_root.join("oci"),
        )
        .expect("attempt containment")
    };
    let env_list = |config_json: &str| -> Vec<String> {
        let spec: serde_json::Value = serde_json::from_str(config_json).expect("valid spec json");
        spec["process"]["env"]
            .as_array()
            .expect("process.env array")
            .iter()
            .map(|v| v.as_str().expect("env string").to_owned())
            .collect()
    };

    // Fail-closed when worker has no BuildCacheStore configured.
    let unconfigured = build_cache_attempt(&warm_cap, &dir.path().join("a0"), None);
    match unconfigured {
        Err(OciDriveRefusal::PlanRefused(err)) => {
            assert!(
                err.to_string().contains("build_cache_store_unconfigured"),
                "unexpected refusal: {err}"
            );
        }
        Ok(_) => panic!("build_cache capsule without a store must refuse"),
        Err(other) => panic!("expected PlanRefused, got {other:?}"),
    }

    // ReadWrite bundle: LoopbackAndEgress hooks on port 19201, READ_WRITE env, no HTTP_PROXY.
    let a1 = dir.path().join("a1");
    let writer_attempt = build_cache_attempt(&warm_cap, &a1, Some(Arc::clone(&store)))
        .expect("attempt kit")
        .expect("active build cache");
    let writer_mounts = BundleMounts::under(&a1, 16 * 1024 * 1024)
        .expect("mounts")
        .with_build_cache(writer_attempt.plumbing);
    let writer_plan = spec_for_as(
        &warm_cap,
        &env,
        &writer_mounts,
        &containment_for(&a1, "bc-rw"),
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .expect("rw spec");
    assert_eq!(writer_plan.hooks.mode, OciHookMode::LoopbackAndEgress);
    let writer_env = env_list(&writer_plan.config_json);
    assert!(
        writer_env
            .iter()
            .any(|e| e == "KATA_BUILD_CACHE_URL=http://127.0.0.1:19201")
    );
    assert!(
        writer_env
            .iter()
            .any(|e| e == "SCCACHE_WEBDAV_ENDPOINT=http://127.0.0.1:19201/webdav")
    );
    assert!(
        writer_env
            .iter()
            .any(|e| e == "SCCACHE_WEBDAV_RW_MODE=READ_WRITE")
    );
    assert!(!writer_env.iter().any(|e| e.starts_with("HTTP_PROXY=")));

    // ReadOnly bundle: READ_ONLY env.
    let a2 = dir.path().join("a2");
    let reader_attempt = build_cache_attempt(&check_cap, &a2, Some(Arc::clone(&store)))
        .expect("attempt kit")
        .expect("active build cache");
    let reader_mounts = BundleMounts::under(&a2, 16 * 1024 * 1024)
        .expect("mounts")
        .with_build_cache(reader_attempt.plumbing);
    let reader_plan = spec_for_as(
        &check_cap,
        &env,
        &reader_mounts,
        &containment_for(&a2, "bc-ro"),
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .expect("ro spec");
    assert_eq!(reader_plan.hooks.mode, OciHookMode::LoopbackAndEgress);
    let reader_env = env_list(&reader_plan.config_json);
    assert!(
        reader_env
            .iter()
            .any(|e| e == "SCCACHE_WEBDAV_RW_MODE=READ_ONLY")
    );

    // Plain bundle: LoopbackOnly, zero build-cache env vars.
    let a3 = dir.path().join("a3");
    assert!(
        build_cache_attempt(&plain_cap, &a3, Some(store))
            .expect("plain kit")
            .is_none()
    );
    let mounts_plain = BundleMounts::under(&a3, 16 * 1024 * 1024).expect("mounts");
    let plan_plain = spec_for_as(
        &plain_cap,
        &env,
        &mounts_plain,
        &containment_for(&a3, "bc-plain"),
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .expect("plain spec");
    assert_eq!(plan_plain.hooks.mode, OciHookMode::LoopbackOnly);
    let env_plain = env_list(&plan_plain.config_json);
    assert!(!env_plain.iter().any(|e| e.contains("KATA_BUILD_CACHE_URL")));
    assert!(!env_plain.iter().any(|e| e.contains("SCCACHE_WEBDAV")));
}

// ---------------------------------------------------------------------------
// REAL inside-rootless-youki Offline container E2E proof
// ---------------------------------------------------------------------------

/// Runs three consecutive real rootless `youki` `Offline` containers compiled
/// from a real Starlark workflow through `kata-program` -> `capsule_assembly`
/// -> `OciStageDriver::with_build_cache_store(...)`:
/// 1. `read_write` container populates CAS + WebDAV over the `SCM_RIGHTS`-handed
///    listener while proving zero external internet egress and CAS digest integrity.
/// 2. `read_only` fresh container gets byte-exact cache hits (`hits >= 2`,
///    `misses == 0`), is refused `403` on writes (`refused_writes >= 3`, host
///    store untouched), and is refused `405`/`400` on `CONNECT` and traversal.
/// 3. Unpermitted (`build_cache = None`) fresh container sees zero build-cache
///    env vars and connection-refused on port `19201`.
#[test]
#[ignore = "HOST-DEPENDENT — runs real rootless youki Offline containers. Run with \
            `cargo build -p kata-provider-youki -p kata-oci-hook && cargo nextest run \
            -p kata-worker --test build_cache_oci_live --run-ignored only`."]
fn starlark_build_cache_roundtrip_isolation_and_readonly_enforcement_inside_youki_live() {
    delegated(
        "starlark_build_cache_roundtrip_isolation_and_readonly_enforcement_inside_youki_live",
        starlark_build_cache_live_body(),
    );
}

async fn starlark_build_cache_live_body() {
    // Capture OciStageDriver's structured build-cache shutdown metrics events
    // inside this delegated single-test process.
    let metrics_layer = MetricsCaptureLayer::default();
    let captured_metrics = Arc::clone(&metrics_layer.captured);
    let subscriber = tracing_subscriber::registry().with(metrics_layer);
    let _guard = tracing::subscriber::set_default(subscriber);

    let cas_sha = sha256_hex(CAS_PAYLOAD.as_bytes());
    let wrong_sha = sha256_hex(b"mismatched-payload");
    let webdav_sha = sha256_hex(WEBDAV_PAYLOAD.as_bytes());
    let cas_len = CAS_PAYLOAD.len();
    let webdav_len = WEBDAV_PAYLOAD.len();
    let port = BUILD_CACHE_GUEST_PORT;

    // Real Starlark scripts executed by `sh -c` inside each rootless `youki` container.
    // Every HTTP/1.1 request runs through `nc -e sh -c 'cat "$1"; exec cat > "$2"'` so the
    // child writes the full request directly to the connected socket and blocks in kernel
    // `read(0)` until the proxy closes the TCP connection after flushing the full response —
    // zero `sleep`/`usleep` races under arbitrary host disk I/O contention.
    let warm_script = format!(
        r#"set -eu
http_send() {{
    timeout 15 nc -w 15 127.0.0.1 {port} -e sh -c 'cat "$1"; exec cat > "$2"' _ "$1" "$2"
}}

tr '\000' '\n' < /proc/self/environ > /out/environ
ip link show lo > /out/lo-link
ip addr show lo > /out/lo-addr
cat /proc/net/dev > /out/netdev
grep '^Cap' /proc/self/status > /out/caps
grep '^Seccomp' /proc/self/status > /out/seccomp
readlink /proc/self/ns/net > /out/netns

# Prove external internet TCP egress is impossible inside the Offline netns.
if nc -n -w 2 1.1.1.1 80 < /dev/null > /out/egress.out 2> /out/egress.err; then
    echo "UNEXPECTED_EGRESS" > /out/egress-rc
else
    echo "BLOCKED:$?" > /out/egress-rc
fi

# Create deterministic build artifacts inside /tmp and verify SHA-256 in-guest.
printf '%s\n' '{cas_payload}' > /tmp/cas.rlib
printf '%s\n' '{webdav_payload}' > /tmp/webdav.rlib
sha256sum /tmp/cas.rlib | awk '{{print $1}}' > /out/cas-local-sha
sha256sum /tmp/webdav.rlib | awk '{{print $1}}' > /out/webdav-local-sha

# 1. Authentic CAS PUT -> 200 OK
{{ printf 'PUT /cas/{cas_sha} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {cas_len}\r\nConnection: close\r\n\r\n'; cat /tmp/cas.rlib; }} > /tmp/req.http
http_send /tmp/req.http /out/cas-put.http

# 2. Poisoned CAS PUT (digest mismatch) -> 400 Bad Request
{{ printf 'PUT /cas/{wrong_sha} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {cas_len}\r\nConnection: close\r\n\r\n'; cat /tmp/cas.rlib; }} > /tmp/req.http
http_send /tmp/req.http /out/cas-bad-put.http

# 3. WebDAV MKCOL -> 201 Created
printf 'MKCOL /webdav/rust/target/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n' > /tmp/req.http
http_send /tmp/req.http /out/webdav-mkcol.http

# 4. WebDAV PUT -> 201 Created
{{ printf 'PUT /webdav/rust/target/libdemo.rlib HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {webdav_len}\r\nConnection: close\r\n\r\n'; cat /tmp/webdav.rlib; }} > /tmp/req.http
http_send /tmp/req.http /out/webdav-put.http
"#,
        cas_payload = CAS_PAYLOAD.trim_end_matches('\n'),
        webdav_payload = WEBDAV_PAYLOAD.trim_end_matches('\n'),
    );

    let ro_script = format!(
        r#"set -eu
http_send() {{
    timeout 15 nc -w 15 127.0.0.1 {port} -e sh -c 'cat "$1"; exec cat > "$2"' _ "$1" "$2"
}}

tr '\000' '\n' < /proc/self/environ > /out/environ

# 1. CAS GET hit via $KATA_BUILD_CACHE_URL -> 200 OK + exact SHA-256
wget -q -S -O /out/cas-hit.bin "$KATA_BUILD_CACHE_URL/cas/{cas_sha}" 2> /out/cas-hit.hdr
sha256sum /out/cas-hit.bin | awk '{{print $1}}' > /out/cas-hit-sha

# 2. WebDAV GET hit via $SCCACHE_WEBDAV_ENDPOINT -> 200 OK + exact SHA-256
wget -q -S -O /out/webdav-hit.bin "$SCCACHE_WEBDAV_ENDPOINT/rust/target/libdemo.rlib" 2> /out/webdav-hit.hdr
sha256sum /out/webdav-hit.bin | awk '{{print $1}}' > /out/webdav-hit-sha

# 3. Read-only mutation refusals -> 403 Forbidden
printf 'PUT /cas/{wrong_sha} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 6\r\nConnection: close\r\n\r\npoison' > /tmp/req.http
http_send /tmp/req.http /out/ro-cas-put.http

printf 'PUT /webdav/rust/target/poison.rlib HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 6\r\nConnection: close\r\n\r\npoison' > /tmp/req.http
http_send /tmp/req.http /out/ro-webdav-put.http

printf 'MKCOL /webdav/evil/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n' > /tmp/req.http
http_send /tmp/req.http /out/ro-mkcol.http

# 4. Forward-proxy CONNECT smuggling refusal -> 405 Method Not Allowed
printf 'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n' > /tmp/req.http
http_send /tmp/req.http /out/connect.http

# 5. Path traversal refusals -> 400 Bad Request
printf 'GET /webdav/../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n' > /tmp/req.http
http_send /tmp/req.http /out/traversal-raw.http

printf 'GET /webdav/%%2e%%2e/%%2e%%2e/etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n' > /tmp/req.http
http_send /tmp/req.http /out/traversal-enc.http
"#,
    );

    let unpermitted_script = format!(
        r#"set -eu
tr '\000' '\n' < /proc/self/environ > /out/environ
if nc -n -w 2 127.0.0.1 {port} < /dev/null > /out/probe.out 2> /out/probe.err; then
    echo "UNEXPECTED_LISTENER" > /out/probe-rc
else
    echo "REFUSED:$?" > /out/probe-rc
fi
"#
    );

    // Compile the REAL Starlark workflow using `build_cache(...)` builtins.
    let starlark_pack = format!(
        "warm = stage(\n\
         \x20   id = \"warm\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {warm_run},\n\
         \x20   timeout_ms = 90000,\n\
         \x20   build_cache = build_cache(scope = \"{SCOPE}\", mode = \"read_write\", max_object_bytes = 1048576, max_write_bytes = 4194304),\n\
         )\n\
         verify_ro = stage(\n\
         \x20   id = \"verify_ro\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {ro_run},\n\
         \x20   timeout_ms = 90000,\n\
         \x20   depends_on = [warm],\n\
         \x20   build_cache = build_cache(scope = \"{SCOPE}\", mode = \"read_only\"),\n\
         )\n\
         unpermitted = stage(\n\
         \x20   id = \"unpermitted\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {unpermitted_run},\n\
         \x20   timeout_ms = 90000,\n\
         \x20   depends_on = [verify_ro],\n\
         )\n\
         workflow(\"oci-build-cache-live\", root = [warm])\n",
        warm_run = serde_json::to_string(&warm_script).expect("starlark string literal"),
        ro_run = serde_json::to_string(&ro_script).expect("starlark string literal"),
        unpermitted_run =
            serde_json::to_string(&unpermitted_script).expect("starlark string literal"),
    );

    let program =
        compile_starlark_execution_program(&starlark_pack, "oci-build-cache-live.star", &[])
            .expect("live Starlark pack compiles cleanly");
    let warm_capsule = assemble_stage_capsule(&program, "warm", 0x41);
    let ro_capsule = assemble_stage_capsule(&program, "verify_ro", 0x42);
    let unpermitted_capsule = assemble_stage_capsule(&program, "unpermitted", 0x43);

    let root = tempfile::tempdir().expect("temp worker state root");
    let _unseal = kata_worker::UnsealOnDrop::new(root.path());
    let cache_root = root.path().join("cache-store");
    let local_store = Arc::new(LocalBuildCacheStore::new(&cache_root).expect("local store"));
    let observer = Arc::new(ObservingBuildCacheStore::new(Arc::clone(&local_store)));
    let store_dyn: Arc<dyn BuildCacheStore> = observer.clone();

    let driver = OciStageDriver::new(
        route(),
        root.path().join("worker-state"),
        install_provider(root.path()),
    )
    .with_build_cache_store(store_dyn);
    let env = environment();

    // ─── Container 1: read_write inside real rootless youki Offline container ─
    let out1 = driver
        .drive(
            "build-cache-live-rw",
            &OciStageRequest {
                capsule: &warm_capsule,
                environment: &env,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &RealStore,
                execution_id: ulid::Ulid::new(),
                intake: None,
            },
        )
        .await
        .expect("Container 1 (read_write) drive completes");
    assert_eq!(out1.exit_code, Some(0), "Container 1 must exit 0");
    assert!(
        out1.egress.is_none(),
        "Offline + build_cache must not carry an internet Egress outcome"
    );

    let c1_out = out1.attempt_root.path().join("out");
    let c1_env = guest_wrote(&c1_out, "environ");
    assert!(
        c1_env
            .lines()
            .any(|l| l == format!("{KATA_BUILD_CACHE_URL_ENV}=http://127.0.0.1:{port}")),
        "Container 1 missing {KATA_BUILD_CACHE_URL_ENV}: {c1_env}"
    );
    assert!(
        c1_env
            .lines()
            .any(|l| l == format!("{SCCACHE_WEBDAV_ENDPOINT_ENV}=http://127.0.0.1:{port}/webdav")),
        "Container 1 missing {SCCACHE_WEBDAV_ENDPOINT_ENV}: {c1_env}"
    );
    assert!(
        c1_env
            .lines()
            .any(|l| l == format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_WRITE")),
        "Container 1 missing {SCCACHE_WEBDAV_RW_MODE_ENV}=READ_WRITE: {c1_env}"
    );
    assert!(
        !c1_env
            .lines()
            .any(|l| l.starts_with("HTTP_PROXY=") || l.starts_with("HTTPS_PROXY=")),
        "Offline build-cache container must carry zero internet proxy env vars: {c1_env}"
    );

    // Kernel isolation checks inside Container 1.
    assert!(
        guest_wrote(&c1_out, "lo-link").contains(",UP"),
        "loopback-up hook must bring lo UP"
    );
    assert!(
        guest_wrote(&c1_out, "lo-addr").contains("127.0.0.1"),
        "lo must carry 127.0.0.1"
    );
    let netdev = guest_wrote(&c1_out, "netdev");
    let interfaces: Vec<&str> = netdev
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next().map(str::trim))
        .collect();
    assert_eq!(interfaces, vec!["lo"], "Offline container must own ONLY lo");
    let caps = guest_wrote(&c1_out, "caps");
    for cap in ["CapEff", "CapPrm", "CapAmb", "CapBnd"] {
        let val = caps
            .lines()
            .find(|r| r.starts_with(cap))
            .and_then(|r| r.split_once('\t').or_else(|| r.split_once(':')))
            .map_or_else(
                || panic!("missing {cap} in {caps}"),
                |(_, v)| v.trim().to_owned(),
            );
        assert!(
            val.chars().all(|c| c == '0'),
            "guest must stay capability-free: {cap}={val}"
        );
    }
    let seccomp = guest_wrote(&c1_out, "seccomp");
    assert!(
        seccomp.contains("Seccomp:\t2") || seccomp.contains("Seccomp: 2"),
        "seccomp fence must stay active: {seccomp}"
    );
    let guest_ns = guest_wrote(&c1_out, "netns").trim().to_owned();
    let host_ns = std::fs::read_link("/proc/self/ns/net")
        .expect("host netns")
        .display()
        .to_string();
    assert_ne!(guest_ns, host_ns, "container must run in its own netns");
    assert!(
        guest_wrote(&c1_out, "egress-rc")
            .trim()
            .starts_with("BLOCKED:"),
        "external TCP egress must be impossible inside Offline container: {}",
        guest_wrote(&c1_out, "egress-rc")
    );

    // Verify Container 1's HTTP/1.1 build-cache responses.
    assert_eq!(guest_wrote(&c1_out, "cas-local-sha").trim(), cas_sha);
    assert_eq!(guest_wrote(&c1_out, "webdav-local-sha").trim(), webdav_sha);
    let cas_put = guest_wrote(&c1_out, "cas-put.http");
    assert!(
        cas_put.starts_with("HTTP/1.1 200"),
        "CAS PUT must return 200 OK: {cas_put:?}"
    );
    let cas_bad_put = guest_wrote(&c1_out, "cas-bad-put.http");
    assert!(
        cas_bad_put.starts_with("HTTP/1.1 400"),
        "CAS digest-mismatch PUT must return 400 Bad Request: {cas_bad_put:?}"
    );
    let mkcol = guest_wrote(&c1_out, "webdav-mkcol.http");
    assert!(
        mkcol.starts_with("HTTP/1.1 201"),
        "WebDAV MKCOL must return 201 Created: {mkcol:?}"
    );
    let webdav_put = guest_wrote(&c1_out, "webdav-put.http");
    assert!(
        webdav_put.starts_with("HTTP/1.1 201"),
        "WebDAV PUT must return 201 Created: {webdav_put:?}"
    );

    // Independent host filesystem check of LocalBuildCacheStore after Container 1.
    let cas_key = BuildCacheKey::new(SCOPE, BuildCacheNamespace::Cas, &cas_sha).unwrap();
    let wrong_key = BuildCacheKey::new(SCOPE, BuildCacheNamespace::Cas, &wrong_sha).unwrap();
    let webdav_key = BuildCacheKey::new(
        SCOPE,
        BuildCacheNamespace::Webdav,
        "rust/target/libdemo.rlib",
    )
    .unwrap();
    assert_eq!(
        std::fs::read(local_store.object_path(&cas_key)).expect("cas blob on disk"),
        CAS_PAYLOAD.as_bytes()
    );
    assert!(
        !local_store.object_path(&wrong_key).exists(),
        "digest-mismatched CAS object must never be written to disk"
    );
    assert_eq!(
        std::fs::read(local_store.object_path(&webdav_key)).expect("webdav blob on disk"),
        WEBDAV_PAYLOAD.as_bytes()
    );
    let store_after_c1 = walk_files(&cache_root.join("build-cache"));
    assert_eq!(store_after_c1.0, 2, "exactly 2 cached blobs on disk");
    assert_eq!(
        store_after_c1.1,
        (cas_len + webdav_len) as u64,
        "exact byte total on disk"
    );
    assert_eq!(observer.snapshot(), (0, 0, 2));

    let m1 = captured_metrics
        .lock()
        .iter()
        .find(|m| m.attempt == "build-cache-live-rw")
        .cloned()
        .expect("captured Container 1 proxy shutdown metrics");
    assert_eq!(m1.puts, 2, "Container 1 metrics: {m1:?}");
    assert_eq!(m1.bytes_written, (cas_len + webdav_len) as u64);
    assert_eq!(m1.refused_writes, 0);
    out1.attempt_root.remove("build-cache-live-rw", "c1 done");

    // ─── Container 2: read_only fresh rootless youki Offline container ──────
    let out2 = driver
        .drive(
            "build-cache-live-ro",
            &OciStageRequest {
                capsule: &ro_capsule,
                environment: &env,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &RealStore,
                execution_id: ulid::Ulid::new(),
                intake: None,
            },
        )
        .await
        .expect("Container 2 (read_only) drive completes");
    assert_eq!(out2.exit_code, Some(0), "Container 2 must exit 0");

    let c2_out = out2.attempt_root.path().join("out");
    let c2_env = guest_wrote(&c2_out, "environ");
    assert!(
        c2_env
            .lines()
            .any(|l| l == format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_ONLY")),
        "Container 2 must receive READ_ONLY mode env: {c2_env}"
    );
    assert!(
        guest_wrote(&c2_out, "cas-hit.hdr").contains("200 OK"),
        "CAS GET must return 200 OK: {}",
        guest_wrote(&c2_out, "cas-hit.hdr")
    );
    assert_eq!(guest_wrote(&c2_out, "cas-hit-sha").trim(), cas_sha);
    assert_eq!(
        std::fs::read(c2_out.join("cas-hit.bin")).expect("cas-hit.bin"),
        CAS_PAYLOAD.as_bytes()
    );
    assert!(
        guest_wrote(&c2_out, "webdav-hit.hdr").contains("200 OK"),
        "WebDAV GET must return 200 OK: {}",
        guest_wrote(&c2_out, "webdav-hit.hdr")
    );
    assert_eq!(guest_wrote(&c2_out, "webdav-hit-sha").trim(), webdav_sha);
    assert_eq!(
        std::fs::read(c2_out.join("webdav-hit.bin")).expect("webdav-hit.bin"),
        WEBDAV_PAYLOAD.as_bytes()
    );

    // Verify all read-only mutations, CONNECT smuggling, and traversals were refused.
    for (name, expected_prefix) in [
        ("ro-cas-put.http", "HTTP/1.1 403"),
        ("ro-webdav-put.http", "HTTP/1.1 403"),
        ("ro-mkcol.http", "HTTP/1.1 403"),
        ("connect.http", "HTTP/1.1 405"),
        ("traversal-raw.http", "HTTP/1.1 400"),
        ("traversal-enc.http", "HTTP/1.1 400"),
    ] {
        let resp = guest_wrote(&c2_out, name);
        assert!(
            resp.starts_with(expected_prefix),
            "Container 2 {name} must start with {expected_prefix:?}, got: {resp:?}"
        );
    }

    // Independent host filesystem check: store untouched by Container 2!
    let store_after_c2 = walk_files(&cache_root.join("build-cache"));
    assert_eq!(
        store_after_c2, store_after_c1,
        "read_only container must leave host build-cache store completely untouched"
    );
    assert_eq!(
        observer.snapshot(),
        (2, 0, 2),
        "Container 2 must record exactly 2 backend GET hits, 0 misses, and 0 new PUTs"
    );

    let m2 = captured_metrics
        .lock()
        .iter()
        .find(|m| m.attempt == "build-cache-live-ro")
        .cloned()
        .expect("captured Container 2 proxy shutdown metrics");
    assert_eq!(m2.hits, 2, "Container 2 hits: {m2:?}");
    assert_eq!(m2.misses, 0, "Container 2 misses: {m2:?}");
    assert_eq!(m2.puts, 0, "Container 2 puts: {m2:?}");
    assert_eq!(m2.bytes_written, 0, "Container 2 bytes_written: {m2:?}");
    assert_eq!(m2.bytes_read, (cas_len + webdav_len) as u64);
    assert_eq!(
        m2.refused_writes, 3,
        "Container 2 refused_writes (CAS PUT + WebDAV PUT + MKCOL): {m2:?}"
    );
    assert_eq!(m2.corrupt_reads, 0);
    out2.attempt_root.remove("build-cache-live-ro", "c2 done");

    // ─── Container 3: build_cache = None on the same driver ─────────────────
    let out3 = driver
        .drive(
            "build-cache-live-none",
            &OciStageRequest {
                capsule: &unpermitted_capsule,
                environment: &env,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &RealStore,
                execution_id: ulid::Ulid::new(),
                intake: None,
            },
        )
        .await
        .expect("Container 3 (unpermitted) drive completes");
    assert_eq!(out3.exit_code, Some(0), "Container 3 must exit 0");

    let c3_out = out3.attempt_root.path().join("out");
    let c3_env = guest_wrote(&c3_out, "environ");
    for forbidden in [
        KATA_BUILD_CACHE_URL_ENV,
        SCCACHE_WEBDAV_ENDPOINT_ENV,
        SCCACHE_WEBDAV_RW_MODE_ENV,
    ] {
        assert!(
            !c3_env
                .lines()
                .any(|l| l.starts_with(&format!("{forbidden}="))),
            "Container 3 (build_cache = None) must NOT set {forbidden}: {c3_env}"
        );
    }
    assert!(
        guest_wrote(&c3_out, "probe-rc")
            .trim()
            .starts_with("REFUSED:"),
        "Container 3 must get connection-refused on 127.0.0.1:{port}: {}",
        guest_wrote(&c3_out, "probe-rc")
    );
    assert!(
        !out3
            .attempt_root
            .path()
            .join("build-cache")
            .join("handoff.sock")
            .exists(),
        "Container 3 must never create a build-cache handoff socket"
    );
    assert!(
        !captured_metrics
            .lock()
            .iter()
            .any(|m| m.attempt == "build-cache-live-none"),
        "Container 3 must never spawn a build-cache proxy"
    );
    out3.attempt_root.remove("build-cache-live-none", "c3 done");

    eprintln!(
        "BUILD_CACHE_OCI_LIVE_OK: c1(puts={}, bytes_written={}, refused_writes={}) \
         c2(hits={}, misses={}, puts={}, bytes_read={}, refused_writes={}) \
         c3(unpermitted_env=unset, port_19201=refused)",
        m1.puts,
        m1.bytes_written,
        m1.refused_writes,
        m2.hits,
        m2.misses,
        m2.puts,
        m2.bytes_read,
        m2.refused_writes,
    );
}

// ---------------------------------------------------------------------------
// REAL inside-rootless-youki `rustc` + `sccache` build-cache proof
// ---------------------------------------------------------------------------

const RUST_SCCACHE_SCOPE: &str = "rust-sccache-live";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NixPathInfo {
    nar_hash: String,
    nar_size: u64,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    ca: Option<String>,
}

/// Resolve the pinned `nixpkgs` store paths for `rustc`, `gcc`, `sccache`, and
/// `cacert` directly from this repository's `flake.lock` offline (zero
/// machine-specific hardcoded paths, zero network access).
fn resolve_pinned_rust_sccache_roots() -> (String, String, String, String, String) {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonical repo root");
    let flake_lock = repo_root.join("flake.lock");
    let lock_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&flake_lock)
            .unwrap_or_else(|err| panic!("read {}: {err}", flake_lock.display())),
    )
    .expect("valid flake.lock JSON");
    let locked = &lock_json["nodes"]["nixpkgs"]["locked"];
    let rev = locked["rev"]
        .as_str()
        .expect("flake.lock nodes.nixpkgs.locked.rev")
        .to_owned();
    let nar_hash = locked["narHash"]
        .as_str()
        .expect("flake.lock nodes.nixpkgs.locked.narHash")
        .to_owned();

    let expr = format!(
        r#"let pkgs = import (builtins.fetchTarball {{ url = "https://github.com/NixOS/nixpkgs/archive/{rev}.tar.gz"; sha256 = "{nar_hash}"; }}) {{}}; in "${{pkgs.rustc.unwrapped}}\n${{pkgs.gcc}}\n${{pkgs.sccache}}\n${{pkgs.cacert}}""#
    );
    let output = Command::new("nix")
        .args(["eval", "--offline", "--raw", "--impure", "--expr", &expr])
        .output()
        .expect("nix eval runs — a host without nix cannot resolve the rustc/sccache closure");
    assert!(
        output.status.success(),
        "offline nix eval for pinned rustc/gcc/sccache/cacert failed (rev={rev}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 nix eval output");
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 store paths (rustc, gcc, sccache, cacert), got: {lines:?}"
    );
    (
        rev,
        lines[0].to_owned(),
        lines[1].to_owned(),
        lines[2].to_owned(),
        lines[3].to_owned(),
    )
}

/// Build a complete `NixEnvironmentManifest` covering `rustc`, `gcc`, `sccache`,
/// `cacert`, and static `busybox` with every transitive requisite realised in
/// `/nix/store`. Returns the manifest plus the guest `SSL_CERT_FILE` path
/// (`sccache`'s `reqwest` builder loads native certs even for plain loopback HTTP).
fn rustc_sccache_environment() -> (NixEnvironmentManifest, String) {
    let (rev, rustc_root, gcc_root, sccache_root, cacert_root) =
        resolve_pinned_rust_sccache_roots();
    let roots = [
        rustc_root.as_str(),
        gcc_root.as_str(),
        sccache_root.as_str(),
        cacert_root.as_str(),
        BUSYBOX,
    ];
    let missing_roots: Vec<&str> = roots
        .iter()
        .copied()
        .filter(|path| !Path::new(path).exists())
        .collect();
    assert!(
        missing_roots.is_empty(),
        "rustc/gcc/sccache/cacert Nix closure root(s) not realised: {missing_roots:?}. \
         Realise them with `nix build --no-link github:NixOS/nixpkgs/{rev}#rustc \
         github:NixOS/nixpkgs/{rev}#gcc github:NixOS/nixpkgs/{rev}#sccache \
         github:NixOS/nixpkgs/{rev}#cacert`."
    );

    let req_out = Command::new("nix-store")
        .args(["-q", "--requisites"])
        .args(roots)
        .output()
        .expect("nix-store -q --requisites runs");
    assert!(
        req_out.status.success(),
        "nix-store -q --requisites failed: {}",
        String::from_utf8_lossy(&req_out.stderr)
    );
    let paths: Vec<String> = String::from_utf8(req_out.stdout)
        .expect("utf8 requisites")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect();
    let absent: Vec<&String> = paths.iter().filter(|p| !Path::new(p).exists()).collect();
    assert!(
        absent.is_empty(),
        "missing realised requisite(s) in /nix/store: {absent:?}"
    );

    let info_out = Command::new("nix")
        .args(["path-info", "--json"])
        .args(&paths)
        .output()
        .expect("nix path-info --json runs");
    assert!(
        info_out.status.success(),
        "nix path-info --json failed: {}",
        String::from_utf8_lossy(&info_out.stderr)
    );
    let info: BTreeMap<String, NixPathInfo> =
        serde_json::from_slice(&info_out.stdout).expect("valid nix path-info JSON");
    let index = |name: &str| -> u32 {
        paths
            .iter()
            .position(|p| p == name)
            .unwrap_or_else(|| panic!("{name} is a reference but not in requisites"))
            .try_into()
            .expect("closure index fits u32")
    };
    let closure: Vec<ClosureEntry> = paths
        .iter()
        .map(|path| {
            let entry = info
                .get(path)
                .unwrap_or_else(|| panic!("{path} missing from nix path-info"));
            let self_idx = index(path);
            let mut references: Vec<u32> = entry.references.iter().map(|r| index(r)).collect();
            references.retain(|i| *i != self_idx);
            references.sort_unstable();
            references.dedup();
            ClosureEntry {
                store_path: StorePath::new(path).expect("valid store path"),
                nar_hash: SmolStr::new(entry.nar_hash.as_str()),
                nar_size: entry.nar_size,
                references,
                ca: entry.ca.as_deref().map(SmolStr::new),
            }
        })
        .collect();

    let manifest = NixEnvironmentManifest::new(
        "build-cache-rustc-sccache",
        PlatformRef::new("x86_64-linux", hash(11)),
        Provenance::StorePaths {
            nixpkgs_attribute: "nixpkgs#{rustc,gcc,sccache,cacert,pkgsStatic.busybox}".into(),
        },
        roots
            .iter()
            .map(|r| StorePath::new(*r).expect("valid root store path"))
            .collect(),
        closure,
        vec![
            GuestPath::new(format!("{sccache_root}/bin")).expect("sccache bin"),
            GuestPath::new(format!("{rustc_root}/bin")).expect("rustc bin"),
            GuestPath::new(format!("{gcc_root}/bin")).expect("gcc bin"),
            GuestPath::new(format!("{BUSYBOX}/bin")).expect("busybox bin"),
        ],
        IntegrityPolicy {
            verify: NarVerification::NarHashAndSignatures,
            sigs_needed: 1,
            required_signers: vec!["cache.nixos.org-1".into()],
            allow_unsigned_content_addressed: false,
            verify_contents_at_declare: false,
        },
        ArtifactPrivacy::Public,
        RetentionIntent {
            class: RetentionClass::Cache,
        },
        "nix-store --realise",
    )
    .expect("rustc/gcc/sccache environment manifest is well formed");
    let ca_bundle = format!("{cacert_root}/etc/ssl/certs/ca-bundle.crt");
    assert!(
        Path::new(&ca_bundle).is_file(),
        "missing CA bundle at {ca_bundle}"
    );
    (manifest, ca_bundle)
}

fn assert_offline_kernel_containment(out: &Path, label: &str) {
    assert!(
        guest_wrote(out, "lo-link").contains(",UP"),
        "{label}: loopback-up hook must bring lo UP"
    );
    assert!(
        guest_wrote(out, "lo-addr").contains("127.0.0.1"),
        "{label}: lo must carry 127.0.0.1"
    );
    let netdev = guest_wrote(out, "netdev");
    let interfaces: Vec<&str> = netdev
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next().map(str::trim))
        .collect();
    assert_eq!(
        interfaces,
        vec!["lo"],
        "{label}: Offline container must own ONLY lo"
    );
    let caps = guest_wrote(out, "caps");
    for cap in ["CapEff", "CapPrm", "CapAmb", "CapBnd"] {
        let val = caps
            .lines()
            .find(|r| r.starts_with(cap))
            .and_then(|r| r.split_once('\t').or_else(|| r.split_once(':')))
            .map_or_else(
                || panic!("{label}: missing {cap} in {caps}"),
                |(_, v)| v.trim().to_owned(),
            );
        assert!(
            val.chars().all(|c| c == '0'),
            "{label}: guest must stay capability-free: {cap}={val}"
        );
    }
    let seccomp = guest_wrote(out, "seccomp");
    assert!(
        seccomp.contains("Seccomp:\t2") || seccomp.contains("Seccomp: 2"),
        "{label}: seccomp fence must stay active: {seccomp}"
    );
    let guest_ns = guest_wrote(out, "netns").trim().to_owned();
    let host_ns = std::fs::read_link("/proc/self/ns/net")
        .expect("host netns")
        .display()
        .to_string();
    assert_ne!(
        guest_ns, host_ns,
        "{label}: container must run in its own netns"
    );
    assert!(
        guest_wrote(out, "egress-rc").trim().starts_with("BLOCKED:"),
        "{label}: external TCP egress must be blocked: {}",
        guest_wrote(out, "egress-rc")
    );
}

fn sccache_json_rust_count(stats: &serde_json::Value, key: &str) -> u64 {
    stats["stats"][key]["counts"]["Rust"]
        .as_u64()
        .or_else(|| stats["stats"][key].as_u64())
        .unwrap_or(0)
}

/// Real multi-module Rust compilation via `sccache rustc` across two consecutive
/// real rootless `youki` `Offline` containers (`read_write` -> `read_only`) wired
/// from Starlark `build_cache(...)`.
#[test]
#[ignore = "requires live rootless youki + rustc/sccache Nix closure"]
fn starlark_build_cache_accelerates_real_rustc_sccache_inside_youki_live() {
    delegated(
        "starlark_build_cache_accelerates_real_rustc_sccache_inside_youki_live",
        starlark_build_cache_rustc_sccache_live_body(),
    );
}

async fn starlark_build_cache_rustc_sccache_live_body() {
    let metrics_layer = MetricsCaptureLayer::default();
    let captured_metrics = Arc::clone(&metrics_layer.captured);
    let subscriber = tracing_subscriber::registry().with(metrics_layer);
    let _guard = tracing::subscriber::set_default(subscriber);

    let (env, ca_bundle) = rustc_sccache_environment();
    let port = BUILD_CACHE_GUEST_PORT;

    // Identical guest script executed in both Container 1 (read_write) and
    // Container 2 (read_only) over a clean /work and zero local disk cache.
    let compile_script = format!(
        "set -eu\nexport SSL_CERT_FILE='{ca_bundle}'\n{}",
        r#"tr '\000' '\n' < /proc/self/environ > /out/environ
ip link show lo > /out/lo-link
ip addr show lo > /out/lo-addr
cat /proc/net/dev > /out/netdev
grep '^Cap' /proc/self/status > /out/caps
grep '^Seccomp' /proc/self/status > /out/seccomp
readlink /proc/self/ns/net > /out/netns

if nc -n -w 2 1.1.1.1 80 < /dev/null > /out/egress.out 2> /out/egress.err; then
    echo "UNEXPECTED_EGRESS" > /out/egress-rc
else
    echo "BLOCKED:$?" > /out/egress-rc
fi

export HOME=/tmp/home
export XDG_CACHE_HOME=/tmp/xdg-cache
export XDG_CONFIG_HOME=/tmp/xdg-config
export TMPDIR=/tmp/rust-tmp
export SCCACHE_SERVER_UDS=/tmp/sccache.sock
export SCCACHE_ERROR_LOG=/out/sccache-server.log
export SCCACHE_CACHE_SIZE=0
export RAYON_NUM_THREADS=2
unset SCCACHE_DIR
mkdir -p "$HOME" "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" "$TMPDIR" /work/crate/src /work/build

cat > /work/crate/src/math.rs <<'RS'
pub struct Accumulator {
    state: u64,
    count: u64,
}

impl Accumulator {
    pub fn new(seed: u64) -> Self {
        Self { state: seed, count: 0 }
    }

    pub fn push(&mut self, value: u64) {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(value ^ 0x9e3779b97f4a7c15);
        self.count += 1;
    }

    pub fn finish(&self) -> (u64, u64) {
        (self.state, self.count)
    }
}

pub fn primes_up_to(limit: usize) -> Vec<usize> {
    if limit < 2 {
        return Vec::new();
    }
    let mut sieve = vec![true; limit + 1];
    sieve[0] = false;
    sieve[1] = false;
    let mut p = 2;
    while p * p <= limit {
        if sieve[p] {
            let mut m = p * p;
            while m <= limit {
                sieve[m] = false;
                m += p;
            }
        }
        p += 1;
    }
    sieve
        .into_iter()
        .enumerate()
        .filter_map(|(i, is_p)| is_p.then_some(i))
        .collect()
}
RS

cat > /work/crate/src/text.rs <<'RS'
pub fn hex_u64(v: u64) -> String {
    format!("{v:016x}")
}

pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x00000100000001b3);
    }
    hash
}
RS

cat > /work/crate/src/lib.rs <<'RS'
pub mod math;
pub mod text;

pub fn digest_summary(limit: usize) -> String {
    let primes = math::primes_up_to(limit);
    let mut acc = math::Accumulator::new(0x2026_1209);
    for &p in &primes {
        acc.push(p as u64);
    }
    let (state, count) = acc.finish();
    let tag = text::hex_u64(state);
    let chk = text::hex_u64(text::fnv1a_64(tag.as_bytes()));
    format!("primes={count} state={tag} chk={chk}")
}
RS

cat > /work/crate/src/report.rs <<'RS'
pub fn histogram_bucket(values: &[usize], bucket_size: usize) -> Vec<(usize, usize)> {
    let mut counts = std::collections::BTreeMap::new();
    for &v in values {
        *counts.entry(v / bucket_size).or_insert(0usize) += 1;
    }
    counts.into_iter().collect()
}
RS

cat > /work/crate/src/util_lib.rs <<'RS'
pub mod report;

pub fn render_report(limit: usize) -> String {
    let primes = katalib::math::primes_up_to(limit);
    let buckets = report::histogram_bucket(&primes, 256);
    let mut out = String::new();
    for (idx, (bucket, count)) in buckets.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!("b{bucket}:{count}"));
    }
    out
}
RS

cat > /work/crate/src/main.rs <<'RS'
fn main() {
    let summary = katalib::digest_summary(1024);
    let report = katautil::render_report(1024);
    println!("summary={summary}");
    println!("report={report}");
}
RS

sccache --start-server
sccache --zero-stats

sccache rustc --edition=2021 --crate-name katalib --crate-type rlib \
    -C opt-level=2 -C codegen-units=1 --emit=dep-info,metadata,link \
    /work/crate/src/lib.rs --out-dir /work/build

sccache rustc --edition=2021 --crate-name katautil --crate-type rlib \
    -C opt-level=2 -C codegen-units=1 --emit=dep-info,metadata,link \
    /work/crate/src/util_lib.rs \
    --extern katalib=/work/build/libkatalib.rlib \
    -L dependency=/work/build --out-dir /work/build

sccache rustc --edition=2021 --crate-name demo --crate-type bin \
    -C opt-level=2 -C codegen-units=1 --emit=dep-info,link \
    /work/crate/src/main.rs \
    --extern katalib=/work/build/libkatalib.rlib \
    --extern katautil=/work/build/libkatautil.rlib \
    -L dependency=/work/build --out-dir /work/build

/work/build/demo > /out/demo.out
cp /work/build/demo /out/demo
sha256sum /out/demo | awk '{print $1}' > /out/demo.sha256
sccache --show-stats > /out/sccache-stats.txt
sccache --show-stats --stats-format json > /out/sccache-stats.json
sccache --stop-server >/dev/null 2>&1 || true
"#,
    );

    let starlark_pack = format!(
        "cold_build = stage(\n\
         \x20   id = \"cold_build\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {compile_run},\n\
         \x20   timeout_ms = 120000,\n\
         \x20   build_cache = build_cache(scope = \"{RUST_SCCACHE_SCOPE}\", mode = \"read_write\", max_object_bytes = 16777216, max_write_bytes = 67108864),\n\
         )\n\
         warm_build = stage(\n\
         \x20   id = \"warm_build\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {compile_run},\n\
         \x20   timeout_ms = 120000,\n\
         \x20   depends_on = [cold_build],\n\
         \x20   build_cache = build_cache(scope = \"{RUST_SCCACHE_SCOPE}\", mode = \"read_only\"),\n\
         )\n\
         workflow(\"oci-rustc-sccache-live\", root = [cold_build])\n",
        compile_run = serde_json::to_string(&compile_script).expect("starlark string literal"),
    );

    let program =
        compile_starlark_execution_program(&starlark_pack, "oci-rustc-sccache-live.star", &[])
            .expect("rustc/sccache Starlark pack compiles cleanly");
    let host_cpus =
        u32::try_from(std::thread::available_parallelism().map_or(8, std::num::NonZeroUsize::get))
            .unwrap_or(u32::MAX);
    let rust_budgets = NodeBudgetDefaults {
        memory_bytes: 1024 * 1024 * 1024,
        // `sccache` sizes its Tokio runtime from host `available_parallelism()`,
        // so scale `pids.max` above 3x host cores for deterministic headroom on
        // high-core hosts (e.g. 128-core build boxes).
        process_count: host_cpus.saturating_mul(3).max(256),
    };
    let cold_capsule =
        assemble_stage_capsule_with_budgets(&program, "cold_build", 0x51, rust_budgets);
    let warm_capsule =
        assemble_stage_capsule_with_budgets(&program, "warm_build", 0x52, rust_budgets);

    let root = tempfile::tempdir().expect("temp worker state root");
    let _unseal = kata_worker::UnsealOnDrop::new(root.path());
    let cache_root = root.path().join("cache-store");
    let local_store = Arc::new(LocalBuildCacheStore::new(&cache_root).expect("local store"));
    let observer = Arc::new(ObservingBuildCacheStore::new(Arc::clone(&local_store)));
    let store_dyn: Arc<dyn BuildCacheStore> = observer.clone();

    let driver = OciStageDriver::new(
        route(),
        root.path().join("worker-state"),
        install_provider(root.path()),
    )
    .with_build_cache_store(store_dyn);

    // ─── Container 1: read_write cold rustc + sccache build ─────────────────
    let cold_start = Instant::now();
    let out1 = driver
        .drive(
            "rustc-sccache-cold-rw",
            &OciStageRequest {
                capsule: &cold_capsule,
                environment: &env,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &LocalStorePathProbe,
                execution_id: ulid::Ulid::new(),
                intake: None,
            },
        )
        .await
        .expect("Container 1 (cold read_write) drive completes");
    let cold_ms = cold_start.elapsed().as_millis();
    assert_eq!(
        out1.exit_code,
        Some(0),
        "Container 1 (cold rustc+sccache) must exit 0; stderr={}; sccache_log={}",
        std::fs::read_to_string(out1.attempt_root.path().join("capture/stderr"))
            .unwrap_or_default(),
        std::fs::read_to_string(out1.attempt_root.path().join("out/sccache-server.log"))
            .unwrap_or_default(),
    );

    let c1_out = out1.attempt_root.path().join("out");
    assert_offline_kernel_containment(&c1_out, "Container 1 (cold)");
    let c1_env = guest_wrote(&c1_out, "environ");
    assert!(
        c1_env
            .lines()
            .any(|l| l == format!("{SCCACHE_WEBDAV_ENDPOINT_ENV}=http://127.0.0.1:{port}/webdav")),
        "Container 1 missing {SCCACHE_WEBDAV_ENDPOINT_ENV}"
    );
    assert!(
        c1_env
            .lines()
            .any(|l| l == format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_WRITE")),
        "Container 1 missing {SCCACHE_WEBDAV_RW_MODE_ENV}=READ_WRITE"
    );
    assert!(
        !c1_env
            .lines()
            .any(|l| l.starts_with("HTTP_PROXY=") || l.starts_with("HTTPS_PROXY=")),
        "Offline build-cache container must carry zero internet proxy env vars"
    );

    let c1_demo_out = guest_wrote(&c1_out, "demo.out");
    let c1_demo_sha = guest_wrote(&c1_out, "demo.sha256").trim().to_owned();
    let c1_demo_bytes = std::fs::read(c1_out.join("demo")).expect("Container 1 compiled binary");
    assert_eq!(sha256_hex(&c1_demo_bytes), c1_demo_sha);
    assert!(
        c1_demo_out.contains("primes=172") && c1_demo_out.contains("report=b0:"),
        "unexpected Container 1 demo execution output: {c1_demo_out:?}"
    );

    let c1_stats_txt = guest_wrote(&c1_out, "sccache-stats.txt");
    let c1_stats_json: serde_json::Value =
        serde_json::from_str(&guest_wrote(&c1_out, "sccache-stats.json"))
            .expect("Container 1 sccache JSON stats");
    assert!(
        c1_stats_txt.to_ascii_lowercase().contains("webdav"),
        "Container 1 sccache must use WebDAV cache backend:\n{c1_stats_txt}"
    );
    let c1_rust_misses = sccache_json_rust_count(&c1_stats_json, "cache_misses");
    let c1_rust_hits = sccache_json_rust_count(&c1_stats_json, "cache_hits");
    assert!(
        c1_rust_misses >= 2,
        "Container 1 cold build must record >=2 Rust cache misses:\n{c1_stats_txt}"
    );
    assert_eq!(
        c1_rust_hits, 0,
        "Container 1 cold build must record 0 cache hits:\n{c1_stats_txt}"
    );

    // Independent host filesystem + observer + proxy metrics checks after Container 1.
    let store_after_c1 = walk_files(&cache_root.join("build-cache"));
    assert!(
        store_after_c1.0 > 0 && store_after_c1.1 > 0,
        "Container 1 must populate host build-cache blobs on disk: {store_after_c1:?}"
    );
    let obs_after_c1 = observer.snapshot();
    assert!(
        obs_after_c1.2 > 0,
        "Container 1 must record host backend PUTs > 0: {obs_after_c1:?}"
    );
    let m1 = captured_metrics
        .lock()
        .iter()
        .find(|m| m.attempt == "rustc-sccache-cold-rw")
        .cloned()
        .expect("captured Container 1 proxy metrics");
    assert!(m1.puts > 0, "Container 1 proxy puts must be > 0: {m1:?}");
    assert!(
        m1.bytes_written > 0,
        "Container 1 proxy bytes_written must be > 0: {m1:?}"
    );
    assert_eq!(m1.refused_writes, 0, "Container 1 refused_writes: {m1:?}");
    out1.attempt_root.remove("rustc-sccache-cold-rw", "c1 done");

    // ─── Container 2: read_only warm rustc + sccache build in fresh /work ───
    let warm_start = Instant::now();
    let out2 = driver
        .drive(
            "rustc-sccache-warm-ro",
            &OciStageRequest {
                capsule: &warm_capsule,
                environment: &env,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &LocalStorePathProbe,
                execution_id: ulid::Ulid::new(),
                intake: None,
            },
        )
        .await
        .expect("Container 2 (warm read_only) drive completes");
    let warm_ms = warm_start.elapsed().as_millis();
    assert_eq!(
        out2.exit_code,
        Some(0),
        "Container 2 (warm rustc+sccache) must exit 0; stderr={}; sccache_log={}",
        std::fs::read_to_string(out2.attempt_root.path().join("capture/stderr"))
            .unwrap_or_default(),
        std::fs::read_to_string(out2.attempt_root.path().join("out/sccache-server.log"))
            .unwrap_or_default(),
    );

    let c2_out = out2.attempt_root.path().join("out");
    assert_offline_kernel_containment(&c2_out, "Container 2 (warm)");
    let c2_env = guest_wrote(&c2_out, "environ");
    assert!(
        c2_env
            .lines()
            .any(|l| l == format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_ONLY")),
        "Container 2 missing {SCCACHE_WEBDAV_RW_MODE_ENV}=READ_ONLY"
    );

    let c2_demo_out = guest_wrote(&c2_out, "demo.out");
    let c2_demo_sha = guest_wrote(&c2_out, "demo.sha256").trim().to_owned();
    let c2_demo_bytes = std::fs::read(c2_out.join("demo")).expect("Container 2 compiled binary");
    assert_eq!(sha256_hex(&c2_demo_bytes), c2_demo_sha);
    assert_eq!(
        c2_demo_out, c1_demo_out,
        "Container 2 compiled binary execution output must match Container 1 verbatim"
    );
    let binary_sha256_equal = c2_demo_sha == c1_demo_sha;

    let c2_stats_txt = guest_wrote(&c2_out, "sccache-stats.txt");
    let c2_stats_json: serde_json::Value =
        serde_json::from_str(&guest_wrote(&c2_out, "sccache-stats.json"))
            .expect("Container 2 sccache JSON stats");
    let c2_rust_hits = sccache_json_rust_count(&c2_stats_json, "cache_hits");
    let c2_rust_misses = sccache_json_rust_count(&c2_stats_json, "cache_misses");
    assert!(
        c2_rust_hits >= 2,
        "Container 2 warm build must record >=2 Rust sccache hits:\n{c2_stats_txt}"
    );
    assert_eq!(
        c2_rust_misses, 0,
        "Container 2 warm build must record 0 Rust cache misses:\n{c2_stats_txt}"
    );

    // Independent host filesystem + observer + proxy metrics checks after Container 2.
    let store_after_c2 = walk_files(&cache_root.join("build-cache"));
    assert_eq!(
        store_after_c2, store_after_c1,
        "Container 2 (read_only) must leave host build-cache store completely untouched"
    );
    let obs_after_c2 = observer.snapshot();
    assert!(
        obs_after_c2.0 > obs_after_c1.0,
        "Container 2 must record host backend GET hits > 0: before={obs_after_c1:?} after={obs_after_c2:?}"
    );
    assert_eq!(
        obs_after_c2.2, obs_after_c1.2,
        "Container 2 (read_only) must record 0 new host backend PUTs"
    );

    let m2 = captured_metrics
        .lock()
        .iter()
        .find(|m| m.attempt == "rustc-sccache-warm-ro")
        .cloned()
        .expect("captured Container 2 proxy metrics");
    assert!(m2.hits > 0, "Container 2 proxy hits must be > 0: {m2:?}");
    assert_eq!(m2.puts, 0, "Container 2 proxy puts must be 0: {m2:?}");
    assert_eq!(
        m2.bytes_written, 0,
        "Container 2 proxy bytes_written must be 0: {m2:?}"
    );
    assert_eq!(
        m2.refused_writes, 0,
        "Container 2 (READ_ONLY sccache) must incur 0 refused_writes: {m2:?}"
    );
    assert_eq!(m2.corrupt_reads, 0, "Container 2 corrupt_reads: {m2:?}");
    out2.attempt_root.remove("rustc-sccache-warm-ro", "c2 done");

    eprintln!(
        "RUSTC_SCCACHE_OCI_LIVE_OK: cold_ms={cold_ms} warm_ms={warm_ms} \
         c1(puts={}, bytes_written={}, blobs_on_disk={}, bytes_on_disk={}, sccache_rust_misses={c1_rust_misses}) \
         c2(hits={}, misses={}, puts={}, bytes_read={}, refused_writes={}, sccache_rust_hits={c2_rust_hits}, sccache_rust_misses={c2_rust_misses}) \
         binary_sha256_equal={binary_sha256_equal} demo_sha256={c2_demo_sha}",
        m1.puts,
        m1.bytes_written,
        store_after_c1.0,
        store_after_c1.1,
        m2.hits,
        m2.misses,
        m2.puts,
        m2.bytes_read,
        m2.refused_writes,
    );
}
