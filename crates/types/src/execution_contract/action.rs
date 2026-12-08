//! The artifact, environment and platform references a prepared action binds,
//! and the prepared action itself.

use serde::{Deserialize, Deserializer, Serialize};
use smol_str::SmolStr;

use crate::cache::{ActionManifest, hash_field};
use crate::primitives::{ContentHash, FixedBytes, ObjectId};
use crate::{KataError, KataResult};

use super::{
    ArtifactId, EXECUTION_CONTRACT_SCHEMA_VERSION, EnvironmentId, OperationContractId, PlatformId,
    PreparedActionId, current_schema_version, domain,
};

#[cfg(doc)]
use super::OperationContract;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactPrivacy {
    Public,
    Private,
}

impl ArtifactPrivacy {
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArtifactRef {
    schema_version: u32,
    id: ArtifactId,
    object_id: ObjectId,
    size_bytes: u64,
    privacy: ArtifactPrivacy,
}

impl ArtifactRef {
    #[must_use]
    pub fn new(object_id: ObjectId, size_bytes: u64, privacy: ArtifactPrivacy) -> Self {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("artifact"), &[]);
        hash_field(&mut hasher, "object", object_id.as_bytes());
        hash_field(&mut hasher, "size", &size_bytes.to_le_bytes());
        hash_field(&mut hasher, "privacy", privacy.as_tag().as_bytes());
        Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            id: ArtifactId(FixedBytes(*hasher.finalize().as_bytes())),
            object_id,
            size_bytes,
            privacy,
        }
    }

    #[must_use]
    pub const fn id(&self) -> ArtifactId {
        self.id
    }

    #[must_use]
    pub const fn object_id(&self) -> ObjectId {
        self.object_id
    }

    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    #[must_use]
    pub const fn privacy(&self) -> ArtifactPrivacy {
        self.privacy
    }
}

/// Raw mirror of [`ArtifactRef`]: deserialization recomputes the id from the
/// body and refuses a mismatch, so a serialized id can never disagree with what
/// it claims to identify.
#[derive(Deserialize)]
pub(super) struct ArtifactRefRaw {
    /// Read only to refuse a foreign version: `current_schema_version` rejects
    /// anything but this build's, so the value itself is never needed.
    #[serde(rename = "schema_version", deserialize_with = "current_schema_version")]
    _schema_version: u32,
    id: ArtifactId,
    object_id: ObjectId,
    size_bytes: u64,
    privacy: ArtifactPrivacy,
}

impl<'de> Deserialize<'de> for ArtifactRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = ArtifactRefRaw::deserialize(deserializer)?;
        let recomputed = Self::new(raw.object_id, raw.size_bytes, raw.privacy);
        if recomputed.id != raw.id {
            return Err(serde::de::Error::custom(format!(
                "artifact id {} does not match its body (recomputed {})",
                raw.id.0, recomputed.id.0
            )));
        }
        Ok(recomputed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EnvironmentRef {
    schema_version: u32,
    id: EnvironmentId,
    manifest: ArtifactId,
    closure_digest: ContentHash,
}

impl EnvironmentRef {
    #[must_use]
    pub fn new(manifest: ArtifactId, closure_digest: ContentHash) -> Self {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("environment"), &[]);
        hash_field(&mut hasher, "manifest", manifest.0.as_bytes());
        hash_field(&mut hasher, "closure", closure_digest.as_bytes());
        Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            id: EnvironmentId(FixedBytes(*hasher.finalize().as_bytes())),
            manifest,
            closure_digest,
        }
    }

    #[must_use]
    pub const fn id(&self) -> EnvironmentId {
        self.id
    }

    #[must_use]
    pub const fn manifest(&self) -> ArtifactId {
        self.manifest
    }

    #[must_use]
    pub const fn closure_digest(&self) -> ContentHash {
        self.closure_digest
    }
}

/// Raw mirror of [`EnvironmentRef`]; see [`ArtifactRefRaw`].
#[derive(Deserialize)]
struct EnvironmentRefRaw {
    /// Read only to refuse a foreign version: `current_schema_version` rejects
    /// anything but this build's, so the value itself is never needed.
    #[serde(rename = "schema_version", deserialize_with = "current_schema_version")]
    _schema_version: u32,
    id: EnvironmentId,
    manifest: ArtifactId,
    closure_digest: ContentHash,
}

impl<'de> Deserialize<'de> for EnvironmentRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = EnvironmentRefRaw::deserialize(deserializer)?;
        let recomputed = Self::new(raw.manifest, raw.closure_digest);
        if recomputed.id != raw.id {
            return Err(serde::de::Error::custom(format!(
                "environment id {} does not match its body (recomputed {})",
                raw.id.0, recomputed.id.0
            )));
        }
        Ok(recomputed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlatformRef {
    schema_version: u32,
    id: PlatformId,
    target: SmolStr,
    profile: ContentHash,
}

impl PlatformRef {
    #[must_use]
    pub fn new(target: impl Into<SmolStr>, profile: ContentHash) -> Self {
        let target = target.into();
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("platform"), &[]);
        hash_field(&mut hasher, "target", target.as_bytes());
        hash_field(&mut hasher, "profile", profile.as_bytes());
        Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            id: PlatformId(FixedBytes(*hasher.finalize().as_bytes())),
            target,
            profile,
        }
    }

    #[must_use]
    pub const fn id(&self) -> PlatformId {
        self.id
    }

    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    #[must_use]
    pub const fn profile(&self) -> ContentHash {
        self.profile
    }
}

/// Raw mirror of [`PlatformRef`]; see [`ArtifactRefRaw`]. Closed, so EVERY decode of a
/// [`PlatformRef`] refuses an undeclared key: [`PlatformRef`]'s writer has emitted
/// exactly these four keys since the type existed. Today the Nix environment manifest
/// is the only decoded type that embeds one (capsules and programs carry only its
/// [`PlatformId`]), and that manifest refuses an undeclared key at every level.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformRefRaw {
    /// Read only to refuse a foreign version: `current_schema_version` rejects
    /// anything but this build's, so the value itself is never needed.
    #[serde(rename = "schema_version", deserialize_with = "current_schema_version")]
    _schema_version: u32,
    id: PlatformId,
    target: SmolStr,
    profile: ContentHash,
}

impl<'de> Deserialize<'de> for PlatformRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = PlatformRefRaw::deserialize(deserializer)?;
        let recomputed = Self::new(raw.target, raw.profile);
        if recomputed.id != raw.id {
            return Err(serde::de::Error::custom(format!(
                "platform id {} does not match its body (recomputed {})",
                raw.id.0, recomputed.id.0
            )));
        }
        Ok(recomputed)
    }
}

/// An action identity excludes occurrence and placement so equal prepared work
/// can be recognized across logical occurrences without conflating outcomes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedAction {
    /// Private; see [`OperationContract::schema_version`].
    #[serde(deserialize_with = "current_schema_version")]
    schema_version: u32,
    pub operation: OperationContractId,
    pub manifest: ActionManifest,
    pub environment: EnvironmentId,
    pub permissions: ContentHash,
    pub platform: PlatformId,
}

impl PreparedAction {
    #[must_use]
    pub fn new(
        operation: OperationContractId,
        manifest: ActionManifest,
        environment: EnvironmentId,
        permissions: ContentHash,
        platform: PlatformId,
    ) -> Self {
        Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            operation,
            manifest,
            environment,
            permissions,
            platform,
        }
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub fn id(&self) -> PreparedActionId {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("prepared_action"), &[]);
        hash_field(&mut hasher, "operation", self.operation.0.as_bytes());
        hash_field(
            &mut hasher,
            "manifest",
            self.manifest.content_hash().as_bytes(),
        );
        hash_field(&mut hasher, "environment", self.environment.0.as_bytes());
        hash_field(&mut hasher, "permissions", self.permissions.as_bytes());
        hash_field(&mut hasher, "platform", self.platform.0.as_bytes());
        PreparedActionId(FixedBytes(*hasher.finalize().as_bytes()))
    }
}

/// Refuse an argument vector no runtime could exec.
///
/// # Failure — the refused set, stated exactly
///
/// Three things, and nothing else:
///
/// 1. an EMPTY vector. `process.args` is what a container's init execs, so an empty
///    argv is a capsule that cannot run; `kata_worker::oci_bundle::spec_for` refuses
///    one too, and refusing it HERE is what makes that arm unreachable from a
///    capsule rather than a second answer to the same question.
/// 2. an EMPTY `argv[0]`. A zero-length program name resolves to nothing, and a
///    runtime's own report of it is a `PATH` lookup failure inside the container
///    rather than a refusal naming the capsule.
/// 3. an argument containing a NUL byte. `execve` takes NUL-terminated strings, so a
///    NUL SILENTLY TRUNCATES the argument the stage receives — the one refusal here
///    that a downstream reader could not report at all, because by the time the
///    program sees its argv the missing bytes are gone.
///
/// Nothing else. In particular an argument carrying a newline, a space, a shell
/// metacharacter or a non-UTF-8-looking byte sequence is ACCEPTED: `argv` is a LIST,
/// so no element is ever re-split, and a capsule that refused a quote would refuse
/// `sh -c` scripts for a danger that only exists where a list is flattened to a
/// string.
pub(super) fn refuse_unrunnable_argv(argv: &[SmolStr]) -> KataResult<()> {
    if argv.is_empty() {
        return Err(KataError::Validation(
            "capsule argv is empty. `process.args` is what the container's init execs, so a \
             capsule with no argument vector is one nothing can run"
                .to_owned(),
        ));
    }
    match unrunnable_argv_element(argv) {
        Some(reason) => Err(KataError::Validation(reason)),
        None => Ok(()),
    }
}

/// Items 2 and 3 of [`refuse_unrunnable_argv`]'s refused set — an empty
/// `argv[0]`, or an argument carrying a NUL byte — as the reason, or `None`
/// for any other vector (an empty one included: item 1 is the caller's own
/// door).
fn unrunnable_argv_element<S: AsRef<str>>(argv: &[S]) -> Option<String> {
    if argv
        .first()
        .is_some_and(|program| program.as_ref().is_empty())
    {
        return Some(
            "capsule argv[0] is empty. A zero-length program name resolves to nothing, and a \
             runtime reports that as a PATH lookup failure inside the container rather than as a \
             refusal naming the capsule"
                .to_owned(),
        );
    }
    argv.iter()
        .position(|argument| argument.as_ref().as_bytes().contains(&0))
        .map(|index| {
            format!(
                "capsule argv[{index}] contains a NUL byte. `execve` takes NUL-terminated \
                 strings, so the argument the stage receives would be SILENTLY TRUNCATED at that \
                 byte — the one malformed argv no consumer downstream can report, because the \
                 missing bytes are gone by the time the program reads its own argv"
            )
        })
}
