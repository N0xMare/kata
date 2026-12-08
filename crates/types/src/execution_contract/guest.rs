//! Guest-side paths and the artifact mappings a capsule presents under them.

use serde::{Deserialize, Deserializer, Serialize};
use smol_str::SmolStr;

use crate::{KataError, KataResult};

use super::ArtifactId;

/// Guest directories a mapping may live under. Nothing outside these roots is
/// addressable from a capsule, so a host path has no way in.
pub(super) const GUEST_ROOTS: &[&str] = &["/work", "/nix/store", "/tmp", "/out"];

/// Absolute normalized path inside a guest. A main-host path has no type in a
/// capsule and therefore cannot be serialized accidentally.
///
/// # Refused set
///
/// [`GuestPath::new`] accepts a path if and only if ALL of the following hold:
/// it equals one of [`GUEST_ROOTS`] or begins with one of them followed by `/`;
/// every `/`-separated component after the leading `/` is non-empty and is
/// neither `.` nor `..`; it contains no NUL and no other ASCII control byte;
/// and it is at most 4096 bytes. Everything else is refused, including a
/// relative path, `/`, a path under an unlisted root (`/home/alice/x`), a root
/// prefix that is not a path boundary (`/workx`), a traversal (`/work/../x`),
/// and an embedded NUL (`"/work/a\0"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct GuestPath(SmolStr);

impl GuestPath {
    /// Maximum accepted byte length; matches Linux `PATH_MAX`, so a path this
    /// type accepts cannot be one the guest kernel would reject outright.
    const MAXIMUM_BYTES: usize = 4096;

    pub fn new(path: impl Into<SmolStr>) -> KataResult<Self> {
        let path = path.into();
        let refuse = |reason: &str| {
            Err(KataError::Validation(format!(
                "guest path {path:?} refused: {reason}"
            )))
        };
        if path.len() > Self::MAXIMUM_BYTES {
            return refuse("longer than 4096 bytes");
        }
        if path.bytes().any(|byte| byte.is_ascii_control()) {
            return refuse("contains a NUL or other ASCII control byte");
        }
        if !path.starts_with('/')
            || path == "/"
            || path
                .split('/')
                .skip(1)
                .any(|component| component.is_empty() || component == "." || component == "..")
        {
            return refuse("not an absolute, non-root, normalized path");
        }
        if !GUEST_ROOTS
            .iter()
            .any(|root| path == *root || path.starts_with(&format!("{root}/")))
        {
            return refuse("not under a guest root");
        }
        Ok(Self(path))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for GuestPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let path = SmolStr::deserialize(deserializer)?;
        Self::new(path).map_err(serde::de::Error::custom)
    }
}

/// The guest's right over a mapping's bytes.
///
/// `ReadWriteScratch` is distinct from `ReadWrite` — and not a flag on
/// `ReadWrite` — because the difference is a CONTRACT fact, not an access
/// level: it is the only spelling a `workspace = "scratch"` capsule mints at
/// `/work`, and it is what every main-side door keys on. A scratch `/work`'s
/// delta is RECORDED as evidence of what the stage did and never applied to
/// the execution's work-tree head — there is no head behind an ephemeral
/// scratch tree — while a `ReadWrite` `/work`'s delta is the workspace
/// mutation the apply sweep lands. One variant, not a boolean, so every
/// consumer answers the question by construction rather than by convention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestAccess {
    ReadOnly,
    ReadWrite,
    /// A writable `/work` bound to NO durable head — a `workspace = "scratch"`
    /// stage's canonical empty tree. Its delta is recorded on the accepted
    /// outcome (`scratch_delta_*`), never scheduled for application.
    ReadWriteScratch,
}

impl GuestAccess {
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReadWrite => "read_write",
            Self::ReadWriteScratch => "read_write_scratch",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMapping {
    pub artifact: ArtifactId,
    pub guest_path: GuestPath,
    pub access: GuestAccess,
}
