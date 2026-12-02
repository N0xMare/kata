//! The Firecracker microVM binary, EROFS builder, and minimal guest `vmlinux`
//! kernel pin — `config/firecracker-pin.toml`, parsed ONCE at compile time
//! (ADR 0006).
//!
//! Mirrors [`crate::youki_pin::YoukiPin`]: zero I/O, strict
//! `#[serde(deny_unknown_fields)]`, exact Nix `/nix/store/...` object validation
//! via [`StorePath`], and exact 64-lowercase-hex SHA-256 validation.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use serde::Deserialize;

use crate::{
    error::{KataError, KataResult},
    nix_environment::StorePath,
};

const EMBEDDED_PIN_TOML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../config/firecracker-pin.toml"
));

const SHA256_HEX_LEN: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinFile {
    firecracker: RawArtifactPin,
    mkfs_erofs: RawArtifactPin,
    kernel: RawKernelPin,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifactPin {
    realised_by: String,
    version: String,
    store_path: String,
    sha256: String,
    pinned_on: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKernelPin {
    realised_by: String,
    version: String,
    store_path: String,
    sha256: String,
    boot_args: String,
    pinned_on: String,
}

/// One validated pinned binary or artifact inside `/nix/store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedStoreArtifact {
    realised_by: String,
    version: String,
    version_tuple: (u64, u64, u64),
    store_path: String,
    store_object: StorePath,
    sha256: String,
    pinned_on: String,
}

impl PinnedStoreArtifact {
    #[must_use]
    pub fn realised_by(&self) -> &str {
        &self.realised_by
    }

    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    #[must_use]
    pub const fn version_tuple(&self) -> (u64, u64, u64) {
        self.version_tuple
    }

    #[must_use]
    pub fn store_path(&self) -> &str {
        &self.store_path
    }

    #[must_use]
    pub const fn store_object(&self) -> &StorePath {
        &self.store_object
    }

    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    #[must_use]
    pub fn pinned_on(&self) -> &str {
        &self.pinned_on
    }
}

/// Validated pinned minimal Firecracker guest `vmlinux` kernel + canonical boot args.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKernelArtifact {
    artifact: PinnedStoreArtifact,
    boot_args: String,
}

impl PinnedKernelArtifact {
    #[must_use]
    pub const fn artifact(&self) -> &PinnedStoreArtifact {
        &self.artifact
    }

    #[must_use]
    pub fn store_path(&self) -> &str {
        self.artifact.store_path()
    }

    #[must_use]
    pub fn sha256(&self) -> &str {
        self.artifact.sha256()
    }

    #[must_use]
    pub fn version(&self) -> &str {
        self.artifact.version()
    }

    #[must_use]
    pub fn boot_args(&self) -> &str {
        &self.boot_args
    }
}

/// Parsed, validated Firecracker microVM pin (`config/firecracker-pin.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerPin {
    firecracker: PinnedStoreArtifact,
    mkfs_erofs: PinnedStoreArtifact,
    kernel: PinnedKernelArtifact,
}

impl FirecrackerPin {
    /// The pin THIS BUILD embeds, parsed at most once per process.
    ///
    /// # Panics
    /// If the embedded `config/firecracker-pin.toml` fails validation (a build defect).
    #[must_use]
    pub fn embedded() -> &'static Self {
        static PIN: OnceLock<FirecrackerPin> = OnceLock::new();
        PIN.get_or_init(|| {
            Self::parse(EMBEDDED_PIN_TOML).expect("embedded config/firecracker-pin.toml must parse")
        })
    }

    /// Fallible accessor for callers that return `KataResult`.
    pub fn embedded_result() -> KataResult<Self> {
        Self::parse(EMBEDDED_PIN_TOML)
    }

    /// Parse and validate a `firecracker-pin.toml` document with zero I/O.
    pub fn parse(toml_text: &str) -> KataResult<Self> {
        let raw: PinFile = toml::from_str(toml_text)
            .map_err(|e| KataError::Validation(format!("firecracker pin TOML invalid: {e}")))?;

        let firecracker = validate_artifact("firecracker", raw.firecracker)?;
        let mkfs_erofs = validate_artifact("mkfs_erofs", raw.mkfs_erofs)?;

        let boot_args = raw.kernel.boot_args.trim().to_owned();
        if boot_args.is_empty() {
            return Err(KataError::Validation(
                "firecracker pin [kernel].boot_args must be non-empty".to_owned(),
            ));
        }
        let kernel_art = validate_artifact(
            "kernel",
            RawArtifactPin {
                realised_by: raw.kernel.realised_by,
                version: raw.kernel.version,
                store_path: raw.kernel.store_path,
                sha256: raw.kernel.sha256,
                pinned_on: raw.kernel.pinned_on,
            },
        )?;

        Ok(Self {
            firecracker,
            mkfs_erofs,
            kernel: PinnedKernelArtifact {
                artifact: kernel_art,
                boot_args,
            },
        })
    }

    #[must_use]
    pub const fn firecracker(&self) -> &PinnedStoreArtifact {
        &self.firecracker
    }

    #[must_use]
    pub const fn mkfs_erofs(&self) -> &PinnedStoreArtifact {
        &self.mkfs_erofs
    }

    #[must_use]
    pub const fn kernel(&self) -> &PinnedKernelArtifact {
        &self.kernel
    }
}

fn validate_artifact(section: &str, raw: RawArtifactPin) -> KataResult<PinnedStoreArtifact> {
    if raw.realised_by.trim().is_empty() {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].realised_by must be non-empty"
        )));
    }
    if raw.pinned_on.trim().is_empty() {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].pinned_on must be non-empty"
        )));
    }
    let version_tuple = parse_version_triple(section, &raw.version)?;
    let store_object = parse_enclosing_store_object(section, &raw.store_path)?;
    validate_sha256(section, &raw.sha256)?;

    Ok(PinnedStoreArtifact {
        realised_by: raw.realised_by,
        version: raw.version,
        version_tuple,
        store_path: raw.store_path,
        store_object,
        sha256: raw.sha256,
        pinned_on: raw.pinned_on,
    })
}

fn parse_version_triple(section: &str, version: &str) -> KataResult<(u64, u64, u64)> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].version `{version}` must have exactly three dot-separated decimal components"
        )));
    }
    let parse_num = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KataError::Validation(format!(
                "firecracker pin [{section}].version `{version}` contains non-decimal component `{s}`"
            )));
        }
        s.parse::<u64>().map_err(|e| {
            KataError::Validation(format!(
                "firecracker pin [{section}].version `{version}` component overflow: {e}"
            ))
        })
    };
    Ok((
        parse_num(parts[0])?,
        parse_num(parts[1])?,
        parse_num(parts[2])?,
    ))
}

fn parse_enclosing_store_object(section: &str, path: &str) -> KataResult<StorePath> {
    let Some(rest) = path.strip_prefix("/nix/store/") else {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].store_path `{path}` must reside strictly inside `/nix/store/<object>/...`"
        )));
    };
    let Some((object_name, inner)) = rest.split_once('/') else {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].store_path `{path}` must name a file strictly inside its store object"
        )));
    };
    if inner.is_empty()
        || inner
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].store_path `{path}` contains invalid inner path segments"
        )));
    }
    StorePath::new(format!("/nix/store/{object_name}")).map_err(|e| {
        KataError::Validation(format!(
            "firecracker pin [{section}].store_path `{path}` has invalid enclosing Nix store object: {e}"
        ))
    })
}

fn validate_sha256(section: &str, hex: &str) -> KataResult<()> {
    if hex.len() != SHA256_HEX_LEN || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(KataError::Validation(format!(
            "firecracker pin [{section}].sha256 `{hex}` must be exactly 64 lowercase hex characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_firecracker_pin_parses_cleanly() {
        let pin = FirecrackerPin::embedded();
        assert_eq!(pin.firecracker().version_tuple(), (1, 16, 1));
        assert_eq!(pin.mkfs_erofs().version_tuple(), (1, 9, 4));
        assert_eq!(pin.kernel().artifact().version_tuple(), (6, 18, 53));
        assert!(pin.firecracker().store_path().ends_with("/bin/firecracker"));
        assert!(pin.mkfs_erofs().store_path().ends_with("/bin/mkfs.erofs"));
        assert!(pin.kernel().store_path().ends_with("/vmlinux"));
        assert!(pin.kernel().boot_args().contains("rootfstype=erofs"));
        assert!(
            pin.kernel()
                .boot_args()
                .contains("init=/.kata/kata-vm-init")
        );
    }

    #[test]
    fn unknown_field_and_bad_sha256_or_store_path_are_refused() {
        let with_unknown = format!("{EMBEDDED_PIN_TOML}\n[extra]\nfoo = \"bar\"\n");
        assert!(FirecrackerPin::parse(&with_unknown).is_err());

        let bad_sha = EMBEDDED_PIN_TOML.replace(
            "09a822d04fd46236676aa4778512e0e93adf3f783ccc58652f0ea758a9dbe3f5",
            "09A822D04FD46236676AA4778512E0E93ADF3F783CCC58652F0EA758A9DBE3F5",
        );
        assert!(FirecrackerPin::parse(&bad_sha).is_err());

        let outside_store = EMBEDDED_PIN_TOML.replace(
            "/nix/store/233pg2n3jqv5q9ycq39nb9ydprf199q5-firecracker-1.16.1/bin/firecracker",
            "/usr/local/bin/firecracker",
        );
        assert!(FirecrackerPin::parse(&outside_store).is_err());
    }
}
