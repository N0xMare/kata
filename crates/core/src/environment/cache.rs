//! Bounded LRU GC-root cache for on-demand substitution-only Nix closures on
//! `kata-node` (ADR 0005 §5 & Layer 5).
//!
//! Each cached closure holds indirect GC roots strictly under
//! `<data_dir>/nix-roots/cache/<closure_key>/`. Live attempts pin their closure
//! for the lifetime of the attempt; LRU eviction reclaims ONLY unpinned
//! closures and fails closed (`nix_env_cache_pinned_capacity_exceeded`) if
//! live pinned closures leave no room for a new closure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use kata_types::error::{KataError, KataResult};
use kata_types::nix_environment::StorePath;

use super::nix::{self, NixStore, SubstitutionPolicy};

/// Refusal token when pinned live closures leave no evictable capacity for a
/// newly requested closure.
pub const NIX_ENV_CACHE_PINNED_CAPACITY_EXCEEDED: &str = "nix_env_cache_pinned_capacity_exceeded";

/// Refusal token when a single closure's estimated size exceeds the cache's
/// total byte ceiling.
pub const NIX_ENV_CACHE_CLOSURE_OVER_CEILING: &str = "nix_env_cache_closure_over_ceiling";

/// Configuration bounds for [`SubstitutionEnvCache`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubstitutionCachePolicy {
    /// Maximum number of distinct closures retained simultaneously (must be >= 1).
    pub max_closures: usize,
    /// Optional total byte ceiling across retained closures.
    pub max_bytes: Option<u64>,
}

impl Default for SubstitutionCachePolicy {
    fn default() -> Self {
        Self {
            max_closures: 16,
            max_bytes: None,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedClosure {
    root_dir: PathBuf,
    estimated_bytes: u64,
    last_used_seq: u64,
    pinned_attempts: BTreeSet<String>,
}

/// Bounded LRU cache managing on-demand substitution-only Nix closure GC roots
/// on `kata-node`.
#[derive(Debug)]
pub struct SubstitutionEnvCache {
    cache_root: PathBuf,
    policy: SubstitutionCachePolicy,
    seq: u64,
    entries: BTreeMap<String, CachedClosure>,
}

impl SubstitutionEnvCache {
    /// Create a cache rooted under `<data_dir>/nix-roots/cache`.
    pub fn new(data_dir: &Path, policy: SubstitutionCachePolicy) -> KataResult<Self> {
        if policy.max_closures == 0 {
            return Err(KataError::Config(
                "substitution env cache max_closures must be at least 1".to_owned(),
            ));
        }
        let cache_root = data_dir.join("nix-roots").join("cache");
        std::fs::create_dir_all(&cache_root)?;
        Ok(Self {
            cache_root,
            policy,
            seq: 0,
            entries: BTreeMap::new(),
        })
    }

    /// Root directory where indirect GC roots for cached closures are stored.
    #[must_use]
    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    /// Number of closures currently held in the cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache holds zero closures.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Sum of `estimated_bytes` across all currently cached closures.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.entries.values().map(|e| e.estimated_bytes).sum()
    }

    /// Whether `closure_key` is currently cached.
    #[must_use]
    pub fn contains(&self, closure_key: &str) -> bool {
        self.entries.contains_key(closure_key)
    }

    /// Ensure `closure_key` is realized (via substitution-only `nix-store`) and
    /// pinned for `attempt_id`.
    pub fn ensure_substituted_and_pin(
        &mut self,
        store: &NixStore,
        substitution: &SubstitutionPolicy,
        attempt_id: &str,
        closure_key: &str,
        roots: &[StorePath],
        estimated_bytes: u64,
    ) -> KataResult<PathBuf> {
        self.ensure_realised_and_pin_with(attempt_id, closure_key, estimated_bytes, |root_dir| {
            for (idx, path) in roots.iter().enumerate() {
                let link = root_dir.join(format!("{idx}-{}", path.base_name()));
                nix::realise_substitute_only(
                    store,
                    std::slice::from_ref(path),
                    substitution,
                    Some(&link),
                )?;
            }
            Ok(())
        })
    }

    /// Core bounded-LRU realization + pinning door with an injectable realiser
    /// (so tests prove eviction and live-pin immunity deterministically).
    pub fn ensure_realised_and_pin_with<F>(
        &mut self,
        attempt_id: &str,
        closure_key: &str,
        estimated_bytes: u64,
        realiser: F,
    ) -> KataResult<PathBuf>
    where
        F: FnOnce(&Path) -> KataResult<()>,
    {
        validate_cache_key(closure_key)?;
        if attempt_id.is_empty() {
            return Err(KataError::Validation(
                "attempt_id must be non-empty when pinning a cached closure".to_owned(),
            ));
        }

        if let Some(max_bytes) = self.policy.max_bytes
            && estimated_bytes > max_bytes
        {
            return Err(KataError::Validation(format!(
                "{NIX_ENV_CACHE_CLOSURE_OVER_CEILING}: closure `{closure_key}` requires \
                 {estimated_bytes} bytes, exceeding cache ceiling {max_bytes}"
            )));
        }

        self.seq = self.seq.saturating_add(1);
        let now_seq = self.seq;

        // Cache hit: bump LRU recency and add live-attempt pin without re-running Nix.
        if let Some(entry) = self.entries.get_mut(closure_key) {
            entry.last_used_seq = now_seq;
            entry.pinned_attempts.insert(attempt_id.to_owned());
            return Ok(entry.root_dir.clone());
        }

        // Plan LRU evictions BEFORE touching disk or realizing the new closure so
        // a pinned-capacity refusal leaves every existing live closure intact.
        let victims = self.select_eviction_victims(estimated_bytes)?;
        for victim_key in victims {
            if let Some(victim) = self.entries.remove(&victim_key) {
                remove_dir_if_present(&victim.root_dir)?;
            }
        }

        let root_dir = self.cache_root.join(closure_key);
        std::fs::create_dir_all(&root_dir)?;
        if let Err(err) = realiser(&root_dir) {
            let _ = remove_dir_if_present(&root_dir);
            return Err(err);
        }

        let mut pinned_attempts = BTreeSet::new();
        pinned_attempts.insert(attempt_id.to_owned());
        self.entries.insert(
            closure_key.to_owned(),
            CachedClosure {
                root_dir: root_dir.clone(),
                estimated_bytes,
                last_used_seq: now_seq,
                pinned_attempts,
            },
        );
        Ok(root_dir)
    }

    /// Release `attempt_id`'s live pin on `closure_key`.
    pub fn unpin_attempt(&mut self, attempt_id: &str, closure_key: &str) {
        if let Some(entry) = self.entries.get_mut(closure_key) {
            entry.pinned_attempts.remove(attempt_id);
        }
    }

    /// Select the minimal oldest-first set of UNPINNED entries whose removal
    /// creates room for a new closure of `incoming_bytes`.
    fn select_eviction_victims(&self, incoming_bytes: u64) -> KataResult<Vec<String>> {
        let mut unpinned: Vec<(&String, &CachedClosure)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.pinned_attempts.is_empty())
            .collect();
        unpinned.sort_by_key(|(_, entry)| entry.last_used_seq);

        let mut count_after = self.entries.len();
        let mut bytes_after = self.total_bytes();
        let mut victims = Vec::new();

        for (key, entry) in unpinned {
            let count_ok = count_after < self.policy.max_closures;
            let bytes_ok = self
                .policy
                .max_bytes
                .is_none_or(|cap| bytes_after.saturating_add(incoming_bytes) <= cap);
            if count_ok && bytes_ok {
                break;
            }
            victims.push(key.clone());
            count_after = count_after.saturating_sub(1);
            bytes_after = bytes_after.saturating_sub(entry.estimated_bytes);
        }

        let count_ok = count_after < self.policy.max_closures;
        let bytes_ok = self
            .policy
            .max_bytes
            .is_none_or(|cap| bytes_after.saturating_add(incoming_bytes) <= cap);
        if !count_ok || !bytes_ok {
            return Err(KataError::Validation(format!(
                "{NIX_ENV_CACHE_PINNED_CAPACITY_EXCEEDED}: cannot admit closure \
                 ({incoming_bytes} bytes) because pinned live attempts occupy \
                 {count_after}/{} slots and {bytes_after} bytes",
                self.policy.max_closures
            )));
        }
        Ok(victims)
    }
}

fn validate_cache_key(key: &str) -> KataResult<()> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(KataError::Validation(format!(
            "invalid substitution cache key {key:?}: must be 1..=128 ASCII [A-Za-z0-9_-] chars"
        )));
    }
    Ok(())
}

fn remove_dir_if_present(path: &Path) -> KataResult<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KataError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment::nix::{NixStore, SubstitutionPolicy, build_substitute_only_argv};

    #[test]
    fn substitute_only_argv_always_disables_local_builds_and_fallback() {
        let store = NixStore::Daemon;
        let path = StorePath::new("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo-env").unwrap();
        let policy = SubstitutionPolicy {
            substituters: Some(vec![
                "https://cache.nixos.org".to_owned(),
                "https://r2-cache.example.test".to_owned(),
            ]),
            trusted_public_keys: Some(vec![
                "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=".to_owned(),
            ]),
        };
        let root_link = Path::new("/var/lib/kata-node/nix-roots/cache/demo/0-demo-env");
        let argv: Vec<String> =
            build_substitute_only_argv(&store, &[path], &policy, Some(root_link))
                .unwrap()
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();

        assert_eq!(
            argv,
            vec![
                "--realise",
                "--max-jobs",
                "0",
                "--option",
                "fallback",
                "false",
                "--option",
                "builders",
                "",
                "--option",
                "substituters",
                "https://cache.nixos.org https://r2-cache.example.test",
                "--option",
                "trusted-public-keys",
                "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=",
                "--add-root",
                "/var/lib/kata-node/nix-roots/cache/demo/0-demo-env",
                "--indirect",
                "--",
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo-env",
            ]
        );

        // Empty paths and whitespace-poisoned substituters are refused before exec.
        assert!(build_substitute_only_argv(&store, &[], &policy, None).is_err());
        let bad_policy = SubstitutionPolicy {
            substituters: Some(vec!["https://bad.example/a b".to_owned()]),
            trusted_public_keys: None,
        };
        assert!(
            build_substitute_only_argv(
                &store,
                &[StorePath::new("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo-env").unwrap()],
                &bad_policy,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn lru_eviction_reclaims_unpinned_closures_and_never_evicts_live_attempt_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cache = SubstitutionEnvCache::new(
            tmp.path(),
            SubstitutionCachePolicy {
                max_closures: 2,
                max_bytes: Some(200),
            },
        )
        .unwrap();

        let dir_a = cache
            .ensure_realised_and_pin_with("att-1", "closure_a", 100, |dir| {
                std::fs::write(dir.join("marker"), b"a")?;
                Ok(())
            })
            .unwrap();
        let dir_b = cache
            .ensure_realised_and_pin_with("att-2", "closure_b", 100, |dir| {
                std::fs::write(dir.join("marker"), b"b")?;
                Ok(())
            })
            .unwrap();
        assert!(dir_a.join("marker").exists());
        assert!(dir_b.join("marker").exists());

        // Both closures are pinned by live attempts: admitting closure_c MUST refuse
        // and leave BOTH live directories intact on disk.
        let err = cache
            .ensure_realised_and_pin_with("att-3", "closure_c", 100, |_| Ok(()))
            .expect_err("pinned capacity must refuse");
        assert!(
            err.to_string()
                .contains(NIX_ENV_CACHE_PINNED_CAPACITY_EXCEEDED),
            "unexpected error: {err}"
        );
        assert!(dir_a.join("marker").exists());
        assert!(dir_b.join("marker").exists());
        assert_eq!(cache.len(), 2);

        // Unpin closure_b (newer) while keeping closure_a (older) pinned:
        // closure_b is evicted even though closure_a is older, because closure_a is LIVE!
        cache.unpin_attempt("att-2", "closure_b");
        let dir_c = cache
            .ensure_realised_and_pin_with("att-3", "closure_c", 100, |dir| {
                std::fs::write(dir.join("marker"), b"c")?;
                Ok(())
            })
            .unwrap();
        assert!(cache.contains("closure_a"));
        assert!(!cache.contains("closure_b"));
        assert!(cache.contains("closure_c"));
        assert!(dir_a.join("marker").exists());
        assert!(!dir_b.exists(), "evicted closure GC root directory removed");
        assert!(dir_c.join("marker").exists());

        // Cache hit on closure_a does NOT invoke the realiser again.
        let mut realiser_called = false;
        let hit_dir = cache
            .ensure_realised_and_pin_with("att-4", "closure_a", 100, |_| {
                realiser_called = true;
                Ok(())
            })
            .unwrap();
        assert!(!realiser_called, "cache hit must not re-run realiser");
        assert_eq!(hit_dir, dir_a);
    }

    #[test]
    fn real_nix_store_refuses_absent_path_under_substitute_only_empty_cache() {
        if crate::environment::nix::require_available().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let store = NixStore::Local(tmp.path().join("store"));
        let absent = StorePath::new("/nix/store/00000000000000000000000000000000-absent").unwrap();
        let policy = SubstitutionPolicy {
            substituters: Some(Vec::new()),
            trusted_public_keys: None,
        };
        let err =
            crate::environment::nix::realise_substitute_only(&store, &[absent], &policy, None)
                .expect_err("absent path with no substituters must fail closed under --max-jobs 0");
        assert!(
            matches!(err, crate::environment::NixError::Refused { .. }),
            "expected NixError::Refused, got: {err:?}"
        );
    }
}
