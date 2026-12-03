//! Bounded node-side local NVMe content cache (ADR 0005 Layer 2).
//!
//! Execution nodes (in both Topology A and Topology B) cache verified content
//! objects on local NVMe under `<root>/<aa>/<64-hex>.sha256` to avoid repeat
//! fetches across turns and attempts.
//!
//! # Invariants enforced
//!
//! * **SHA-256 verification on write and read:** corrupted bytes are never
//!   admitted on `put` and never served on `get` (corrupted on-disk files fail
//!   with [`ContentError::DigestMismatch`] and are removed from the cache index).
//! * **Atomic writes:** blobs are written to `<root>/tmp/<addr>.<pid>.<seq>.part`,
//!   synced, and atomically renamed into their shard directory.
//! * **Live-attempt pinning:** objects pinned via [`NodeContentCache::pin_attempt`]
//!   are NEVER evicted while any live attempt holds a pin on them.
//! * **Bounded LRU eviction:** unpinned objects are evicted strictly oldest-first
//!   whenever inserting an object would push `total_bytes > max_bytes`. If even
//!   evicting every unpinned object cannot make room (because pinned live-attempt
//!   objects alone exceed the ceiling), `put` refuses with
//!   [`ContentError::BudgetExceeded`] without touching any pinned object.

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use kata_content_contract::{ContentError, verify_object_bytes};
use kata_types::cache::CasAddress;
use parking_lot::Mutex;

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Snapshot of [`NodeContentCache`] occupancy and pin state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeCacheStats {
    /// Total bytes currently held on disk across all cached objects.
    pub total_bytes: u64,
    /// Configured byte ceiling.
    pub max_bytes: u64,
    /// Total cached objects.
    pub object_count: usize,
    /// Cached objects currently pinned by at least one live attempt.
    pub pinned_object_count: usize,
    /// Total bytes held by pinned cached objects.
    pub pinned_bytes: u64,
}

#[derive(Debug)]
struct CachedEntry {
    size_bytes: u64,
    last_access_tick: u64,
    pin_count: usize,
}

#[derive(Debug)]
struct CacheIndex {
    entries: HashMap<CasAddress, CachedEntry>,
    attempt_pins: HashMap<String, HashSet<CasAddress>>,
    total_bytes: u64,
    tick: u64,
}

impl CacheIndex {
    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn pinned_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter(|e| e.pin_count > 0)
            .map(|e| e.size_bytes)
            .sum()
    }

    fn pinned_count(&self) -> usize {
        self.entries.values().filter(|e| e.pin_count > 0).count()
    }
}

/// Bounded local NVMe content cache with SHA-256 verification and live-attempt pinning.
#[derive(Debug)]
pub struct NodeContentCache {
    root_dir: PathBuf,
    max_bytes: u64,
    index: Mutex<CacheIndex>,
}

impl NodeContentCache {
    /// Open (or create) a bounded content cache at `root_dir` with ceiling `max_bytes`.
    ///
    /// Scans existing shard files, verifying their SHA-256 against their
    /// filename; any corrupt or malformed leftover file is removed.
    pub fn open(root_dir: impl AsRef<Path>, max_bytes: u64) -> Result<Self, ContentError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(root_dir.join("tmp")).map_err(|err| {
            ContentError::BackendUnavailable(format!(
                "create node cache dir {}: {err}",
                root_dir.display()
            ))
        })?;

        let mut index = CacheIndex {
            entries: HashMap::new(),
            attempt_pins: HashMap::new(),
            total_bytes: 0,
            tick: 0,
        };

        // Re-index existing verified blobs on reopen.
        let read_dir = std::fs::read_dir(&root_dir).map_err(|err| {
            ContentError::BackendUnavailable(format!(
                "scan node cache dir {}: {err}",
                root_dir.display()
            ))
        })?;
        for entry in read_dir.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str == "tmp" || name_str.len() != 2 || !entry.path().is_dir() {
                continue;
            }
            if let Ok(shard_entries) = std::fs::read_dir(entry.path()) {
                for blob in shard_entries.flatten() {
                    let blob_path = blob.path();
                    if !blob_path.is_file() {
                        continue;
                    }
                    let Some(file_name) = blob_path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let Ok(address) = CasAddress::from_str(file_name) else {
                        continue;
                    };
                    match std::fs::read(&blob_path) {
                        Ok(bytes) if verify_object_bytes(address, None, &bytes).is_ok() => {
                            let tick = index.next_tick();
                            let size_bytes = bytes.len() as u64;
                            index.total_bytes = index.total_bytes.saturating_add(size_bytes);
                            index.entries.insert(
                                address,
                                CachedEntry {
                                    size_bytes,
                                    last_access_tick: tick,
                                    pin_count: 0,
                                },
                            );
                        }
                        _ => {
                            let _ = std::fs::remove_file(&blob_path);
                        }
                    }
                }
            }
        }

        let cache = Self {
            root_dir,
            max_bytes,
            index: Mutex::new(index),
        };
        cache.evict_unpinned_to_budget()?;
        Ok(cache)
    }

    /// Disk path for `address` inside this cache (`<root>/<aa>/<64-hex>.sha256`).
    #[must_use]
    pub fn blob_path(&self, address: &CasAddress) -> PathBuf {
        let rendered = address.to_string();
        let shard = &rendered[0..2];
        self.root_dir.join(shard).join(rendered)
    }

    /// Current occupancy and pin statistics.
    #[must_use]
    pub fn stats(&self) -> NodeCacheStats {
        let guard = self.index.lock();
        NodeCacheStats {
            total_bytes: guard.total_bytes,
            max_bytes: self.max_bytes,
            object_count: guard.entries.len(),
            pinned_object_count: guard.pinned_count(),
            pinned_bytes: guard.pinned_bytes(),
        }
    }

    /// Insert verified bytes into the cache, evicting oldest unpinned entries as
    /// needed to stay within `max_bytes`.
    pub fn put(&self, expected_address: CasAddress, bytes: &[u8]) -> Result<(), ContentError> {
        let size_bytes = bytes.len() as u64;
        verify_object_bytes(expected_address, Some(size_bytes), bytes)?;

        if size_bytes > self.max_bytes {
            return Err(ContentError::BudgetExceeded {
                attempt_id: "node-cache".to_owned(),
                reason: format!(
                    "object size {size_bytes} exceeds node cache max_bytes {}",
                    self.max_bytes
                ),
            });
        }

        // Fast path: already cached — touch LRU tick and return.
        {
            let mut guard = self.index.lock();
            if guard.entries.contains_key(&expected_address) {
                let tick = guard.next_tick();
                if let Some(entry) = guard.entries.get_mut(&expected_address) {
                    entry.last_access_tick = tick;
                }
                return Ok(());
            }

            // Ensure room exists by evicting unpinned objects oldest-first
            // BEFORE writing to disk. Never evict any object with pin_count > 0.
            let pinned_bytes = guard.pinned_bytes();
            if pinned_bytes.saturating_add(size_bytes) > self.max_bytes {
                return Err(ContentError::BudgetExceeded {
                    attempt_id: "node-cache".to_owned(),
                    reason: format!(
                        "pinned live-attempt bytes ({pinned_bytes}) + new object ({size_bytes}) \
                         exceeds node cache max_bytes ({})",
                        self.max_bytes
                    ),
                });
            }

            let to_remove = self.select_evictions(&mut guard, self.max_bytes - size_bytes);
            drop(guard);
            for path in to_remove {
                let _ = std::fs::remove_file(path);
            }
        }

        // Atomic write: tmp file -> fsync -> rename into shard.
        self.write_blob_atomic(&expected_address, bytes)?;

        let mut guard = self.index.lock();
        if guard.entries.contains_key(&expected_address) {
            let tick = guard.next_tick();
            if let Some(existing) = guard.entries.get_mut(&expected_address) {
                existing.last_access_tick = tick;
            }
            return Ok(());
        }

        // Count any pre-existing attempt pins targeting this address.
        let pin_count = guard
            .attempt_pins
            .values()
            .filter(|set| set.contains(&expected_address))
            .count();
        let tick = guard.next_tick();
        guard.total_bytes = guard.total_bytes.saturating_add(size_bytes);
        guard.entries.insert(
            expected_address,
            CachedEntry {
                size_bytes,
                last_access_tick: tick,
                pin_count,
            },
        );
        Ok(())
    }

    /// Fetch an object from the cache, re-verifying SHA-256 on every read and
    /// updating its LRU access timestamp.
    pub fn get(&self, address: CasAddress) -> Result<Option<Vec<u8>>, ContentError> {
        let present = self.index.lock().entries.contains_key(&address);
        if !present {
            return Ok(None);
        }

        let path = self.blob_path(&address);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut guard = self.index.lock();
                if let Some(removed) = guard.entries.remove(&address) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.size_bytes);
                }
                return Ok(None);
            }
            Err(err) => {
                return Err(ContentError::BackendUnavailable(format!(
                    "node cache read {}: {err}",
                    path.display()
                )));
            }
        };

        if let Err(err) = verify_object_bytes(address, None, &bytes) {
            let mut guard = self.index.lock();
            if let Some(removed) = guard.entries.remove(&address) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.size_bytes);
            }
            drop(guard);
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }

        let mut guard = self.index.lock();
        let tick = guard.next_tick();
        if let Some(entry) = guard.entries.get_mut(&address) {
            entry.last_access_tick = tick;
        }
        Ok(Some(bytes))
    }

    /// Return the local NVMe blob path for `address` after streaming SHA-256
    /// verification (without loading large artifacts such as EROFS images into
    /// heap memory). Removes corrupt files and returns
    /// [`ContentError::DigestMismatch`].
    pub fn verified_blob_path(&self, address: CasAddress) -> Result<Option<PathBuf>, ContentError> {
        use sha2::{Digest as _, Sha256};
        use std::io::Read as _;

        let present = self.index.lock().entries.contains_key(&address);
        if !present {
            return Ok(None);
        }

        let path = self.blob_path(&address);
        let mut file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut guard = self.index.lock();
                if let Some(removed) = guard.entries.remove(&address) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.size_bytes);
                }
                return Ok(None);
            }
            Err(err) => {
                return Err(ContentError::BackendUnavailable(format!(
                    "node cache open {}: {err}",
                    path.display()
                )));
            }
        };

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(err) => {
                    return Err(ContentError::BackendUnavailable(format!(
                        "node cache read {}: {err}",
                        path.display()
                    )));
                }
            }
        }
        let actual = CasAddress::sha256(kata_types::primitives::ObjectId::new(
            hasher.finalize().into(),
        ));
        if actual != address {
            let mut guard = self.index.lock();
            if let Some(removed) = guard.entries.remove(&address) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.size_bytes);
            }
            drop(guard);
            let _ = std::fs::remove_file(&path);
            return Err(ContentError::DigestMismatch {
                expected: address,
                actual,
            });
        }

        let mut guard = self.index.lock();
        let tick = guard.next_tick();
        if let Some(entry) = guard.entries.get_mut(&address) {
            entry.last_access_tick = tick;
        }
        Ok(Some(path))
    }

    /// Pin `addresses` for live `attempt_id` so LRU eviction cannot remove them
    /// until [`Self::unpin_attempt`] is called.
    pub fn pin_attempt(&self, attempt_id: impl Into<String>, addresses: &[CasAddress]) {
        let attempt_id = attempt_id.into();
        let mut guard = self.index.lock();
        let new_set: HashSet<CasAddress> = addresses.iter().copied().collect();

        // Decrement any previous pins for this attempt if re-registered.
        if let Some(prev_set) = guard.attempt_pins.remove(&attempt_id) {
            for addr in prev_set {
                if let Some(entry) = guard.entries.get_mut(&addr) {
                    entry.pin_count = entry.pin_count.saturating_sub(1);
                }
            }
        }

        for &addr in &new_set {
            if let Some(entry) = guard.entries.get_mut(&addr) {
                entry.pin_count = entry.pin_count.saturating_add(1);
            }
        }
        guard.attempt_pins.insert(attempt_id, new_set);
    }

    /// Release all cache pins held by `attempt_id`.
    pub fn unpin_attempt(&self, attempt_id: &str) {
        let mut guard = self.index.lock();
        if let Some(prev_set) = guard.attempt_pins.remove(attempt_id) {
            for addr in prev_set {
                if let Some(entry) = guard.entries.get_mut(&addr) {
                    entry.pin_count = entry.pin_count.saturating_sub(1);
                }
            }
        }
    }

    /// Evict oldest unpinned entries until `total_bytes <= max_bytes`.
    pub fn evict_unpinned_to_budget(&self) -> Result<(), ContentError> {
        let to_remove = {
            let mut guard = self.index.lock();
            self.select_evictions(&mut guard, self.max_bytes)
        };
        for path in to_remove {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }

    fn select_evictions(&self, guard: &mut CacheIndex, target_max_bytes: u64) -> Vec<PathBuf> {
        if guard.total_bytes <= target_max_bytes {
            return Vec::new();
        }
        let mut candidates: Vec<(u64, CasAddress)> = guard
            .entries
            .iter()
            .filter(|(_, entry)| entry.pin_count == 0)
            .map(|(&addr, entry)| (entry.last_access_tick, addr))
            .collect();
        candidates.sort_unstable_by_key(|(tick, _)| *tick);

        let mut removed_paths = Vec::new();
        for (_, addr) in candidates {
            if guard.total_bytes <= target_max_bytes {
                break;
            }
            if let Some(entry) = guard.entries.remove(&addr) {
                guard.total_bytes = guard.total_bytes.saturating_sub(entry.size_bytes);
                removed_paths.push(self.blob_path(&addr));
            }
        }
        removed_paths
    }

    fn write_blob_atomic(&self, address: &CasAddress, bytes: &[u8]) -> Result<(), ContentError> {
        let final_path = self.blob_path(address);
        let shard_dir = final_path
            .parent()
            .expect("node cache blob path always has shard parent");
        std::fs::create_dir_all(shard_dir).map_err(|err| {
            ContentError::BackendUnavailable(format!(
                "create node cache shard {}: {err}",
                shard_dir.display()
            ))
        })?;

        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .root_dir
            .join("tmp")
            .join(format!("{address}.{}.{seq}.part", std::process::id()));
        {
            let mut file = std::fs::File::create(&tmp_path).map_err(|err| {
                ContentError::BackendUnavailable(format!(
                    "create node cache tmp {}: {err}",
                    tmp_path.display()
                ))
            })?;
            if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(ContentError::BackendUnavailable(format!(
                    "write node cache tmp {}: {err}",
                    tmp_path.display()
                )));
            }
        }
        std::fs::rename(&tmp_path, &final_path).map_err(|err| {
            let _ = std::fs::remove_file(&tmp_path);
            ContentError::BackendUnavailable(format!(
                "rename node cache blob into {}: {err}",
                final_path.display()
            ))
        })?;
        Ok(())
    }
}
