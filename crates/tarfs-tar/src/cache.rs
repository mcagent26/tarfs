//! Persistent local cache for encrypted immutable `.tar` layer ranges and verified metadata.
//!
//! Stored in `<cache_dir>/` outside the cloud-sync folder. Layer data remains encrypted at rest;
//! chunks are authenticated via AEAD before plaintext is returned to callers.
//!
//! Range presence is tracked durably so partial or interrupted downloads are never treated as
//! present. Offline reads can serve cached ranges while reporting uncached ranges as unavailable.
//! Active file handles coordinate with eviction to prevent discarding layers in use.

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use lru::LruCache;
use serde::{ Deserialize, Serialize };
use std::collections::{ HashMap, HashSet };
use std::fs::{ self, File };
use std::io::{ Seek, SeekFrom, Write };
use std::num::NonZeroUsize;
use std::path::{ Path, PathBuf };
use std::sync::atomic::{ AtomicBool, AtomicU64, Ordering };
use std::sync::{ Arc, Mutex };
use tarfs_crypto::MasterKey;

use crate::fsutil::{
    atomic_write, create_dir_all_private, open_data_file_for_write, set_direct_io,
};
use crate::index::{ open_index, seal_index };
use crate::types::{ LayerIndex, ViewHead };
use crate::validate::validate_id;

/// Error returned when a requested layer range is missing from local cache and the remote
/// provider is offline or unavailable.
#[derive(Debug, thiserror::Error)]
#[error("Offline: range [{offset}..{end}) of layer {layer_id} is unavailable in local cache")]
pub struct OfflineRangeUnavailable {
    pub layer_id: String,
    pub offset: u64,
    pub end: u64,
}

/// Disjoint sorted non-empty intervals `[start, end)` where `start < end`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RangeSet {
    ranges: Vec<(u64, u64)>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// Add an interval `[start, end)`. Merges overlapping or adjacent intervals.
    pub fn add_range(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut new_ranges = Vec::new();
        let mut inserted = false;
        let mut cur_start = start;
        let mut cur_end = end;

        for &(s, e) in &self.ranges {
            if cur_end < s {
                if !inserted {
                    new_ranges.push((cur_start, cur_end));
                    inserted = true;
                }
                new_ranges.push((s, e));
            } else if e < cur_start {
                new_ranges.push((s, e));
            } else {
                cur_start = cur_start.min(s);
                cur_end = cur_end.max(e);
            }
        }
        if !inserted {
            new_ranges.push((cur_start, cur_end));
        }
        self.ranges = new_ranges;
    }

    /// Check if the interval `[start, end)` is completely contained within one merged range.
    pub fn contains_range(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        for &(s, e) in &self.ranges {
            if s <= start && end <= e {
                return true;
            }
            if s > start {
                break;
            }
        }
        false
    }
}

/// On-disk presence manifest for a cached layer archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct LayerRangeManifest {
    pub layer_id: String,
    pub complete: bool,
    pub ranges: RangeSet,
}

#[derive(Default, Debug)]
struct LayerLockState {
    handles: usize,
    evicting: bool,
}

/// RAII handle lease guard protecting a cached or local backing layer while in use.
#[derive(Debug)]
pub struct LayerHandleGuard {
    tracker: Option<Arc<Mutex<HashMap<String, LayerLockState>>>>,
    layer_id: String,
    pin: Option<Box<dyn std::fmt::Debug + Send + Sync>>,
}

impl LayerHandleGuard {
    pub(crate) fn from_pin(
        layer_id: String,
        pin: Box<dyn std::fmt::Debug + Send + Sync>,
    ) -> Self {
        Self {
            tracker: None,
            layer_id,
            pin: Some(pin),
        }
    }

    pub(crate) fn attach_pin(&mut self, pin: Box<dyn std::fmt::Debug + Send + Sync>) {
        self.pin = Some(pin);
    }

    pub fn layer_id(&self) -> &str {
        &self.layer_id
    }
}

impl Drop for LayerHandleGuard {
    fn drop(&mut self) {
        if let Some(tracker) = &self.tracker {
            let mut map = tracker.lock_or_recover();
            if let Some(state) = map.get_mut(&self.layer_id) {
                state.handles = state.handles.saturating_sub(1);
                if state.handles == 0 && !state.evicting {
                    map.remove(&self.layer_id);
                }
            }
        }
    }
}

/// Default free space threshold required on the cache volume before admitting writes (100 MiB).
pub const DEFAULT_MIN_FREE_BYTES: u64 = 100 * 1024 * 1024;

/// Local persistent cache for immutable encrypted `.tar` layers and verified metadata.
/// Maximum number of open cached layer file descriptors retained in `LayerCache::cached_files`.
const CACHED_FILES_CAPACITY: usize = 64;

pub struct LayerCache {
    cache_dir: PathBuf,
    layer_states: Arc<Mutex<HashMap<String, LayerLockState>>>,
    layer_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    range_cache: Mutex<HashMap<String, LayerRangeManifest>>,
    simulated_disk_pressure: AtomicBool,
    min_free_bytes: AtomicU64,
    simulated_available_space: AtomicU64,
    remotely_durable_layers: Arc<Mutex<HashSet<String>>>,
    cached_files: Mutex<LruCache<String, Arc<File>>>,
}

struct EvictionGuard<'a> {
    layer_states: &'a Mutex<HashMap<String, LayerLockState>>,
    layer_id: &'a str,
    success: bool,
}

impl<'a> Drop for EvictionGuard<'a> {
    fn drop(&mut self) {
        let mut map = self.layer_states.lock_or_recover();
        if self.success {
            map.remove(self.layer_id);
        } else if let Some(state) = map.get_mut(self.layer_id) {
            state.evicting = false;
            if state.handles == 0 {
                map.remove(self.layer_id);
            }
        }
    }
}

impl LayerCache {
    /// Initialize or open a local cache directory.
    pub fn new(cache_dir: PathBuf) -> Result<Self> {
        let layers = cache_dir.join("layers");
        let metadata = cache_dir.join("metadata");
        create_dir_all_private(&layers)?;
        create_dir_all_private(&metadata)?;

        let durable_path = metadata.join("durable_layers.json");
        let initial_durable: HashSet<String> = if durable_path.exists() {
            fs::read(&durable_path)
                .ok()
                .and_then(|data| serde_json::from_slice(&data).ok())
                .unwrap_or_default()
        } else {
            HashSet::new()
        };

        Ok(Self {
            cache_dir,
            layer_states: Arc::new(Mutex::new(HashMap::new())),
            layer_locks: Mutex::new(HashMap::new()),
            range_cache: Mutex::new(HashMap::new()),
            simulated_disk_pressure: AtomicBool::new(false),
            min_free_bytes: AtomicU64::new(DEFAULT_MIN_FREE_BYTES),
            simulated_available_space: AtomicU64::new(u64::MAX),
            remotely_durable_layers: Arc::new(Mutex::new(initial_durable)),
            cached_files: Mutex::new(LruCache::new(NonZeroUsize::new(CACHED_FILES_CAPACITY).unwrap())),
        })
    }

    /// Return the number of open cached layer file handles currently retained.
    pub fn cached_files_len(&self) -> usize {
        self.cached_files.lock_or_recover().len()
    }

    fn get_layer_lock(&self, layer_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.layer_locks.lock_or_recover();
        locks
            .entry(layer_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn layers_dir(&self) -> PathBuf {
        self.cache_dir.join("layers")
    }

    pub fn metadata_dir(&self) -> PathBuf {
        self.cache_dir.join("metadata")
    }

    pub fn layer_tar_path(&self, layer_id: &str) -> PathBuf {
        self.layers_dir().join(format!("{layer_id}.tar"))
    }

    pub fn layer_ranges_path(&self, layer_id: &str) -> PathBuf {
        self.layers_dir().join(format!("{layer_id}.ranges"))
    }

    /// Register that a layer has been confirmed durably stored by the remote provider.
    /// Only layers with confirmed remote durability are eligible for automatic eviction.
    pub fn mark_remotely_durable(&self, layer_id: &str) -> Result<()> {
        validate_id("layer id", layer_id)?;
        let mut set = self.remotely_durable_layers.lock_or_recover();
        set.insert(layer_id.to_string());
        let durable_path = self.metadata_dir().join("durable_layers.json");
        let plain = serde_json::to_vec(&*set)?;
        atomic_write(&durable_path, &plain)?;
        Ok(())
    }

    /// Check if a layer has provider-confirmed remote durability.
    pub fn is_remotely_durable(&self, layer_id: &str) -> bool {
        self.remotely_durable_layers
            .lock_or_recover()
            .contains(layer_id)
    }

    /// List all layers with confirmed remote durability.
    pub fn list_remotely_durable_layers(&self) -> Vec<String> {
        let set = self.remotely_durable_layers.lock_or_recover();
        let mut v: Vec<String> = set.iter().cloned().collect();
        v.sort();
        v
    }

    /// Set simulated low-disk-space condition (stops read-through cache admissions).
    pub fn set_simulated_disk_pressure(&self, pressure: bool) {
        self.simulated_disk_pressure.store(pressure, Ordering::SeqCst);
    }

    /// Set simulated available disk space in bytes (or `None` to query the host filesystem via statvfs).
    pub fn set_simulated_available_space(&self, bytes: Option<u64>) {
        self.simulated_available_space
            .store(bytes.unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// Set minimum free disk space threshold (in bytes). Set to 0 to disable free space check.
    pub fn set_min_free_bytes(&self, bytes: u64) {
        self.min_free_bytes.store(bytes, Ordering::SeqCst);
    }

    /// Query available free disk space on the cache filesystem.
    pub fn available_disk_space(&self) -> Result<u64> {
        let sim = self.simulated_available_space.load(Ordering::Relaxed);
        if sim != u64::MAX {
            return Ok(sim);
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let c_path = CString::new(self.cache_dir.as_os_str().as_bytes())?;
            unsafe {
                let mut stat: libc::statvfs = std::mem::zeroed();
                if libc::statvfs(c_path.as_ptr(), &mut stat) == 0 {
                    let bavail = stat.f_bavail as u64;
                    let frsize = stat.f_frsize as u64;
                    Ok(bavail.saturating_mul(frsize))
                } else {
                    Err(std::io::Error::last_os_error().into())
                }
            }
        }
        #[cfg(not(unix))]
        {
            Ok(u64::MAX)
        }
    }

    /// Determine if new cache data can be admitted based on disk pressure settings and free space.
    pub fn can_admit(&self, needed_bytes: u64) -> bool {
        if self.simulated_disk_pressure.load(Ordering::Relaxed) {
            return false;
        }
        let threshold = self.min_free_bytes.load(Ordering::Relaxed);
        if threshold > 0 {
            match self.available_disk_space() {
                Ok(avail) => {
                    if avail < threshold.saturating_add(needed_bytes) {
                        return false;
                    }
                }
                Err(_) => {
                    // Fail closed if available space cannot be determined
                    return false;
                }
            }
        }
        true
    }

    /// Acquire a handle lease guard for `layer_id`. While held, eviction of this layer is blocked.
    pub fn acquire_handle(&self, layer_id: &str) -> Result<LayerHandleGuard> {
        validate_id("layer id", layer_id)?;
        let mut map = self.layer_states.lock_or_recover();
        let state = map.entry(layer_id.to_string()).or_default();
        if state.evicting {
            return Err(anyhow!(
                "Cannot acquire handle on layer {layer_id}: layer is currently being evicted"
            ));
        }
        state.handles += 1;
        Ok(LayerHandleGuard {
            tracker: Some(self.layer_states.clone()),
            layer_id: layer_id.to_string(),
            pin: None,
        })
    }

    /// Check if active open handles exist for `layer_id`.
    pub fn has_open_handles(&self, layer_id: &str) -> bool {
        self.layer_states
            .lock_or_recover()
            .get(layer_id)
            .map(|s| s.handles > 0)
            .unwrap_or(false)
    }

    /// Number of active open handles for `layer_id`.
    pub fn active_handle_count(&self, layer_id: &str) -> usize {
        self.layer_states
            .lock_or_recover()
            .get(layer_id)
            .map(|s| s.handles)
            .unwrap_or(0)
    }

    fn load_manifest_unlocked(&self, layer_id: &str) -> Result<LayerRangeManifest> {
        validate_id("layer id", layer_id)?;
        let path = self.layer_ranges_path(layer_id);
        if path.exists() {
            let data = fs::read(&path)
                .with_context(|| format!("Failed to read range manifest {:?}", path))?;
            let manifest: LayerRangeManifest = serde_json::from_slice(&data)
                .with_context(|| format!("Malformed range manifest {:?}", path))?;
            validate_id("manifest layer id", &manifest.layer_id)?;
            if manifest.layer_id != layer_id {
                return Err(anyhow!(
                    "Manifest inside {:?} declares layer {:?} but expected {:?}",
                    path,
                    manifest.layer_id,
                    layer_id
                ));
            }
            Ok(manifest)
        } else {
            Ok(LayerRangeManifest {
                layer_id: layer_id.to_string(),
                complete: false,
                ranges: RangeSet::new(),
            })
        }
    }

    fn get_manifest(&self, layer_id: &str) -> Result<LayerRangeManifest> {
        validate_id("layer id", layer_id)?;
        let mut guard = self.range_cache.lock_or_recover();
        if let Some(m) = guard.get(layer_id) {
            return Ok(m.clone());
        }
        let m = self.load_manifest_unlocked(layer_id)?;
        guard.insert(layer_id.to_string(), m.clone());
        Ok(m)
    }

    fn save_manifest(&self, layer_id: &str, manifest: &LayerRangeManifest) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if manifest.layer_id != layer_id {
            return Err(anyhow!(
                "Manifest layer_id {:?} does not match target layer {:?}",
                manifest.layer_id,
                layer_id
            ));
        }
        let path = self.layer_ranges_path(layer_id);
        let bytes = serde_json::to_vec_pretty(manifest)
            .context("Failed to serialize range manifest")?;
        atomic_write(&path, &bytes)?;
        let mut guard = self.range_cache.lock_or_recover();
        guard.insert(layer_id.to_string(), manifest.clone());
        Ok(())
    }

    /// Query whether a specific encrypted byte range `[offset, offset + len)` is present in cache.
    pub fn is_range_present(&self, layer_id: &str, offset: u64, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let end = match offset.checked_add(len as u64) {
            Some(e) => e,
            None => return false,
        };
        let manifest = match self.get_manifest(layer_id) {
            Ok(m) => m,
            Err(_) => return false,
        };
        manifest.complete || manifest.ranges.contains_range(offset, end)
    }

    /// Query whether a layer is marked completely cached.
    pub fn is_complete(&self, layer_id: &str) -> bool {
        self.get_manifest(layer_id)
            .map(|m| m.complete)
            .unwrap_or(false)
    }

    /// Mark a layer as completely cached.
    pub fn mark_complete(&self, layer_id: &str) -> Result<()> {
        validate_id("layer id", layer_id)?;
        let layer_lock = self.get_layer_lock(layer_id);
        let _guard = layer_lock.lock_or_recover();

        let mut manifest = self.get_manifest(layer_id)?;
        manifest.complete = true;
        self.save_manifest(layer_id, &manifest)
    }

    /// Read an encrypted range from local cache. Returns `Ok(Some(bytes))` if present,
    /// or `Ok(None)` if the range is not fully cached.
    pub fn read_range(&self, layer_id: &str, offset: u64, len: usize) -> Result<Option<Vec<u8>>> {
        validate_id("layer id", layer_id)?;
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        if !self.is_range_present(layer_id, offset, len) {
            return Ok(None);
        }
        let file = {
            let mut map = self.cached_files.lock_or_recover();
            map.get(layer_id).cloned()
        };
        let file = match file {
            Some(f) => f,
            None => {
                let path = self.layer_tar_path(layer_id);
                let opened = match File::open(&path) {
                    Ok(file) => {
                        let _ = set_direct_io(&file);
                        Arc::new(file)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e).with_context(|| format!("Failed to open cached tar {:?}", path)),
                };
                let mut map = self.cached_files.lock_or_recover();
                if let Some(existing) = map.get(layer_id) {
                    existing.clone()
                } else {
                    map.put(layer_id.to_string(), opened.clone());
                    opened
                }
            }
        };

        let mut buf = vec![0u8; len];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            if file.read_exact_at(&mut buf, offset).is_err() {
                return Ok(None);
            }
        }
        #[cfg(not(unix))]
        {
            let mut f_clone = file.try_clone()?;
            f_clone.seek(SeekFrom::Start(offset))?;
            if f_clone.read_exact(&mut buf).is_err() {
                return Ok(None);
            }
        }
        Ok(Some(buf))
    }

    /// Write an encrypted range to local cache and durably register its presence.
    /// Serialized per-layer to prevent concurrent updates from losing ranges.
    /// Returns `Ok(true)` if cached, or `Ok(false)` if skipped due to disk pressure.
    pub fn write_range(&self, layer_id: &str, offset: u64, data: &[u8]) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        if data.is_empty() {
            return Ok(true);
        }
        let needed = data.len() as u64;

        // 1. Admission check outside locks. Reclaim space from eligible durable candidates if needed.
        if !self.can_admit(needed) {
            let candidates: Vec<String> = self
                .list_cached_layers()
                .unwrap_or_default()
                .into_iter()
                .filter(|id| id != layer_id && self.is_remotely_durable(id))
                .collect();
            let _ = self.reclaim_space(needed, &candidates);
            if !self.can_admit(needed) {
                return Ok(false);
            }
        }
        let end = offset
            .checked_add(needed)
            .ok_or_else(|| anyhow!("Range offset overflow"))?;

        // 2. Lock target layer only.
        let layer_lock = self.get_layer_lock(layer_id);
        let guard = layer_lock.lock_or_recover();

        // 3. Re-check admission under lock.
        // If admission failed (e.g. concurrent write consumed space), NEVER call reclaim_space
        // while holding layer_lock! Drop guard first, reclaim without holding lock, then re-lock.
        if !self.can_admit(needed) {
            drop(guard);

            let candidates: Vec<String> = self
                .list_cached_layers()
                .unwrap_or_default()
                .into_iter()
                .filter(|id| id != layer_id && self.is_remotely_durable(id))
                .collect();
            let _ = self.reclaim_space(needed, &candidates);
            if !self.can_admit(needed) {
                return Ok(false);
            }

            let _guard = layer_lock.lock_or_recover();
            if !self.can_admit(needed) {
                return Ok(false);
            }
            return self.commit_range_write(layer_id, offset, end, data);
        }

        self.commit_range_write(layer_id, offset, end, data)
    }

    fn commit_range_write(
        &self,
        layer_id: &str,
        offset: u64,
        end: u64,
        data: &[u8],
    ) -> Result<bool> {
        let tar_path = self.layer_tar_path(layer_id);
        let mut f = open_data_file_for_write(&tar_path)
            .with_context(|| format!("Failed to open/create cached tar {:?}", tar_path))?;

        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        f.sync_data()?;
        drop(f);

        // Update range presence manifest after payload bytes are safely on disk
        let mut manifest = self.get_manifest(layer_id)?;
        manifest.ranges.add_range(offset, end);
        self.save_manifest(layer_id, &manifest)?;

        let sim = self.simulated_available_space.load(Ordering::Relaxed);
        if sim != u64::MAX {
            self.simulated_available_space
                .fetch_sub(data.len() as u64, Ordering::SeqCst);
        }

        Ok(true)
    }

    /// Evict a layer from local cache.
    ///
    /// Requires verified remote durability so unsynced or unconfirmed local snapshots are never deleted.
    /// Fails if any active file handles reference this layer.
    /// Serialized atomically with handle acquisition and writes.
    pub fn evict_layer(&self, layer_id: &str, is_remotely_durable: bool) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if !is_remotely_durable || !self.is_remotely_durable(layer_id) {
            return Err(anyhow!(
                "Cannot evict layer {layer_id}: layer is not confirmed remotely durable (lacks provider-confirmed remote durability)"
            ));
        }

        let layer_lock = self.get_layer_lock(layer_id);
        let _write_guard = layer_lock.lock_or_recover();

        {
            let mut map = self.layer_states.lock_or_recover();
            let state = map.entry(layer_id.to_string()).or_default();
            if state.handles > 0 {
                return Err(anyhow!(
                    "Cannot evict layer {layer_id}: active open file handles are referencing this layer"
                ));
            }
            state.evicting = true;
        }

        let mut eviction_guard = EvictionGuard {
            layer_states: &self.layer_states,
            layer_id,
            success: false,
        };

        // 1. Remove range manifest first and invalidate cache so readers never observe ranges whose tar data is gone.
        let ranges_path = self.layer_ranges_path(layer_id);
        if ranges_path.exists() {
            fs::remove_file(&ranges_path)
                .with_context(|| format!("Failed to remove cached ranges {:?}", ranges_path))?;
        }
        self.range_cache.lock_or_recover().remove(layer_id);

        // 2. Remove cached tar archive
        self.cached_files.lock_or_recover().pop(layer_id);
        let tar_path = self.layer_tar_path(layer_id);
        let mut freed_bytes: u64 = 0;
        if tar_path.exists() {
            freed_bytes = fs::metadata(&tar_path).map(|m| m.len()).unwrap_or(0);
            fs::remove_file(&tar_path)
                .with_context(|| format!("Failed to remove cached tar {:?}", tar_path))?;
        }

        let sim = self.simulated_available_space.load(Ordering::Relaxed);
        if sim != u64::MAX {
            self.simulated_available_space
                .fetch_add(freed_bytes, Ordering::SeqCst);
        }

        eviction_guard.success = true;
        Ok(())
    }

    /// Cache a verified layer index object into `<cache_dir>/metadata/<layer_id>.idx.enc`.
    pub fn cache_layer_index(&self, master_key: &MasterKey, index: &LayerIndex) -> Result<()> {
        validate_id("layer id", &index.layer_id)?;
        let enc = seal_index(master_key, index)?;
        let dest = self.metadata_dir().join(format!("{}.idx.enc", index.layer_id));
        atomic_write(&dest, &enc)
    }

    /// Load and authenticate a cached layer index object. Returns `None` if missing.
    /// Rejects incomplete or unauthenticated metadata.
    pub fn load_cached_index(
        &self,
        master_key: &MasterKey,
        layer_id: &str,
    ) -> Result<Option<LayerIndex>> {
        validate_id("layer id", layer_id)?;
        let path = self.metadata_dir().join(format!("{layer_id}.idx.enc"));
        if !path.exists() {
            return Ok(None);
        }
        let enc = fs::read(&path)
            .with_context(|| format!("Failed to read cached index {:?}", path))?;
        let index = open_index(master_key, layer_id, &enc)
            .with_context(|| format!("Failed to authenticate cached index {:?}", path))?;
        Ok(Some(index))
    }

    /// Cache an authenticated view head object into `<cache_dir>/metadata/<view_name>.head.enc`.
    pub fn cache_view_head(&self, master_key: &MasterKey, head: &ViewHead) -> Result<()> {
        validate_id("view name", &head.view_name)?;
        let dest = self.metadata_dir().join(format!("{}.head.enc", head.view_name));
        let plain = serde_json::to_vec(head)?;
        let subkey = master_key.head_key(&head.view_name);
        let aad = format!("tarfs.head.v1:{}", head.view_name);
        let enc = tarfs_crypto::encrypt_metadata_blob(&subkey, aad.as_bytes(), &plain)?;
        atomic_write(&dest, &enc)
    }

    /// Load and authenticate a cached view head object. Returns `None` if missing.
    pub fn load_cached_head(
        &self,
        master_key: &MasterKey,
        view_name: &str,
    ) -> Result<Option<ViewHead>> {
        validate_id("view name", view_name)?;
        let path = self.metadata_dir().join(format!("{view_name}.head.enc"));
        if !path.exists() {
            return Ok(None);
        }
        let enc = fs::read(&path)
            .with_context(|| format!("Failed to read cached view head {:?}", path))?;
        let head = ViewHead::decrypt_from_bytes(master_key, view_name, &enc)?;
        Ok(Some(head))
    }

    /// List all unique layer IDs currently present in local cache (`layers/`).
    pub fn list_cached_layers(&self) -> Result<Vec<String>> {
        let layers_dir = self.layers_dir();
        if !layers_dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&layers_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(id) = name.strip_suffix(".tar") {
                if validate_id("layer id", id).is_ok() {
                    ids.insert(id.to_string());
                }
            } else if let Some(id) = name.strip_suffix(".ranges") {
                if validate_id("layer id", id).is_ok() {
                    ids.insert(id.to_string());
                }
            }
        }
        Ok(ids.into_iter().collect())
    }

    /// Clean up unreferenced/orphaned cached layers that are not in `active_layers`.
    /// Preserves any layer that currently has active open handles or lacks provider-confirmed durability.
    /// Returns the number of layers successfully evicted.
    pub fn cleanup_stale_or_orphan_layers(
        &self,
        active_layers: &[String],
        remotely_durable: bool,
    ) -> Result<usize> {
        if !remotely_durable {
            return Ok(0);
        }
        let active_set: std::collections::HashSet<&str> =
            active_layers.iter().map(|s| s.as_str()).collect();
        let cached = self.list_cached_layers()?;
        let mut evicted_count = 0;

        for id in cached {
            if active_set.contains(id.as_str()) {
                continue;
            }
            if !self.is_remotely_durable(&id) {
                continue; // Protected: lacks provider-confirmed remote durability
            }
            if self.has_open_handles(&id) {
                continue; // Protected by active open file handle
            }
            if self.evict_layer(&id, true).is_ok() {
                evicted_count += 1;
            }
        }
        Ok(evicted_count)
    }

    /// Automatically reclaim cache space under disk pressure by evicting eligible candidate layers.
    /// Only candidates with confirmed remote durability and no open handles are eligible.
    /// Sorts candidates by least recently modified, skips layers with open handles, and evicts until
    /// `can_admit(bytes_needed)` is satisfied or all candidates are exhausted.
    /// Returns total bytes reclaimed.
    pub fn reclaim_space(
        &self,
        bytes_needed: u64,
        candidate_layers: &[String],
    ) -> Result<u64> {
        if self.can_admit(bytes_needed) {
            return Ok(0);
        }

        // Collect metadata for sorting (mtime)
        let mut scored_candidates = Vec::new();
        for id in candidate_layers {
            if !self.is_remotely_durable(id) {
                continue; // Protected: lacks provider-confirmed remote durability
            }
            if self.has_open_handles(id) {
                continue; // Open handles pin this layer
            }
            let tar_path = self.layer_tar_path(id);
            let size = if tar_path.exists() {
                fs::metadata(&tar_path).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            let mtime = tar_path
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            scored_candidates.push((mtime, size, id.clone()));
        }

        // Sort oldest modified first
        scored_candidates.sort_by_key(|(mtime, _, _)| *mtime);

        let mut reclaimed_bytes: u64 = 0;
        for (_, size, id) in scored_candidates {
            if self.evict_layer(&id, true).is_ok() {
                reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                if self.can_admit(bytes_needed) {
                    break;
                }
            }
        }
        Ok(reclaimed_bytes)
    }
}
