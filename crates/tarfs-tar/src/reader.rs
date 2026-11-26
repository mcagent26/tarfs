//! Random-access encrypted `.tar` reader with an in-memory LRU chunk cache (`ratarmount` style).

use anyhow::{ anyhow, Context, Result };
use lru::LruCache;
use std::collections::HashMap;
use std::fs::File;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{ AtomicBool, AtomicU64, Ordering };
use std::sync::{ Arc, Mutex };
use tarfs_crypto::{
    checked_encrypted_stream_size,
    decrypt_chunk_frame,
    decrypt_range_at,
    FileId,
    MasterKey,
    CHUNK_FRAME_SIZE,
    CHUNK_PLAINTEXT_SIZE,
};

use crate::cache::{ LayerCache, LayerHandleGuard, OfflineRangeUnavailable };
use crate::fsutil::open_data_file;
use crate::types::{ EntryKind, LayerEntry };
use crate::validate::validate_id;

/// Upper bound on the speculative output pre-allocation for one `read_at`; the buffer grows only
/// as authenticated chunks arrive, so a bogus `length`/`size` cannot force a huge allocation.
const MAX_PREALLOC: usize = 16 * 1024 * 1024;

/// Maximum number of parallel threads used to decrypt chunks within a single multi-chunk read request.
const MAX_DECRYPT_THREADS: usize = 4;

/// Read-path counters for verifying that only required payload ranges are fetched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReaderStats {
    pub cache_hits: u64,
    pub cache_misses: u64,
    /// Encrypted bytes actually read from `.tar` files (excludes seek/length probes).
    pub tar_bytes_read: u64,
    /// Number of `.tar` file opens.
    pub tar_opens: u64,
}

#[derive(Debug, Default)]
struct Counters {
    hits: AtomicU64,
    misses: AtomicU64,
    bytes: AtomicU64,
    opens: AtomicU64,
}

/// `File` wrapper that counts bytes read and optionally records `(offset, len)` of every read.
#[derive(Debug)]
struct TracedFile {
    inner: File,
    counters: Arc<Counters>,
    trace: Option<Arc<Mutex<Vec<(PathBuf, u64, u64)>>>>,
    path: PathBuf,
}

impl TracedFile {
    /// Atomic positional read bypassing file pointer mutations (`pread` on Unix).
    pub fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.inner.read_exact_at(buf, offset)?;
            self.counters.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
            if let Some(t) = &self.trace {
                t.lock().unwrap().push((self.path.clone(), offset, buf.len() as u64));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            use std::io::{ Read, Seek };
            let mut f_clone = self.inner.try_clone()?;
            f_clone.seek(SeekFrom::Start(offset))?;
            f_clone.read_exact(buf)?;
            self.counters.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
            if let Some(t) = &self.trace {
                t.lock().unwrap().push((self.path.clone(), offset, buf.len() as u64));
            }
            Ok(())
        }
    }
}

pub trait LayerRangeReader: Send + Sync {
    /// Read an encrypted byte range `[offset .. offset + len]` from the remote layer archive.
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> Result<Vec<u8>>;
}

/// Maximum number of open `.tar` layer file descriptors retained in `IndexedTarReader::tar_pool`.
const TAR_POOL_CAPACITY: usize = 64;

/// RAII pin keeping an open local `.tar` file descriptor alive in `IndexedTarReader::pinned_tars`
/// until the corresponding VFS file handle closes.
#[derive(Debug)]
struct LocalTarPin {
    pinned_tars: Arc<Mutex<HashMap<String, (usize, Arc<TracedFile>)>>>,
    layer_id: String,
}

impl Drop for LocalTarPin {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pinned_tars.lock() {
            if let Some((count, _)) = map.get_mut(&self.layer_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.layer_id);
                }
            }
        }
    }
}

pub struct IndexedTarReader {
    vault_dir: PathBuf,
    master_key: MasterKey,
    chunk_cache_cap: NonZeroUsize,
    chunk_cache: Mutex<Option<LruCache<(FileId, u64), Vec<u8>>>>,
    counters: Arc<Counters>,
    trace: Option<Arc<Mutex<Vec<(PathBuf, u64, u64)>>>>,
    layer_cache: Option<Arc<LayerCache>>,
    offline: AtomicBool,
    stream_mode: AtomicBool,
    bypass_cache_for_local_tar: AtomicBool,
    range_reader: std::sync::RwLock<Option<Arc<dyn LayerRangeReader>>>,
    tar_pool: Mutex<LruCache<String, Arc<TracedFile>>>,
    pinned_tars: Arc<Mutex<HashMap<String, (usize, Arc<TracedFile>)>>>,
}

impl IndexedTarReader {
    pub fn new(vault_dir: PathBuf, master_key: MasterKey, cache_chunks: usize) -> Self {
        let cap = NonZeroUsize::new(cache_chunks.max(16)).unwrap();
        let pool_cap = NonZeroUsize::new(TAR_POOL_CAPACITY).unwrap();
        Self {
            vault_dir,
            master_key,
            chunk_cache_cap: cap,
            chunk_cache: Mutex::new(Some(LruCache::new(cap))),
            counters: Arc::new(Counters::default()),
            trace: None,
            layer_cache: None,
            offline: AtomicBool::new(false),
            stream_mode: AtomicBool::new(false),
            bypass_cache_for_local_tar: AtomicBool::new(false),
            range_reader: std::sync::RwLock::new(None),
            tar_pool: Mutex::new(LruCache::new(pool_cap)),
            pinned_tars: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Enable or disable the decrypted `chunk_cache` on demand.
    /// When disabled, any cached decrypted chunks are immediately freed.
    pub fn with_on_demand_chunk_cache(self, enabled: bool) -> Self {
        self.set_chunk_cache_enabled(enabled);
        self
    }

    /// Toggle the decrypted `chunk_cache` at runtime (e.g., enabled only for on-demand FSKit/FileProvider mounts).
    pub fn set_chunk_cache_enabled(&self, enabled: bool) {
        if let Ok(mut guard) = self.chunk_cache.lock() {
            if enabled {
                if guard.is_none() {
                    *guard = Some(LruCache::new(self.chunk_cache_cap));
                }
            } else {
                *guard = None;
            }
        }
    }

    pub fn is_chunk_cache_enabled(&self) -> bool {
        self.chunk_cache
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    /// Enable or disable zero-local-tar stream mode.
    pub fn with_stream_mode(self, stream_mode: bool) -> Self {
        self.stream_mode.store(stream_mode, Ordering::SeqCst);
        self
    }

    pub fn set_stream_mode(&self, stream_mode: bool) {
        self.stream_mode.store(stream_mode, Ordering::SeqCst);
    }

    pub fn is_stream_mode(&self) -> bool {
        self.stream_mode.load(Ordering::Relaxed)
    }

    /// Enable or disable zero-duplicate-tar caching for Mode A (local cloud sync folder).
    /// When enabled and `<vault_dir>/layers/<layer_id>.tar` exists on local disk, reads go
    /// directly to `<vault_dir>/layers/` without duplicating encrypted blocks into `LayerCache`.
    pub fn with_bypass_cache_for_local_tar(self, bypass: bool) -> Self {
        self.bypass_cache_for_local_tar.store(bypass, Ordering::SeqCst);
        self
    }

    pub fn set_bypass_cache_for_local_tar(&self, bypass: bool) {
        self.bypass_cache_for_local_tar.store(bypass, Ordering::SeqCst);
    }

    pub fn is_bypass_cache_for_local_tar(&self) -> bool {
        self.bypass_cache_for_local_tar.load(Ordering::Relaxed)
    }

    fn has_local_tar(&self, layer_id: &str) -> bool {
        self.vault_dir
            .join("layers")
            .join(format!("{layer_id}.tar"))
            .is_file()
    }

    fn is_locally_pinned(&self, layer_id: &str) -> bool {
        self.pinned_tars
            .lock()
            .map(|m| m.get(layer_id).map(|(c, _)| *c > 0).unwrap_or(false))
            .unwrap_or(false)
    }

    fn should_read_local_tar_directly(&self, layer_id: &str) -> bool {
        self.is_bypass_cache_for_local_tar()
            && (self.has_local_tar(layer_id) || self.is_locally_pinned(layer_id))
    }

    /// Attach a remote range reader for on-demand chunk fetching.
    pub fn with_range_reader(self, reader: Arc<dyn LayerRangeReader>) -> Self {
        *self.range_reader.write().unwrap() = Some(reader);
        self
    }

    pub fn set_range_reader(&self, reader: Option<Arc<dyn LayerRangeReader>>) {
        *self.range_reader.write().unwrap() = reader;
    }

    pub fn range_reader(&self) -> Option<Arc<dyn LayerRangeReader>> {
        self.range_reader.read().unwrap().clone()
    }

    /// Attach a persistent encrypted layer cache to this reader.
    pub fn with_layer_cache(mut self, layer_cache: Arc<LayerCache>) -> Self {
        self.layer_cache = Some(layer_cache);
        self
    }

    /// Set offline mode (simulating remote vault/provider unavailability).
    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
    }

    pub fn is_offline(&self) -> bool {
        self.offline.load(Ordering::Relaxed)
    }

    pub fn layer_cache(&self) -> Option<&Arc<LayerCache>> {
        self.layer_cache.as_ref()
    }

    /// Acquire an open-handle lease on the layer backing `entry`.
    /// The returned guard prevents the backing layer from being evicted while the file handle is open
    /// and, when reading directly from `<vault_dir>/layers/`, keeps the open `.tar` descriptor pinned
    /// until the handle closes even if compaction/GC unlinks the file and clears `tar_pool`.
    pub fn open_handle(&self, entry: &LayerEntry) -> Result<Option<LayerHandleGuard>> {
        validate_id("blob layer id", &entry.blob_layer_id)?;
        if self.is_stream_mode() {
            return Ok(None);
        }
        let local_pin = if self.should_read_local_tar_directly(&entry.blob_layer_id) {
            let tf = self.get_tar(&entry.blob_layer_id)?;
            let mut pinned = self.pinned_tars.lock().unwrap();
            let entry_pin = pinned
                .entry(entry.blob_layer_id.clone())
                .or_insert_with(|| (0, tf));
            entry_pin.0 += 1;
            Some(Box::new(LocalTarPin {
                pinned_tars: self.pinned_tars.clone(),
                layer_id: entry.blob_layer_id.clone(),
            }) as Box<dyn std::fmt::Debug + Send + Sync>)
        } else {
            None
        };

        if let Some(cache) = &self.layer_cache {
            let mut guard = cache.acquire_handle(&entry.blob_layer_id)?;
            if let Some(pin) = local_pin {
                guard.attach_pin(pin);
            }
            Ok(Some(guard))
        } else if let Some(pin) = local_pin {
            Ok(Some(LayerHandleGuard::from_pin(entry.blob_layer_id.clone(), pin)))
        } else {
            Ok(None)
        }
    }

    /// Return `true` if any open file handle currently holds a lease on `layer_id`
    /// (either via a pinned local `.tar` descriptor or `LayerCache`).
    pub fn has_open_handles(&self, layer_id: &str) -> bool {
        self.is_locally_pinned(layer_id)
            || self
                .layer_cache
                .as_ref()
                .map(|c| c.has_open_handles(layer_id))
                .unwrap_or(false)
    }

    /// Enable recording of every `(tar_path, absolute_offset, length)` read (test/diagnostics).
    pub fn with_read_trace(mut self) -> Self {
        self.trace = Some(Arc::new(Mutex::new(Vec::new())));
        self
    }

    /// Take (and clear) the recorded read ranges. Empty if tracing is disabled.
    pub fn take_read_trace(&self) -> Vec<(PathBuf, u64, u64)> {
        match &self.trace {
            Some(t) => std::mem::take(&mut *t.lock().unwrap()),
            None => Vec::new(),
        }
    }

    pub fn stats(&self) -> ReaderStats {
        ReaderStats {
            cache_hits: self.counters.hits.load(Ordering::Relaxed),
            cache_misses: self.counters.misses.load(Ordering::Relaxed),
            tar_bytes_read: self.counters.bytes.load(Ordering::Relaxed),
            tar_opens: self.counters.opens.load(Ordering::Relaxed),
        }
    }

    pub fn reset_stats(&self) {
        for c in [&self.counters.hits, &self.counters.misses, &self.counters.bytes, &self.counters.opens] {
            c.store(0, Ordering::Relaxed);
        }
    }

    /// Drop every cached decrypted chunk (cold-cache conditions).
    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.chunk_cache.lock() {
            if let Some(cache) = guard.as_mut() {
                cache.clear();
            }
        }
    }

    fn check_entry(entry: &LayerEntry) -> Result<()> {
        if entry.kind != EntryKind::File {
            return Err(anyhow!("Cannot read non-file entry {}", entry.path));
        }
        validate_id("blob layer id", &entry.blob_layer_id)?;
        let expected = checked_encrypted_stream_size(entry.size)?;
        if entry.tar_length != expected {
            return Err(anyhow!(
                "Entry {} has tar_length {} but size {} requires {}",
                entry.path,
                entry.tar_length,
                entry.size,
                expected
            ));
        }
        Ok(())
    }

    /// Clear all cached open `.tar` file handles.
    pub fn clear_tar_pool(&self) {
        if let Ok(mut pool) = self.tar_pool.lock() {
            pool.clear();
        }
    }

    /// Return the number of open `.tar` file handles currently cached in `tar_pool`.
    pub fn tar_pool_len(&self) -> usize {
        self.tar_pool.lock().map(|p| p.len()).unwrap_or(0)
    }

    /// Retrieve or lazily open a shared, direct-I/O configured `.tar` layer handle.
    ///
    /// File handles are cached in a bounded LRU `tar_pool` (`TAR_POOL_CAPACITY`) and accessed
    /// concurrently via stateless `pread`, eliminating repeated kernel `open()` / `fcntl(F_NOCACHE)`
    /// / `close()` syscall cycles while bounding open file descriptors.
    fn get_tar(&self, layer_id: &str) -> Result<Arc<TracedFile>> {
        if let Ok(pinned) = self.pinned_tars.lock() {
            if let Some((_, tf)) = pinned.get(layer_id) {
                return Ok(tf.clone());
            }
        }
        {
            let mut pool = self.tar_pool.lock().unwrap();
            if let Some(f) = pool.get(layer_id) {
                return Ok(f.clone());
            }
        }

        let path = self
            .vault_dir
            .join("layers")
            .join(format!("{}.tar", layer_id));
        let inner = open_data_file(&path)
            .with_context(|| format!("Failed to open tar layer {:?}", path))?;
        self.counters.opens.fetch_add(1, Ordering::Relaxed);
        let traced = Arc::new(TracedFile {
            inner,
            counters: self.counters.clone(),
            trace: self.trace.clone(),
            path,
        });

        let mut pool = self.tar_pool.lock().unwrap();
        if let Some(existing) = pool.get(layer_id) {
            return Ok(existing.clone());
        }
        pool.put(layer_id.to_string(), traced.clone());
        Ok(traced)
    }

    /// Read a plaintext byte slice `[offset .. offset + length]` from `entry` by seeking directly
    /// to the corresponding 64 KiB encrypted chunk(s) inside `layers/<blob_layer_id>.tar`.
    pub fn read_at(&self, entry: &LayerEntry, offset: u64, length: usize) -> Result<Vec<u8>> {
        Self::check_entry(entry)?;
        if offset >= entry.size || length == 0 {
            return Ok(Vec::new());
        }

        let max_avail = entry.size - offset;
        let target_len = (length as u64).min(max_avail) as usize;

        let chunk = CHUNK_PLAINTEXT_SIZE as u64;
        let start_chunk = offset / chunk;
        let end_chunk = (offset + target_len as u64 - 1) / chunk;
        let total_chunks = (end_chunk - start_chunk + 1) as usize;

        let mut cached_chunks: Vec<Option<Vec<u8>>> = Vec::with_capacity(total_chunks);
        let mut missing_indices = Vec::new();

        // 1. Probe in-memory LRU chunk cache (if enabled for on-demand mounts)
        {
            let mut cache_opt = self
                .chunk_cache
                .lock()
                .map_err(|_| anyhow!("chunk cache poisoned"))?;
            for (local_idx, chunk_idx) in (start_chunk..=end_chunk).enumerate() {
                let cache_key = (entry.file_id, chunk_idx);
                if let Some(c) = cache_opt.as_mut().and_then(|cache| cache.get(&cache_key).cloned()) {
                    self.counters.hits.fetch_add(1, Ordering::Relaxed);
                    cached_chunks.push(Some(c));
                } else {
                    self.counters.misses.fetch_add(1, Ordering::Relaxed);
                    cached_chunks.push(None);
                    missing_indices.push((local_idx, chunk_idx));
                }
            }
        }

        // 2. Read missing encrypted frames
        if !missing_indices.is_empty() {
            let direct_local = self.should_read_local_tar_directly(&entry.blob_layer_id);
            let mut tar_file: Option<Arc<TracedFile>> = None;
            let mut missing_frames: Vec<(usize, u64, Vec<u8>)> = Vec::with_capacity(missing_indices.len());

            for (local_idx, chunk_idx) in missing_indices {
                let chunk_rel_offset = chunk_idx
                    .checked_mul(CHUNK_FRAME_SIZE as u64)
                    .ok_or_else(|| anyhow!("Chunk offset overflow"))?;
                let remaining_enc = entry
                    .tar_length
                    .checked_sub(chunk_rel_offset)
                    .ok_or_else(|| anyhow!("Encrypted length underflow"))?;
                let frame_len = (remaining_enc.min(CHUNK_FRAME_SIZE as u64)) as usize;
                let abs_offset = entry
                    .tar_offset
                    .checked_add(chunk_rel_offset)
                    .ok_or_else(|| anyhow!("Absolute tar offset overflow"))?;

                let frame = if direct_local {
                    if tar_file.is_none() {
                        tar_file = Some(self.get_tar(&entry.blob_layer_id)?);
                    }
                    let f = tar_file.as_ref().unwrap();
                    let mut f_bytes = vec![0u8; frame_len];
                    f.read_exact_at(&mut f_bytes, abs_offset)?;
                    f_bytes
                } else if self.is_stream_mode() {
                    if self.is_offline() {
                        return Err(OfflineRangeUnavailable {
                            layer_id: entry.blob_layer_id.clone(),
                            offset: abs_offset,
                            end: abs_offset + frame_len as u64,
                        }.into());
                    }
                    let rr = self.range_reader().ok_or_else(|| {
                        anyhow!("Stream mode active but no remote range reader configured")
                    })?;
                    let f = rr.read_layer_range(&entry.blob_layer_id, abs_offset, frame_len)?;
                    if f.len() != frame_len {
                        return Err(anyhow!(
                            "Incomplete frame read for layer {}: expected {} bytes, got {}",
                            entry.blob_layer_id,
                            frame_len,
                            f.len()
                        ));
                    }
                    f
                } else if let Some(cache) = &self.layer_cache {
                    if cache.is_range_present(&entry.blob_layer_id, abs_offset, frame_len) {
                        cache
                            .read_range(&entry.blob_layer_id, abs_offset, frame_len)?
                            .ok_or_else(|| anyhow!("Cached range disappeared unexpectedly"))?
                    } else if self.is_offline() {
                        return Err(OfflineRangeUnavailable {
                            layer_id: entry.blob_layer_id.clone(),
                            offset: abs_offset,
                            end: abs_offset + frame_len as u64,
                        }.into());
                    } else {
                        if tar_file.is_none() {
                            tar_file = Some(self.get_tar(&entry.blob_layer_id)?);
                        }
                        let f = tar_file.as_ref().unwrap();
                        let mut f_bytes = vec![0u8; frame_len];
                        f.read_exact_at(&mut f_bytes, abs_offset)?;
                        if cache.can_admit(f_bytes.len() as u64) {
                            let _ = cache.write_range(&entry.blob_layer_id, abs_offset, &f_bytes);
                        }
                        f_bytes
                    }
                } else if self.is_offline() {
                    return Err(OfflineRangeUnavailable {
                        layer_id: entry.blob_layer_id.clone(),
                        offset: abs_offset,
                        end: abs_offset + frame_len as u64,
                    }.into());
                } else {
                    if tar_file.is_none() {
                        tar_file = Some(self.get_tar(&entry.blob_layer_id)?);
                    }
                    let f = tar_file.as_ref().unwrap();
                    let mut f_bytes = vec![0u8; frame_len];
                    f.read_exact_at(&mut f_bytes, abs_offset)?;
                    f_bytes
                };

                missing_frames.push((local_idx, chunk_idx, frame));
            }

            // 3. Decrypt frames: parallelize across up to 4 worker threads when multiple chunks are missing
            if missing_frames.len() == 1 {
                let (local_idx, chunk_idx, frame) = &missing_frames[0];
                let decrypted = decrypt_chunk_frame(
                    &self.master_key,
                    &entry.file_id,
                    *chunk_idx,
                    frame,
                )?;
                if let Ok(mut guard) = self.chunk_cache.lock() {
                    if let Some(c) = guard.as_mut() {
                        c.put((entry.file_id, *chunk_idx), decrypted.clone());
                    }
                }
                cached_chunks[*local_idx] = Some(decrypted);
            } else {
                let thread_count = missing_frames.len().min(MAX_DECRYPT_THREADS);
                let chunk_size = (missing_frames.len() + thread_count - 1) / thread_count;
                let slices: Vec<_> = missing_frames.chunks(chunk_size).collect();

                std::thread::scope(|s| {
                    let mut handles = Vec::with_capacity(slices.len());
                    for slice in slices {
                        handles.push(s.spawn(move || {
                            let mut results = Vec::with_capacity(slice.len());
                            for (local_idx, chunk_idx, frame) in slice {
                                let decrypted = decrypt_chunk_frame(
                                    &self.master_key,
                                    &entry.file_id,
                                    *chunk_idx,
                                    frame,
                                )?;
                                results.push((*local_idx, *chunk_idx, decrypted));
                            }
                            Ok::<_, anyhow::Error>(results)
                        }));
                    }

                    for h in handles {
                        let thread_results = h.join().map_err(|_| anyhow!("Decryption worker panicked"))??;
                        for (local_idx, chunk_idx, decrypted) in thread_results {
                            if let Ok(mut guard) = self.chunk_cache.lock() {
                                if let Some(c) = guard.as_mut() {
                                    c.put((entry.file_id, chunk_idx), decrypted.clone());
                                }
                            }
                            cached_chunks[local_idx] = Some(decrypted);
                        }
                    }
                    Ok::<_, anyhow::Error>(())
                })?;
            }
        }

        // 4. Assemble authenticated output slices
        let mut out = Vec::with_capacity(target_len.min(MAX_PREALLOC));
        for (local_idx, chunk_idx) in (start_chunk..=end_chunk).enumerate() {
            let plain_chunk = cached_chunks[local_idx]
                .as_ref()
                .ok_or_else(|| anyhow!("Internal error: missing decrypted chunk"))?;

            let slice_start = if chunk_idx == start_chunk {
                (offset - chunk_idx * chunk) as usize
            } else {
                0
            };
            let needed = target_len - out.len();
            let avail = plain_chunk.len().saturating_sub(slice_start);
            let take = needed.min(avail);
            out.extend_from_slice(&plain_chunk[slice_start..slice_start + take]);
        }

        if out.len() != target_len {
            return Err(anyhow!("Short read for {}: {} of {target_len} bytes", entry.path, out.len()));
        }
        Ok(out)
    }

/// Maximum file size supported for full-file in-memory read (2 GiB).
pub const MAX_FULL_FILE_READ_SIZE: u64 = 2 * 1024 * 1024 * 1024;

    /// Read the entire plaintext of a file from its `.tar` layer (used for Full-File Copy-Up on
    /// write). Bypasses the chunk cache and holds the whole file in memory.
    pub fn read_full_file(&self, entry: &LayerEntry) -> Result<Vec<u8>> {
        Self::check_entry(entry)?;
        if entry.size == 0 {
            return Ok(Vec::new());
        }
        if entry.size > Self::MAX_FULL_FILE_READ_SIZE {
            return Err(anyhow!(
                "File {} size {} exceeds maximum full-file read limit of {} bytes",
                entry.path,
                entry.size,
                Self::MAX_FULL_FILE_READ_SIZE
            ));
        }
        let size = usize::try_from(entry.size).map_err(|_| anyhow!("File too large for memory"))?;
        let direct_local = self.should_read_local_tar_directly(&entry.blob_layer_id);

        if !direct_local {
            if self.is_stream_mode() {
                if self.is_offline() {
                    return Err(OfflineRangeUnavailable {
                        layer_id: entry.blob_layer_id.clone(),
                        offset: entry.tar_offset,
                        end: entry.tar_offset + entry.tar_length,
                    }.into());
                }
                let rr = self.range_reader().ok_or_else(|| {
                    anyhow!("Stream mode active but no remote range reader configured")
                })?;
                let enc_bytes = rr.read_layer_range(
                    &entry.blob_layer_id,
                    entry.tar_offset,
                    entry.tar_length as usize,
                )?;
                let mut cursor = std::io::Cursor::new(enc_bytes);
                return decrypt_range_at(
                    &self.master_key,
                    &entry.file_id,
                    &mut cursor,
                    0,
                    entry.tar_length,
                    entry.size,
                    0,
                    size,
                );
            }

            if let Some(cache) = &self.layer_cache {
                if cache.is_range_present(&entry.blob_layer_id, entry.tar_offset, entry.tar_length as usize) {
                    let enc_bytes = cache
                        .read_range(&entry.blob_layer_id, entry.tar_offset, entry.tar_length as usize)?
                        .ok_or_else(|| anyhow!("Cached file range missing"))?;
                    let mut cursor = std::io::Cursor::new(enc_bytes);
                    return decrypt_range_at(
                        &self.master_key,
                        &entry.file_id,
                        &mut cursor,
                        0,
                        entry.tar_length,
                        entry.size,
                        0,
                        size,
                    );
                } else if self.is_offline() {
                    return Err(OfflineRangeUnavailable {
                        layer_id: entry.blob_layer_id.clone(),
                        offset: entry.tar_offset,
                        end: entry.tar_offset + entry.tar_length,
                    }.into());
                }
            } else if self.is_offline() {
                return Err(OfflineRangeUnavailable {
                    layer_id: entry.blob_layer_id.clone(),
                    offset: entry.tar_offset,
                    end: entry.tar_offset + entry.tar_length,
                }.into());
            }
        }

        let f = self.get_tar(&entry.blob_layer_id)?;
        let mut raw_enc = vec![0u8; entry.tar_length as usize];
        f.read_exact_at(&mut raw_enc, entry.tar_offset)?;

        let total_chunks = usize::try_from(
            (entry.size + CHUNK_PLAINTEXT_SIZE as u64 - 1) / (CHUNK_PLAINTEXT_SIZE as u64),
        ).unwrap_or(0);

        let plain = if total_chunks <= 1 {
            let mut cursor = std::io::Cursor::new(&raw_enc);
            decrypt_range_at(
                &self.master_key,
                &entry.file_id,
                &mut cursor,
                0,
                entry.tar_length,
                entry.size,
                0,
                size,
            )?
        } else {
            let thread_count = total_chunks.min(MAX_DECRYPT_THREADS);
            let chunk_step = (total_chunks + thread_count - 1) / thread_count;
            let mut chunk_ranges = Vec::new();
            let mut start = 0;
            while start < total_chunks {
                let end = (start + chunk_step).min(total_chunks);
                chunk_ranges.push(start..end);
                start = end;
            }

            let mut out = vec![0u8; size];
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(chunk_ranges.len());
                for range in chunk_ranges {
                    let raw_ref = &raw_enc;
                    handles.push(s.spawn(move || {
                        let mut thread_chunks = Vec::with_capacity(range.len());
                        for chunk_idx in range {
                            let frame_offset = chunk_idx * CHUNK_FRAME_SIZE;
                            let remaining = raw_ref.len().saturating_sub(frame_offset);
                            let frame_len = remaining.min(CHUNK_FRAME_SIZE);
                            let frame = &raw_ref[frame_offset..frame_offset + frame_len];
                            let decrypted = decrypt_chunk_frame(
                                &self.master_key,
                                &entry.file_id,
                                chunk_idx as u64,
                                frame,
                            )?;
                            thread_chunks.push((chunk_idx, decrypted));
                        }
                        Ok::<_, anyhow::Error>(thread_chunks)
                    }));
                }

                for h in handles {
                    let results = h.join().map_err(|_| anyhow!("Parallel full-file decryption panicked"))??;
                    for (chunk_idx, decrypted) in results {
                        let plain_offset = chunk_idx * CHUNK_PLAINTEXT_SIZE;
                        let write_len = decrypted.len().min(size.saturating_sub(plain_offset));
                        out[plain_offset..plain_offset + write_len].copy_from_slice(&decrypted[..write_len]);
                    }
                }
                Ok::<_, anyhow::Error>(())
            })?;
            out
        };

        if !direct_local {
            if let Some(cache) = &self.layer_cache {
                if cache.can_admit(raw_enc.len() as u64) {
                    let _ = cache.write_range(&entry.blob_layer_id, entry.tar_offset, &raw_enc);
                }
            }
        }

        Ok(plain)
    }
}
