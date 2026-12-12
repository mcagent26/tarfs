//! `RemoteStorageProvider`: Interface and implementations for remote cloud-sync
//! and storage providers (Google Drive, OneDrive, S3, filesystem, and mock test providers).
//!
//! TarFS requires provider acknowledgement of durable object persistence before
//! advancing remote heads or registering remote durability for local cache eviction.

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use std::collections::{ HashMap, HashSet };
use std::io::{ Read, Seek, SeekFrom, Write };
use std::path::{ Path, PathBuf };
use std::sync::atomic::{ AtomicBool, AtomicU8, Ordering };
use std::sync::{ Arc, Mutex };
use tarfs_tar::fsutil::{
    cleanup_on_err,
    commit_temp,
    create_dir_all_private,
    create_new_data_file,
    create_new_private,
    open_data_file,
    sync_dir,
    temp_sibling,
};
use tarfs_tar::validate::{validate_id, validate_metadata_size};
use crate::types::MountRecord;

/// Default buffer size (2 MiB) for remote streaming snapshot transfers.
///
/// Sizing rationale:
/// Sized based on the Bandwidth-Delay Product (BDP) for expected long-distance latency:
///   BDP = Bandwidth * RTT
/// On typical WAN/cloud links (e.g. 50-100 ms RTT at 100-500 Mbps), the BDP ranges from
/// ~1.25 MiB to ~6 MiB. A 2 MiB buffer serves as a conservative initial bounded transfer
/// and I/O buffer to avoid unbounded heap allocations regardless of archive size.
/// Network-backed cloud adapters will benchmark and tune this buffer under measured live WAN conditions.
pub const DEFAULT_STREAM_BUFFER_SIZE: usize = 2 * 1024 * 1024; // 2 MiB

/// Minimum permissible streaming buffer size (64 KiB).
pub const MIN_STREAM_BUFFER_SIZE: usize = 64 * 1024;

/// Maximum permissible streaming buffer size (16 MiB).
pub const MAX_STREAM_BUFFER_SIZE: usize = 16 * 1024 * 1024;

/// Maximum mock payload bytes retained in memory for test inspections (4 MiB).
/// Prevents mock providers from buffering multi-gigabyte layers in RAM during tests.
pub const MAX_MOCK_PAYLOAD_RETAIN_BYTES: usize = 4 * 1024 * 1024;

/// Safely removes a file, making cleanup failures observable while treating absence as Ok.
/// Removal is attempted directly; only `ErrorKind::NotFound` is treated as success so that
/// permission and metadata errors are never hidden by an `exists()` pre-check.
pub fn safe_remove_file(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("Failed to remove file {:?}", path))),
    }
}

/// Cross-process advisory exclusive lock (`flock`) released on drop.
///
/// Serializes layer recovery/commit and head compare-and-swap between independent provider
/// instances and processes that share one filesystem root. It does NOT provide distributed
/// locking across machines that merely sync the directory via a cloud client.
#[derive(Debug)]
pub struct ProcessLock {
    _file: std::fs::File,
}

impl ProcessLock {
    pub fn acquire(locks_dir: &Path, name: &str) -> Result<Self> {
        create_dir_all_private(locks_dir)?;
        let path = locks_dir.join(format!("{name}.lock"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("Failed to open lock file {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                // SAFETY: fd is a valid open descriptor owned by `file` for the call duration.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(anyhow::Error::new(err)
                        .context(format!("Failed to lock {:?}", path)));
                }
            }
        }
        #[cfg(not(unix))]
        {
            return Err(anyhow!(
                "Cross-process locking is not supported on this platform for {:?}",
                path
            ));
        }
        #[allow(unreachable_code)]
        Ok(Self { _file: file })
    }

    pub fn try_acquire(locks_dir: &Path, name: &str) -> Result<Option<Self>> {
        create_dir_all_private(locks_dir)?;
        let path = locks_dir.join(format!("{name}.lock"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("Failed to open lock file {:?}", path))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            loop {
                // SAFETY: fd is a valid open descriptor owned by `file` for the call duration.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    return Ok(Some(Self { _file: file }));
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(anyhow::Error::new(err)
                        .context(format!("Failed to try-lock {:?}", path)));
                }
            }
        }
        #[cfg(not(unix))]
        {
            Ok(None)
        }
    }
}

/// Existence check that surfaces metadata errors instead of reporting them as "absent".
fn path_exists_strict(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::Error::new(e).context(format!("Failed to stat {:?}", path))),
    }
}

/// Remove an orphaned half of an unpublished tar/index pair (caller must hold the layer lock).
/// Returns `true` when a complete pair exists.
fn recover_incomplete_pair(final_tar: &Path, final_idx: &Path) -> Result<bool> {
    let tar = path_exists_strict(final_tar)?;
    let idx = path_exists_strict(final_idx)?;
    match (tar, idx) {
        (true, true) => Ok(true),
        (true, false) => {
            safe_remove_file(final_tar)?;
            Ok(false)
        }
        (false, true) => {
            safe_remove_file(final_idx)?;
            Ok(false)
        }
        (false, false) => Ok(false),
    }
}

/// Trait for a staged layer writer in provider storage that supports Write and Send.
/// Does not require Seek, allowing non-seekable multipart cloud streams or pipes to be used directly.
pub trait StagedLayerWriter: Write + Send {
    /// Commit the staged layer archive alongside the index bytes as one complete layer.
    fn commit(self: Box<Self>, idx_bytes: &[u8]) -> Result<()>;
    /// Abort and remove the staged temporary resources, propagating any cleanup errors.
    fn abort(self: Box<Self>) -> Result<()>;
}

/// Typed error category for remote storage provider operations.
#[derive(Debug, thiserror::Error)]
pub enum RemoteStorageError {
    #[error("Remote provider is offline or unreachable: {0}")]
    Unavailable(String),
    #[error("Storage I/O failure: {0}")]
    Storage(#[source] std::io::Error),
    #[error("Metadata corruption or authentication failure: {0}")]
    Integrity(String),
    #[error("Operation cancelled: {0}")]
    Cancelled(String),
    #[error("{0}")]
    Other(String),
}

impl RemoteStorageError {
    pub fn is_unavailable(&self) -> bool {
        matches!(self, RemoteStorageError::Unavailable(_))
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, RemoteStorageError::Cancelled(_))
    }
}

/// Determine if an error represents cooperative task/transfer cancellation.
pub fn is_operation_cancelled(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(rse) = cause.downcast_ref::<RemoteStorageError>() {
            if rse.is_cancelled() {
                return true;
            }
        }
        if let Some(se) = cause.downcast_ref::<tarfs_tar::SlabError>() {
            if matches!(se, tarfs_tar::SlabError::Cancelled(_)) {
                return true;
            }
        }
    }
    false
}

/// Cooperative cancellation and byte-level progress reporting for remote provider transfers.
#[derive(Clone, Default)]
pub struct RemoteTransferProgress {
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_progress: Option<Arc<dyn Fn(u64, Option<u64>) + Send + Sync>>,
}

impl RemoteTransferProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cancel(cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel: Some(cancel),
            on_progress: None,
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::SeqCst))
    }

    pub fn check_cancelled(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(anyhow::Error::from(RemoteStorageError::Cancelled(
                "Remote transfer cancelled by caller".to_string(),
            )));
        }
        Ok(())
    }

    pub fn report(&self, bytes_done: u64, bytes_total: Option<u64>) {
        if let Some(ref cb) = self.on_progress {
            cb(bytes_done, bytes_total);
        }
    }

    /// Return a copy that preserves the cancellation token while suppressing byte-progress callbacks.
    pub fn cancel_only(&self) -> Self {
        Self {
            cancel: self.cancel.clone(),
            on_progress: None,
        }
    }
}

/// Cooperative cancellation and monotonic phase progress (`0..=100`) for long-running VFS operations.
#[derive(Clone, Default)]
pub struct TaskProgress {
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_progress: Option<Arc<dyn Fn(u8, &str) + Send + Sync>>,
    last_percent: Arc<AtomicU8>,
}

impl TaskProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cancel(cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel: Some(cancel),
            on_progress: None,
            last_percent: Arc::new(AtomicU8::new(0)),
        }
    }

    pub fn with_callbacks(
        cancel: Option<Arc<AtomicBool>>,
        on_progress: Option<Arc<dyn Fn(u8, &str) + Send + Sync>>,
    ) -> Self {
        Self {
            cancel,
            on_progress,
            last_percent: Arc::new(AtomicU8::new(0)),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::SeqCst))
    }

    pub fn check_cancelled(&self, context: &str) -> Result<()> {
        if self.is_cancelled() {
            return Err(anyhow::Error::from(RemoteStorageError::Cancelled(format!(
                "{context} cancelled by caller"
            ))));
        }
        Ok(())
    }

    /// Report monotonic phase progress clamped to `0..=100`.
    pub fn report(&self, percent: u8, phase: &str) {
        let clamped = percent.min(100);
        let monotonic = loop {
            let prev = self.last_percent.load(Ordering::SeqCst);
            let next = prev.max(clamped);
            if self
                .last_percent
                .compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break next;
            }
        };
        if let Some(ref cb) = self.on_progress {
            cb(monotonic, phase);
        }
    }

    /// Build a `RemoteTransferProgress` that forwards cancellation and maps byte progress
    /// monotonically into `[start_pct, end_pct]`.
    pub fn transfer_progress(
        &self,
        start_pct: u8,
        end_pct: u8,
        phase: impl Into<String>,
    ) -> RemoteTransferProgress {
        let start = start_pct.min(100);
        let end = end_pct.min(100).max(start);
        let phase_label = phase.into();
        let parent = self.clone();
        let on_progress: Option<Arc<dyn Fn(u64, Option<u64>) + Send + Sync>> =
            if self.on_progress.is_some() {
                Some(Arc::new(move |done: u64, total: Option<u64>| {
                    let pct = match total {
                        Some(t) if t > 0 => {
                            let span = (end - start) as u64;
                            let frac = done.min(t).saturating_mul(span) / t;
                            start.saturating_add(frac as u8)
                        }
                        _ => start,
                    };
                    parent.report(pct, &phase_label);
                }))
            } else {
                None
            };
        RemoteTransferProgress {
            cancel: self.cancel.clone(),
            on_progress,
        }
    }
}

/// Cryptographic proof witness certifying that a candidate head is an authenticated, subsumed ancestor
/// of a retained DAG tip. Produced by `VaultManager` after verifying DAG ancestry.
/// Strictly binds view name, candidate head ID, and retained tip ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsumptionProof {
    view_name: String,
    candidate_head_id: String,
    retained_tip_id: String,
}

impl SubsumptionProof {
    pub fn new(view_name: &str, candidate_head_id: &str, retained_tip_id: &str) -> Self {
        Self {
            view_name: view_name.to_string(),
            candidate_head_id: candidate_head_id.to_string(),
            retained_tip_id: retained_tip_id.to_string(),
        }
    }

    pub fn view_name(&self) -> &str {
        &self.view_name
    }

    pub fn candidate_head_id(&self) -> &str {
        &self.candidate_head_id
    }

    pub fn retained_tip_id(&self) -> &str {
        &self.retained_tip_id
    }

    /// Enforce that the proof is strictly bound to the target view, candidate head, and retained tip.
    pub fn verify_binding(
        &self,
        view_name: &str,
        candidate_head_id: &str,
        retained_tip_id: &str,
    ) -> Result<()> {
        if self.view_name != view_name {
            return Err(anyhow!(
                "SubsumptionProof view binding mismatch: proof issued for view '{}', but trimming requested for '{}'",
                self.view_name,
                view_name
            ));
        }
        if self.candidate_head_id != candidate_head_id {
            return Err(anyhow!(
                "SubsumptionProof candidate binding mismatch: proof issued for candidate '{}', but trimming requested for '{}'",
                self.candidate_head_id,
                candidate_head_id
            ));
        }
        if self.retained_tip_id != retained_tip_id {
            return Err(anyhow!(
                "SubsumptionProof retained tip binding mismatch: proof issued with tip '{}', but trimming requested with tip '{}'",
                self.retained_tip_id,
                retained_tip_id
            ));
        }
        Ok(())
    }
}

/// Trait for remote cloud-sync / storage providers.
///
/// Implementations upload immutable `.tar` layers and indices, publish and retrieve
/// encrypted view heads, acknowledge whether objects have been durably persisted,
/// and support range reads of individual encrypted frames for zero-local-tar stream mode.
pub trait RemoteStorageProvider: Send + Sync + tarfs_tar::LayerRangeReader {
    /// Human-readable identifier for this provider (e.g. "filesystem", "google-drive", "onedrive", "mock").
    fn provider_name(&self) -> &str;

    /// Stage a new layer tar archive directly into provider storage without materializing a local `.tar`.
    fn stage_layer_writer(&self, layer_id: &str) -> Result<Box<dyn StagedLayerWriter>>;

    /// Upload an immutable `.tar` archive and its `.idx.enc` index from a streaming reader
    /// using bounded chunk buffers (avoiding full-file in-memory buffering).
    /// Returns `Ok(())` ONLY after the remote provider acknowledges durable receipt.
    fn upload_layer_stream(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
    ) -> Result<()>;

    /// Progress- and cancellation-aware variant of `upload_layer_stream`.
    fn upload_layer_stream_with_progress(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<()> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        self.upload_layer_stream(layer_id, tar_reader, tar_len, idx_bytes)?;
        if let Some(p) = progress {
            p.report(tar_len, Some(tar_len));
        }
        Ok(())
    }

    /// Convenience upload helper that reads from file paths without whole-file buffering.
    fn upload_layer_file(
        &self,
        layer_id: &str,
        tar_path: &Path,
        idx_path: &Path,
    ) -> Result<()> {
        self.upload_layer_file_with_progress(layer_id, tar_path, idx_path, None)
    }

    /// Progress- and cancellation-aware variant of `upload_layer_file`.
    fn upload_layer_file_with_progress(
        &self,
        layer_id: &str,
        tar_path: &Path,
        idx_path: &Path,
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let mut file = open_data_file(tar_path)
            .with_context(|| format!("Failed to open layer archive {:?}", tar_path))?;
        let tar_len = file.metadata()?.len();
        let idx_bytes = std::fs::read(idx_path)
            .with_context(|| format!("Failed to read layer index {:?}", idx_path))?;
        self.upload_layer_stream_with_progress(layer_id, &mut file, tar_len, &idx_bytes, progress)
    }

    /// Upload an immutable `.tar` archive and its `.idx.enc` index from memory buffers.
    fn upload_layer(
        &self,
        layer_id: &str,
        tar_bytes: &[u8],
        idx_bytes: &[u8],
    ) -> Result<()> {
        self.upload_layer_with_progress(layer_id, tar_bytes, idx_bytes, None)
    }

    /// Progress- and cancellation-aware variant of `upload_layer`.
    fn upload_layer_with_progress(
        &self,
        layer_id: &str,
        tar_bytes: &[u8],
        idx_bytes: &[u8],
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<()> {
        let mut cursor = std::io::Cursor::new(tar_bytes);
        self.upload_layer_stream_with_progress(
            layer_id,
            &mut cursor,
            tar_bytes.len() as u64,
            idx_bytes,
            progress,
        )
    }

    /// Query the provider to verify if an immutable layer is confirmed durably stored.
    fn verify_remote_durability(&self, layer_id: &str) -> Result<bool>;

    /// Whether `verify_remote_durability` reflects a recoverable REMOTE copy (cloud/object store
    /// acknowledgement). Adapters that only confirm local persistence (e.g. a directory that a
    /// cloud-sync client may not have uploaded yet) must return `false`, which keeps layers
    /// ineligible for cache eviction.
    fn confirms_cloud_durability(&self) -> bool {
        true
    }

    /// Whether this provider supports zero-local-tar stream mode (streaming range reads and staged writes).
    /// If false, enabling `--stream-mode` is rejected.
    fn supports_stream_mode(&self) -> bool {
        true
    }

    /// Fetch a published view head from the remote provider.
    /// Returns `Ok(Some(bytes))` if found, or `Ok(None)` if absent.
    fn get_view_head(&self, view_name: &str) -> Result<Option<Vec<u8>>>;

    /// List all published view names known to the remote provider.
    fn list_remote_views(&self) -> Result<Vec<String>>;

    /// Fetch an immutable layer's `.tar` stream from the remote provider into a writer.
    /// Returns `Ok(true)` if found and streamed, or `Ok(false)` if absent.
    fn get_layer_tar_stream(&self, layer_id: &str, writer: &mut dyn Write) -> Result<bool>;

    /// Progress- and cancellation-aware variant of `get_layer_tar_stream`.
    fn get_layer_tar_stream_with_progress(
        &self,
        layer_id: &str,
        writer: &mut dyn Write,
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<bool> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let found = self.get_layer_tar_stream(layer_id, writer)?;
        if found {
            if let Some(p) = progress {
                p.report(1, Some(1));
            }
        }
        Ok(found)
    }

    /// Fetch an immutable layer's `.idx.enc` bytes from the remote provider.
    fn get_layer_idx(&self, layer_id: &str) -> Result<Option<Vec<u8>>>;

    /// Register an active ephemeral mount token under `mounts/<view_name>/<mount_id>.mount`.
    fn register_mount(&self, view_name: &str, record: &MountRecord) -> Result<()>;

    /// Remove an active mount token when unmounting or pruning.
    /// Returns `Ok(true)` if removed, or `Ok(false)` if the mount record was absent.
    fn remove_mount(&self, view_name: &str, mount_id: &str) -> Result<bool>;

    /// Delete an obsolete, unreferenced layer's `.tar` and `.idx.enc` from the remote provider.
    /// Returns `Ok(true)` if any remote object was deleted, `Ok(false)` if absent or unsupported.
    fn delete_layer(&self, _layer_id: &str) -> Result<bool> {
        Ok(false)
    }

    /// List all layer IDs currently present in the remote `layers/` store.
    /// Returns `Ok(None)` if the provider does not support listing remote layers.
    fn list_remote_layers(&self) -> Result<Option<Vec<String>>> {
        Ok(None)
    }

    /// Delete a view's remote `heads/<view_name>/` and `mounts/<view_name>/` metadata.
    /// Returns `Ok(true)` if any remote view metadata was deleted.
    fn delete_remote_view(&self, _view_name: &str) -> Result<bool> {
        Ok(false)
    }

    /// List active mount records for a view.
    /// If `include_expired` is false, filters out expired mount leases.
    fn list_mounts(&self, view_name: &str, include_expired: bool) -> Result<Vec<MountRecord>>;

    /// Remove all mounts matching `client_id` for a view (used on startup/mount for self-cleanup).
    fn remove_client_mounts(&self, view_name: &str, client_id: &str) -> Result<usize> {
        let mounts = self.list_mounts(view_name, true)?;
        let mut count = 0;
        for m in mounts {
            if m.client_id == client_id {
                if self.remove_mount(view_name, &m.mount_id)? {
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Trim a subsumed head for a view, guarded by active mounts.
    /// Requires an explicit `SubsumptionProof` demonstrating that the candidate has been verified as an
    /// authenticated ancestor of `retained_tip_id`.
    ///
    /// A head $H$ can ONLY be trimmed if:
    /// 1. `head_id != retained_tip_id` and `retained_tip_id` exists on the provider.
    /// 2. `head_id` is not the sole head of the view.
    /// 3. No active, unexpired mount has `base_head_id == head_id`.
    /// Returns `Ok(true)` if trimmed, or `Ok(false)` if protected by an active mount or candidate invariant check fails.
    fn trim_subsumed_head(
        &self,
        view_name: &str,
        head_id: &str,
        retained_tip_id: &str,
        proof: &SubsumptionProof,
    ) -> Result<bool>;

    /// Publish an immutable parent-linked view head (`heads/<view_name>/<head_id>.head`).
    fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> Result<()>;

    /// List all immutable head IDs published for a view (`heads/<view_name>/*.head`).
    fn list_view_heads(&self, view_name: &str) -> Result<Vec<String>>;

    /// Get head bytes for a specific head ID in a view (`heads/<view_name>/<head_id>.head`).
    fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> Result<Option<Vec<u8>>>;

    /// Upload the vault header (`tarfs.vault`) to the remote vault root.
    fn upload_vault_header(&self, _header_bytes: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Download the vault header (`tarfs.vault`) from the remote vault root if present.
    fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

/// A production filesystem-based remote storage provider.
///
/// Stores immutable layers and view heads under a remote root directory
/// (such as a Google Drive, OneDrive, or Dropbox local sync folder, or external network volume):
/// - `<root_dir>/layers/<layer_id>.tar`
/// - `<root_dir>/layers/<layer_id>.idx.enc`
/// - `<root_dir>/heads/<view>/<head_id>.head`
/// - `<root_dir>/mounts/<view>/<mount_id>.mount`
///
/// Enforces streaming bounded chunk transfers, collision-free temporary staging,
/// fsync/sync_all durability, atomic rename, and clean abort-on-error rollbacks.
pub struct FilesystemRemoteStorageProvider {
    root_dir: PathBuf,
    buffer_size: usize,
    cloud_durability_confirmed: bool,
}

impl FilesystemRemoteStorageProvider {
    pub fn new<P: Into<PathBuf>>(root_dir: P) -> Self {
        Self {
            root_dir: root_dir.into(),
            buffer_size: DEFAULT_STREAM_BUFFER_SIZE,
            cloud_durability_confirmed: false,
        }
    }

    /// Declare that `root_dir` is itself the durable remote (e.g. a shared network volume), so
    /// local persistence counts as remote durability. Defaults to `false`: a cloud-sync folder
    /// only proves local persistence, so layers stay ineligible for cache eviction.
    pub fn with_confirmed_durability(mut self, confirmed: bool) -> Self {
        self.cloud_durability_confirmed = confirmed;
        self
    }

    /// Configure the transfer buffer size (clamped between 64 KiB and 16 MiB).
    /// Initial bounded I/O buffer sized with WAN BDP considerations in mind.
    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size.clamp(MIN_STREAM_BUFFER_SIZE, MAX_STREAM_BUFFER_SIZE);
        self
    }

    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn locks_dir(&self) -> PathBuf {
        self.root_dir.join("locks")
    }

    fn acquire_layer_lock(&self, layer_id: &str) -> Result<ProcessLock> {
        ProcessLock::acquire(&self.locks_dir(), &format!("layer-{layer_id}"))
    }

    fn acquire_mount_lock(&self, view_name: &str) -> Result<ProcessLock> {
        validate_id("view name", view_name)?;
        ProcessLock::acquire(&self.locks_dir(), &format!("mounts-{view_name}"))
    }
}

pub struct FilesystemStagedWriter {
    layer_id: String,
    tmp_tar: PathBuf,
    final_tar: PathBuf,
    final_idx: PathBuf,
    layers_dir: PathBuf,
    file: std::fs::File,
    locks_dir: PathBuf,
}

impl FilesystemStagedWriter {
    pub fn layer_id(&self) -> &str {
        &self.layer_id
    }
}

impl Write for FilesystemStagedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl StagedLayerWriter for FilesystemStagedWriter {
    fn commit(self: Box<Self>, idx_bytes: &[u8]) -> Result<()> {
        let _guard = ProcessLock::acquire(&self.locks_dir, &format!("layer-{}", self.layer_id))?;
        self.file.sync_all()?;
        drop(self.file);

        let tmp_idx = temp_sibling(&self.final_idx);
        let res = (|| -> Result<()> {
            let mut out = create_new_private(&tmp_idx)?;
            out.write_all(idx_bytes)?;
            out.sync_all()?;

            // Observable cleanup of any incomplete unpublished pair left by an earlier interrupted attempt
            recover_incomplete_pair(&self.final_tar, &self.final_idx)?;

            commit_temp(&self.tmp_tar, &self.final_tar, false)?;
            if let Err(e) = commit_temp(&tmp_idx, &self.final_idx, false) {
                // Roll back the committed final_tar if index commit fails, making cleanup errors observable
                let rb = safe_remove_file(&self.final_tar);
                if let Err(rb_err) = rb {
                    return Err(anyhow!("Failed to commit index ({e}); rollback of final tar also failed: {rb_err}"));
                }
                return Err(e);
            }
            sync_dir(&self.layers_dir)?;
            Ok(())
        })();
        cleanup_on_err(res, &[&self.tmp_tar, &tmp_idx])
    }

    fn abort(self: Box<Self>) -> Result<()> {
        let _guard = ProcessLock::acquire(&self.locks_dir, &format!("layer-{}", self.layer_id))?;
        drop(self.file);
        safe_remove_file(&self.tmp_tar)?;
        Ok(())
    }
}

impl tarfs_tar::LayerRangeReader for FilesystemRemoteStorageProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        validate_id("layer id", layer_id)?;
        if !self.verify_remote_durability(layer_id)? {
            return Err(anyhow!("Layer {} is not durably persisted on provider", layer_id));
        }
        let tar_path = self.root_dir.join("layers").join(format!("{layer_id}.tar"));
        let mut file = open_data_file(&tar_path)
            .with_context(|| format!("Failed to open layer archive {:?}", tar_path))?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }
}

impl RemoteStorageProvider for FilesystemRemoteStorageProvider {
    fn provider_name(&self) -> &str {
        "filesystem-remote"
    }

    fn stage_layer_writer(&self, layer_id: &str) -> Result<Box<dyn StagedLayerWriter>> {
        validate_id("layer id", layer_id)?;
        let _guard = self.acquire_layer_lock(layer_id)?;

        let layers_dir = self.root_dir.join("layers");
        create_dir_all_private(&layers_dir)?;

        let final_tar = layers_dir.join(format!("{layer_id}.tar"));
        let final_idx = layers_dir.join(format!("{layer_id}.idx.enc"));

        // Clean up any incomplete unpublished pair left by an earlier interrupted attempt
        if recover_incomplete_pair(&final_tar, &final_idx)? {
            return Err(anyhow!("Layer {layer_id} already exists on provider; layers are immutable"));
        }

        let tmp_tar = temp_sibling(&final_tar);
        let file = create_new_private(&tmp_tar)?;
        drop(_guard);
        Ok(Box::new(FilesystemStagedWriter {
            layer_id: layer_id.to_string(),
            tmp_tar,
            final_tar,
            final_idx,
            layers_dir,
            file,
            locks_dir: self.locks_dir(),
        }))
    }

    fn upload_layer_stream(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
    ) -> Result<()> {
        self.upload_layer_stream_with_progress(layer_id, tar_reader, tar_len, idx_bytes, None)
    }

    fn upload_layer_stream_with_progress(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let _layer_guard = self.acquire_layer_lock(layer_id)?;

        let layers_dir = self.root_dir.join("layers");
        create_dir_all_private(&layers_dir)?;

        let final_tar = layers_dir.join(format!("{layer_id}.tar"));
        let final_idx = layers_dir.join(format!("{layer_id}.idx.enc"));

        // Clean up any incomplete unpublished pair left by an earlier interrupted attempt
        if recover_incomplete_pair(&final_tar, &final_idx)? {
            if let Some(p) = progress {
                p.report(tar_len, Some(tar_len));
            }
            return Ok(());
        }

        let tmp_tar = temp_sibling(&final_tar);
        let tmp_idx = temp_sibling(&final_idx);

        let result = (|| -> Result<()> {
            // 1. Stream tar payload in bounded transfer buffer chunks (default 2 MiB)
            {
                let mut out_file = create_new_data_file(&tmp_tar)?;
                let mut buf = vec![0u8; self.buffer_size];
                let mut written: u64 = 0;
                loop {
                    if let Some(p) = progress {
                        p.check_cancelled()?;
                    }
                    let n = tar_reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    out_file.write_all(&buf[..n])?;
                    written = written.checked_add(n as u64).ok_or_else(|| {
                        anyhow!("Overflow computing written bytes for layer {layer_id}")
                    })?;
                    if let Some(p) = progress {
                        p.report(written, Some(tar_len));
                    }
                }
                if written != tar_len {
                    return Err(anyhow!(
                        "Streamed layer {} size mismatch: expected {} bytes, wrote {} bytes",
                        layer_id,
                        tar_len,
                        written
                    ));
                }
                out_file.sync_all()?;
            }

            if let Some(p) = progress {
                p.check_cancelled()?;
            }

            // 2. Write index sidecar
            {
                let mut out_file = create_new_private(&tmp_idx)?;
                out_file.write_all(idx_bytes)?;
                out_file.sync_all()?;
            }

            if let Some(p) = progress {
                p.check_cancelled()?;
            }

            // 3. Commit both files without overwriting, rolling back final_tar if final_idx fails
            commit_temp(&tmp_tar, &final_tar, false)?;
            if let Err(e) = commit_temp(&tmp_idx, &final_idx, false) {
                let rb = safe_remove_file(&final_tar);
                if let Err(rb_err) = rb {
                    return Err(anyhow!("Failed to commit index ({e}); rollback of final tar also failed: {rb_err}"));
                }
                return Err(e);
            }
            sync_dir(&layers_dir)?;
            Ok(())
        })();

        cleanup_on_err(result, &[&tmp_tar, &tmp_idx])
    }

    fn verify_remote_durability(&self, layer_id: &str) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        let tar_path = self.root_dir.join("layers").join(format!("{layer_id}.tar"));
        let idx_path = self.root_dir.join("layers").join(format!("{layer_id}.idx.enc"));
        Ok(tar_path.is_file() && idx_path.is_file())
    }

    fn confirms_cloud_durability(&self) -> bool {
        self.cloud_durability_confirmed
    }

    fn get_view_head(&self, view_name: &str) -> Result<Option<Vec<u8>>> {
        validate_id("view name", view_name)?;
        let heads = self.list_view_heads(view_name)?;
        if let Some(latest) = heads.last() {
            return self.get_view_head_by_id(view_name, latest);
        }
        Ok(None)
    }

    fn list_remote_views(&self) -> Result<Vec<String>> {
        let mut views = Vec::new();
        for sub in &["heads", "mounts"] {
            let dir = self.root_dir.join(sub);
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries {
                    if let Ok(entry) = entry {
                        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                            views.push(entry.file_name().to_string_lossy().into_owned());
                        }
                    }
                }
            }
        }
        views.sort();
        views.dedup();
        Ok(views)
    }

    fn get_layer_tar_stream(&self, layer_id: &str, writer: &mut dyn Write) -> Result<bool> {
        self.get_layer_tar_stream_with_progress(layer_id, writer, None)
    }

    fn get_layer_tar_stream_with_progress(
        &self,
        layer_id: &str,
        writer: &mut dyn Write,
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let tar_path = self.root_dir.join("layers").join(format!("{layer_id}.tar"));
        if !tar_path.exists() {
            return Ok(false);
        }
        let mut file = open_data_file(&tar_path)?;
        let total_len = file.metadata().ok().map(|m| m.len());
        let mut buf = vec![0u8; self.buffer_size];
        let mut read_total: u64 = 0;
        loop {
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            read_total = read_total.saturating_add(n as u64);
            if let Some(p) = progress {
                p.report(read_total, total_len);
            }
        }
        Ok(true)
    }

    fn get_layer_idx(&self, layer_id: &str) -> Result<Option<Vec<u8>>> {
        validate_id("layer id", layer_id)?;
        let idx_path = self.root_dir.join("layers").join(format!("{layer_id}.idx.enc"));
        if !idx_path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&idx_path)?;
        Ok(Some(bytes))
    }

    fn register_mount(&self, view_name: &str, record: &MountRecord) -> Result<()> {
        validate_id("view name", view_name)?;
        record.validate()?;
        let _mount_guard = self.acquire_mount_lock(view_name)?;
        let mounts_dir = self.root_dir.join("mounts").join(view_name);
        create_dir_all_private(&mounts_dir)?;

        let mount_path = mounts_dir.join(format!("{}.mount", record.mount_id));
        let tmp_mount = temp_sibling(&mount_path);
        let json_bytes = serde_json::to_vec_pretty(record)?;

        let res = (|| -> Result<()> {
            let mut out = create_new_private(&tmp_mount)?;
            out.write_all(&json_bytes)?;
            out.sync_all()?;
            commit_temp(&tmp_mount, &mount_path, true)?;
            sync_dir(&mounts_dir)?;
            Ok(())
        })();

        cleanup_on_err(res, &[&tmp_mount])?;
        Ok(())
    }

    fn list_remote_layers(&self) -> Result<Option<Vec<String>>> {
        let layers_dir = self.root_dir.join("layers");
        if !layers_dir.exists() {
            return Ok(Some(Vec::new()));
        }
        let mut ids = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(&layers_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            let lid_opt = fname
                .strip_suffix(".tar")
                .or_else(|| fname.strip_suffix(".idx.enc"));
            if let Some(lid) = lid_opt {
                if validate_id("layer id", lid).is_ok() {
                    ids.insert(lid.to_string());
                }
            }
        }
        Ok(Some(ids.into_iter().collect()))
    }

    fn delete_remote_view(&self, view_name: &str) -> Result<bool> {
        validate_id("view name", view_name)?;
        let mut deleted = false;
        for sub in ["heads", "mounts"] {
            let dir = self.root_dir.join(sub).join(view_name);
            if dir.exists() {
                std::fs::remove_dir_all(&dir)?;
                deleted = true;
            }
        }
        Ok(deleted)
    }

    fn remove_mount(&self, view_name: &str, mount_id: &str) -> Result<bool> {
        validate_id("view name", view_name)?;
        validate_id("mount id", mount_id)?;
        let _mount_guard = self.acquire_mount_lock(view_name)?;
        let mounts_dir = self.root_dir.join("mounts").join(view_name);
        let mount_path = mounts_dir.join(format!("{mount_id}.mount"));

        match std::fs::remove_file(&mount_path) {
            Ok(()) => {
                let _ = sync_dir(&mounts_dir);
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(anyhow::Error::new(e).context(format!("Failed to remove mount file {:?}", mount_path))),
        }
    }

    fn delete_layer(&self, layer_id: &str) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        let layers_dir = self.root_dir.join("layers");
        let mut deleted = false;
        for ext in ["tar", "idx.enc"] {
            let p = layers_dir.join(format!("{layer_id}.{ext}"));
            match std::fs::remove_file(&p) {
                Ok(()) => deleted = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(anyhow::Error::new(e)
                        .context(format!("Failed to remove remote layer file {:?}", p)));
                }
            }
        }
        if deleted {
            let _ = sync_dir(&layers_dir);
        }
        Ok(deleted)
    }

    fn list_mounts(&self, view_name: &str, include_expired: bool) -> Result<Vec<MountRecord>> {
        validate_id("view name", view_name)?;
        let mounts_dir = self.root_dir.join("mounts").join(view_name);
        let entries = match std::fs::read_dir(&mounts_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(anyhow::Error::new(e).context(format!("Failed to read {:?}", mounts_dir))),
        };
        let mut list = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".mount") {
                continue;
            }
            let path = entry.path();
            let data = std::fs::read(&path)
                .with_context(|| format!("Failed to read mount record {:?}", path))?;
            validate_metadata_size(&format!("Mount record {:?}", path), data.len() as u64)?;
            let record: MountRecord = serde_json::from_slice(&data)
                .with_context(|| format!("Malformed mount record {:?}", path))?;
            record.validate()?;
            if !include_expired && record.is_expired() {
                continue;
            }
            list.push(record);
        }
        list.sort_by(|a, b| a.mount_id.cmp(&b.mount_id));
        Ok(list)
    }

    fn trim_subsumed_head(
        &self,
        view_name: &str,
        head_id: &str,
        retained_tip_id: &str,
        proof: &SubsumptionProof,
    ) -> Result<bool> {
        validate_id("view name", view_name)?;
        validate_id("head id", head_id)?;
        validate_id("retained tip id", retained_tip_id)?;
        proof.verify_binding(view_name, head_id, retained_tip_id)?;
        if head_id == retained_tip_id {
            return Err(anyhow!("Cannot trim head '{head_id}': head is its own retained tip"));
        }
        // A local sync folder provider has no authoritative cross-client lease coordinator,
        // so to prevent cross-device races on dumb sync folders, heads remain immutable.
        Ok(false)
    }

    fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> Result<()> {
        validate_id("view name", view_name)?;
        validate_id("head id", head_id)?;
        validate_metadata_size(&format!("View head {head_id}"), head_bytes.len() as u64)?;

        let view_heads_dir = self.root_dir.join("heads").join(view_name);
        create_dir_all_private(&view_heads_dir)?;

        let final_head_path = view_heads_dir.join(format!("{head_id}.head"));
        let tmp_path = temp_sibling(&final_head_path);

        let res = (|| -> Result<()> {
            let mut out = create_new_private(&tmp_path)?;
            out.write_all(head_bytes)?;
            out.sync_all()?;
            // Immutable append-only commit: no-replace (false for overwrite)
            commit_temp(&tmp_path, &final_head_path, false)?;
            sync_dir(&view_heads_dir)?;
            Ok(())
        })();

        cleanup_on_err(res, &[&tmp_path])?;
        Ok(())
    }

    fn list_view_heads(&self, view_name: &str) -> Result<Vec<String>> {
        validate_id("view name", view_name)?;
        let view_heads_dir = self.root_dir.join("heads").join(view_name);
        let entries = match std::fs::read_dir(&view_heads_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(anyhow::Error::from(RemoteStorageError::Storage(e))
                    .context(format!("Failed to read {:?}", view_heads_dir)));
            }
        };
        let mut heads = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    return Err(anyhow::Error::from(RemoteStorageError::Storage(e))
                        .context(format!("Failed to read entry in {:?}", view_heads_dir)));
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(head_id) = name.strip_suffix(".head") {
                heads.push(head_id.to_string());
            }
        }
        heads.sort();
        Ok(heads)
    }

    fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> Result<Option<Vec<u8>>> {
        validate_id("view name", view_name)?;
        validate_id("head id", head_id)?;
        let head_path = self.root_dir.join("heads").join(view_name).join(format!("{head_id}.head"));
        match std::fs::read(&head_path) {
            Ok(bytes) => {
                validate_metadata_size(&format!("View head {:?}", head_path), bytes.len() as u64)?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => {
                Err(anyhow::Error::from(RemoteStorageError::Storage(e))
                    .context(format!("Failed to read {:?}", head_path)))
            }
        }
    }

    fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        tarfs_tar::fsutil::create_dir_all_private(&self.root_dir)?;
        let header_path = self.root_dir.join("tarfs.vault");
        tarfs_tar::fsutil::atomic_write(&header_path, header_bytes)
    }

    fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        let header_path = self.root_dir.join("tarfs.vault");
        match std::fs::read(&header_path) {
            Ok(bytes) => {
                validate_metadata_size(&format!("Vault header {:?}", header_path), bytes.len() as u64)?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow::Error::from(RemoteStorageError::Storage(e))
                .context(format!("Failed to read {:?}", header_path))),
        }
    }
}

use std::sync::atomic::AtomicUsize;

struct MockRemoteStorageInner {
    name: String,
    buffer_size: AtomicUsize,
    durably_stored: Mutex<HashSet<String>>,
    tar_payloads: Mutex<HashMap<String, Vec<u8>>>,
    idx_payloads: Mutex<HashMap<String, Vec<u8>>>,
    heads_by_id: Mutex<HashMap<(String, String), Vec<u8>>>,
    mounts: Mutex<HashMap<(String, String), MountRecord>>,
    mount_lock: Mutex<()>,
    fail_uploads: Mutex<bool>,
    fail_at_second_commit: Mutex<bool>,
    fail_head_publish: Mutex<bool>,
    fail_after_head_publish: Mutex<bool>,
    fail_cleanup: Mutex<bool>,
    offline: Mutex<bool>,
    head_trimming_enabled: Mutex<bool>,
}

pub struct MockStagedWriter {
    layer_id: String,
    cursor: std::io::Cursor<Vec<u8>>,
    inner: Arc<MockRemoteStorageInner>,
}

impl Write for MockStagedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.cursor.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.cursor.flush()
    }
}

impl StagedLayerWriter for MockStagedWriter {
    fn commit(self: Box<Self>, idx_bytes: &[u8]) -> Result<()> {
        if *self.inner.fail_uploads.lock_or_recover() {
            return Err(anyhow!(
                "Mock provider '{}' simulated upload failure for layer {}",
                self.inner.name,
                self.layer_id
            ));
        }
        if *self.inner.fail_at_second_commit.lock_or_recover() {
            return Err(anyhow!(
                "Mock provider '{}' simulated failure at second commit for layer {}",
                self.inner.name,
                self.layer_id
            ));
        }
        let tar_bytes = self.cursor.into_inner();
        let to_retain = tar_bytes[..tar_bytes.len().min(MAX_MOCK_PAYLOAD_RETAIN_BYTES)].to_vec();
        self.inner
            .tar_payloads
            .lock_or_recover()
            .insert(self.layer_id.clone(), to_retain);
        self.inner
            .idx_payloads
            .lock_or_recover()
            .insert(self.layer_id.clone(), idx_bytes.to_vec());
        self.inner
            .durably_stored
            .lock_or_recover()
            .insert(self.layer_id);
        Ok(())
    }

    fn abort(self: Box<Self>) -> Result<()> {
        if *self.inner.fail_cleanup.lock_or_recover() {
            return Err(anyhow!(
                "Mock provider '{}' simulated cleanup failure during abort of layer {}",
                self.inner.name,
                self.layer_id
            ));
        }
        Ok(())
    }
}

/// An in-memory mock remote storage provider for testing provider upload,
/// durable confirmation, network failures, head publication, and cache eviction integration.
#[derive(Clone)]
pub struct MockRemoteStorageProvider {
    inner: Arc<MockRemoteStorageInner>,
}

impl Default for MockRemoteStorageProvider {
    fn default() -> Self {
        Self::new("mock")
    }
}

impl MockRemoteStorageProvider {
    pub fn new(name: &str) -> Self {
        Self {
            inner: Arc::new(MockRemoteStorageInner {
                name: name.to_string(),
                buffer_size: AtomicUsize::new(DEFAULT_STREAM_BUFFER_SIZE),
                durably_stored: Mutex::new(HashSet::new()),
                tar_payloads: Mutex::new(HashMap::new()),
                idx_payloads: Mutex::new(HashMap::new()),
                heads_by_id: Mutex::new(HashMap::new()),
                mounts: Mutex::new(HashMap::new()),
                mount_lock: Mutex::new(()),
                fail_uploads: Mutex::new(false),
                fail_at_second_commit: Mutex::new(false),
                fail_head_publish: Mutex::new(false),
                fail_after_head_publish: Mutex::new(false),
                fail_cleanup: Mutex::new(false),
                offline: Mutex::new(false),
                head_trimming_enabled: Mutex::new(false),
            }),
        }
    }

    /// Enable or disable head trimming (for authoritative provider coordination testing).
    pub fn with_head_trimming(self, enabled: bool) -> Self {
        *self.inner.head_trimming_enabled.lock_or_recover() = enabled;
        self
    }

    /// Set head trimming at runtime.
    pub fn set_head_trimming(&self, enabled: bool) {
        *self.inner.head_trimming_enabled.lock_or_recover() = enabled;
    }

    /// Configure the transfer buffer size (clamped between 64 KiB and 16 MiB).
    pub fn with_buffer_size(self, size: usize) -> Self {
        self.inner.buffer_size.store(
            size.clamp(MIN_STREAM_BUFFER_SIZE, MAX_STREAM_BUFFER_SIZE),
            std::sync::atomic::Ordering::SeqCst,
        );
        self
    }

    pub fn buffer_size(&self) -> usize {
        self.inner.buffer_size.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Set whether simulated provider is offline/unreachable.
    pub fn set_offline(&self, offline: bool) {
        *self.inner.offline.lock_or_recover() = offline;
    }

    /// Test-only method to remove a head from mock storage without invoking trimming.
    pub fn remove_head_for_test(&self, view_name: &str, head_id: &str) -> bool {
        self.inner
            .heads_by_id
            .lock_or_recover()
            .remove(&(view_name.to_string(), head_id.to_string()))
            .is_some()
    }

    /// Set whether simulated upload/publish requests should fail (e.g. network partition).
    pub fn set_fail_uploads(&self, fail: bool) {
        *self.inner.fail_uploads.lock_or_recover() = fail;
    }

    /// Set whether simulated commits should fail at the second commit (index commit).
    pub fn set_fail_at_second_commit(&self, fail: bool) {
        *self.inner.fail_at_second_commit.lock_or_recover() = fail;
    }

    /// Set whether simulated view head publish should fail.
    pub fn set_fail_head_publish(&self, fail: bool) {
        *self.inner.fail_head_publish.lock_or_recover() = fail;
    }

    /// Set whether the remote commits a head but the acknowledgement is lost (unknown outcome).
    pub fn set_fail_after_head_publish(&self, fail: bool) {
        *self.inner.fail_after_head_publish.lock_or_recover() = fail;
    }

    /// Set whether simulated abort/cleanup should fail.
    pub fn set_fail_cleanup(&self, fail: bool) {
        *self.inner.fail_cleanup.lock_or_recover() = fail;
    }

    /// Check if a layer payload was uploaded to this mock provider.
    pub fn has_layer(&self, layer_id: &str) -> bool {
        self.inner.durably_stored.lock_or_recover().contains(layer_id)
    }

    /// Direct inspection of stored bytes for an uploaded layer.
    pub fn get_layer_tar(&self, layer_id: &str) -> Option<Vec<u8>> {
        self.inner.tar_payloads.lock_or_recover().get(layer_id).cloned()
    }
}

impl tarfs_tar::LayerRangeReader for MockRemoteStorageProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        validate_id("layer id", layer_id)?;
        if *self.inner.fail_uploads.lock_or_recover() {
            return Err(anyhow!("Mock provider simulated read failure"));
        }
        let tars = self.inner.tar_payloads.lock_or_recover();
        let payload = tars
            .get(layer_id)
            .ok_or_else(|| anyhow!("Layer {} not found on mock provider", layer_id))?;
        let start = usize::try_from(offset).map_err(|_| anyhow!("Offset overflow"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| anyhow!("Range overflow"))?;
        if end > payload.len() {
            return Err(anyhow!(
                "Range out of bounds for layer {}: {}..{} in {}",
                layer_id,
                start,
                end,
                payload.len()
            ));
        }
        Ok(payload[start..end].to_vec())
    }
}

impl RemoteStorageProvider for MockRemoteStorageProvider {
    fn provider_name(&self) -> &str {
        &self.inner.name
    }

    fn stage_layer_writer(&self, layer_id: &str) -> Result<Box<dyn StagedLayerWriter>> {
        validate_id("layer id", layer_id)?;
        if *self.inner.fail_uploads.lock_or_recover() {
            return Err(anyhow!(
                "Mock remote provider '{}' simulated staging failure for layer {}",
                self.inner.name,
                layer_id
            ));
        }
        Ok(Box::new(MockStagedWriter {
            layer_id: layer_id.to_string(),
            cursor: std::io::Cursor::new(Vec::new()),
            inner: self.inner.clone(),
        }))
    }

    fn upload_layer_stream(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
    ) -> Result<()> {
        self.upload_layer_stream_with_progress(layer_id, tar_reader, tar_len, idx_bytes, None)
    }

    fn upload_layer_stream_with_progress(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        if *self.inner.fail_uploads.lock_or_recover() {
            return Err(anyhow!(
                "Mock remote provider '{}' simulated upload failure for layer {}",
                self.inner.name,
                layer_id
            ));
        }

        // Stream through using bounded transfer buffer; retain at most MAX_MOCK_PAYLOAD_RETAIN_BYTES
        let mut buf = vec![0u8; self.buffer_size()];
        let mut written: u64 = 0;
        let mut retained_bytes = Vec::new();
        loop {
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            let n = tar_reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if retained_bytes.len() < MAX_MOCK_PAYLOAD_RETAIN_BYTES {
                let to_take = n.min(MAX_MOCK_PAYLOAD_RETAIN_BYTES - retained_bytes.len());
                retained_bytes.extend_from_slice(&buf[..to_take]);
            }
            written = written.checked_add(n as u64).ok_or_else(|| {
                anyhow!("Overflow computing written bytes for layer {layer_id}")
            })?;
            if let Some(p) = progress {
                p.report(written, Some(tar_len));
            }
        }
        if written != tar_len {
            return Err(anyhow!(
                "Streamed layer {} size mismatch: expected {} bytes, wrote {} bytes",
                layer_id,
                tar_len,
                written
            ));
        }

        if let Some(p) = progress {
            p.check_cancelled()?;
        }

        if *self.inner.fail_at_second_commit.lock_or_recover() {
            return Err(anyhow!(
                "Mock remote provider '{}' simulated failure at second commit for layer {}",
                self.inner.name,
                layer_id
            ));
        }

        self.inner
            .tar_payloads
            .lock_or_recover()
            .insert(layer_id.to_string(), retained_bytes);
        self.inner
            .idx_payloads
            .lock_or_recover()
            .insert(layer_id.to_string(), idx_bytes.to_vec());
        self.inner
            .durably_stored
            .lock_or_recover()
            .insert(layer_id.to_string());
        Ok(())
    }

    fn verify_remote_durability(&self, layer_id: &str) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        Ok(self.inner.durably_stored.lock_or_recover().contains(layer_id))
    }

    fn get_view_head(&self, view_name: &str) -> Result<Option<Vec<u8>>> {
        validate_id("view name", view_name)?;
        let heads = self.list_view_heads(view_name)?;
        if let Some(latest) = heads.last() {
            return self.get_view_head_by_id(view_name, latest);
        }
        Ok(None)
    }

    fn list_remote_views(&self) -> Result<Vec<String>> {
        let mut views: HashSet<String> = HashSet::new();
        for (v, _) in self.inner.heads_by_id.lock_or_recover().keys() {
            views.insert(v.clone());
        }
        for (v, _) in self.inner.mounts.lock_or_recover().keys() {
            views.insert(v.clone());
        }
        let mut sorted: Vec<String> = views.into_iter().collect();
        sorted.sort();
        Ok(sorted)
    }

    fn get_layer_tar_stream(&self, layer_id: &str, writer: &mut dyn Write) -> Result<bool> {
        self.get_layer_tar_stream_with_progress(layer_id, writer, None)
    }

    fn get_layer_tar_stream_with_progress(
        &self,
        layer_id: &str,
        writer: &mut dyn Write,
        progress: Option<&RemoteTransferProgress>,
    ) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let bytes_opt = self.inner.tar_payloads.lock_or_recover().get(layer_id).cloned();
        if let Some(bytes) = bytes_opt {
            let total = bytes.len() as u64;
            let chunk_size = self.buffer_size();
            let mut offset = 0usize;
            while offset < bytes.len() {
                if let Some(p) = progress {
                    p.check_cancelled()?;
                }
                let end = (offset + chunk_size).min(bytes.len());
                writer.write_all(&bytes[offset..end])?;
                offset = end;
                if let Some(p) = progress {
                    p.report(offset as u64, Some(total));
                }
            }
            if bytes.is_empty() {
                if let Some(p) = progress {
                    p.report(0, Some(0));
                }
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn get_layer_idx(&self, layer_id: &str) -> Result<Option<Vec<u8>>> {
        validate_id("layer id", layer_id)?;
        Ok(self.inner.idx_payloads.lock_or_recover().get(layer_id).cloned())
    }

    fn register_mount(&self, view_name: &str, record: &MountRecord) -> Result<()> {
        validate_id("view name", view_name)?;
        record.validate()?;
        let _mount_guard = self.inner.mount_lock.lock_or_recover();
        if *self.inner.fail_uploads.lock_or_recover() {
            return Err(anyhow!("Mock provider simulated failure during mount registration"));
        }
        self.inner
            .mounts
            .lock_or_recover()
            .insert((view_name.to_string(), record.mount_id.clone()), record.clone());
        Ok(())
    }

    fn list_remote_layers(&self) -> Result<Option<Vec<String>>> {
        let mut ids = std::collections::BTreeSet::new();
        for k in self.inner.tar_payloads.lock_or_recover().keys() {
            ids.insert(k.clone());
        }
        for k in self.inner.idx_payloads.lock_or_recover().keys() {
            ids.insert(k.clone());
        }
        Ok(Some(ids.into_iter().collect()))
    }

    fn delete_remote_view(&self, view_name: &str) -> Result<bool> {
        validate_id("view name", view_name)?;
        let mut deleted = false;
        {
            let mut heads = self.inner.heads_by_id.lock_or_recover();
            let before = heads.len();
            heads.retain(|(v, _), _| v != view_name);
            if heads.len() < before {
                deleted = true;
            }
        }
        {
            let mut mounts = self.inner.mounts.lock_or_recover();
            let before = mounts.len();
            mounts.retain(|(v, _), _| v != view_name);
            if mounts.len() < before {
                deleted = true;
            }
        }
        Ok(deleted)
    }

    fn remove_mount(&self, view_name: &str, mount_id: &str) -> Result<bool> {
        validate_id("view name", view_name)?;
        validate_id("mount id", mount_id)?;
        let _mount_guard = self.inner.mount_lock.lock_or_recover();
        if *self.inner.fail_cleanup.lock_or_recover() {
            return Err(anyhow!("Mock provider simulated failure during mount removal"));
        }
        let removed = self
            .inner
            .mounts
            .lock_or_recover()
            .remove(&(view_name.to_string(), mount_id.to_string()))
            .is_some();
        Ok(removed)
    }

    fn delete_layer(&self, layer_id: &str) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        let d1 = self.inner.durably_stored.lock_or_recover().remove(layer_id);
        let d2 = self.inner.tar_payloads.lock_or_recover().remove(layer_id).is_some();
        let d3 = self.inner.idx_payloads.lock_or_recover().remove(layer_id).is_some();
        Ok(d1 || d2 || d3)
    }

    fn list_mounts(&self, view_name: &str, include_expired: bool) -> Result<Vec<MountRecord>> {
        validate_id("view name", view_name)?;
        let mounts = self.inner.mounts.lock_or_recover();
        let mut list = Vec::new();
        for ((v, _), record) in mounts.iter() {
            if v == view_name {
                if include_expired || !record.is_expired() {
                    list.push(record.clone());
                }
            }
        }
        list.sort_by(|a, b| a.mount_id.cmp(&b.mount_id));
        Ok(list)
    }

    fn trim_subsumed_head(
        &self,
        view_name: &str,
        head_id: &str,
        retained_tip_id: &str,
        proof: &SubsumptionProof,
    ) -> Result<bool> {
        validate_id("view name", view_name)?;
        validate_id("head id", head_id)?;
        validate_id("retained tip id", retained_tip_id)?;
        proof.verify_binding(view_name, head_id, retained_tip_id)?;
        if head_id == retained_tip_id {
            return Err(anyhow!("Cannot trim head '{head_id}': head is its own retained tip"));
        }
        if !*self.inner.head_trimming_enabled.lock_or_recover() {
            return Ok(false);
        }
        let heads = self.inner.heads_by_id.lock_or_recover();
        if !heads.contains_key(&(view_name.to_string(), retained_tip_id.to_string())) {
            return Err(anyhow!("Retained tip '{retained_tip_id}' does not exist on provider"));
        }
        if !heads.contains_key(&(view_name.to_string(), head_id.to_string())) {
            return Ok(false);
        }
        let total_heads = heads.keys().filter(|(v, _)| v == view_name).count();
        if total_heads <= 1 {
            return Ok(false);
        }
        drop(heads);

        let active_mounts = self.list_mounts(view_name, false)?;
        for m in active_mounts {
            if m.base_head_id == head_id {
                return Ok(false);
            }
        }

        let mut heads = self.inner.heads_by_id.lock_or_recover();
        let removed = heads.remove(&(view_name.to_string(), head_id.to_string())).is_some();
        Ok(removed)
    }

    fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> Result<()> {
        validate_id("view name", view_name)?;
        validate_id("head id", head_id)?;
        validate_metadata_size(&format!("View head {head_id}"), head_bytes.len() as u64)?;
        if *self.inner.fail_uploads.lock_or_recover() || *self.inner.fail_head_publish.lock_or_recover() {
            return Err(anyhow!("Mock provider simulated head publication failure"));
        }
        self.inner
            .heads_by_id
            .lock_or_recover()
            .insert((view_name.to_string(), head_id.to_string()), head_bytes.to_vec());
        if *self.inner.fail_after_head_publish.lock_or_recover() {
            return Err(anyhow!(
                "Mock remote provider '{}' lost the acknowledgement for view {}",
                self.inner.name,
                view_name
            ));
        }
        Ok(())
    }

    fn list_view_heads(&self, view_name: &str) -> Result<Vec<String>> {
        validate_id("view name", view_name)?;
        if *self.inner.offline.lock_or_recover() {
            return Err(anyhow::Error::from(RemoteStorageError::Unavailable(format!(
                "Mock remote provider '{}' is offline",
                self.inner.name
            ))));
        }
        let heads = self.inner.heads_by_id.lock_or_recover();
        let mut list = Vec::new();
        for ((v, h), _) in heads.iter() {
            if v == view_name {
                list.push(h.clone());
            }
        }
        list.sort();
        Ok(list)
    }

    fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> Result<Option<Vec<u8>>> {
        validate_id("view name", view_name)?;
        validate_id("head id", head_id)?;
        if *self.inner.offline.lock_or_recover() {
            return Err(anyhow::Error::from(RemoteStorageError::Unavailable(format!(
                "Mock remote provider '{}' is offline",
                self.inner.name
            ))));
        }
        let heads = self.inner.heads_by_id.lock_or_recover();
        Ok(heads.get(&(view_name.to_string(), head_id.to_string())).cloned())
    }
}
