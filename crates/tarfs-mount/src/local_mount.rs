//! Local Directory Mount / Materialized Projection Adapter (`LocalMountHandle`).

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use serde::{ Deserialize, Serialize };
use std::collections::{ HashMap, HashSet };
use std::fs;
use std::path::{ Path, PathBuf };
use std::sync::atomic::{ AtomicU64, Ordering };
use std::sync::{ Arc, Mutex, OnceLock };
use tarfs_tar::{
    EntryKind, LayerEntry, SlabPool, DEFAULT_ARENA_BYTES, DEFAULT_LOCAL_MIN_BLOCK_BYTES,
};
use tarfs_vfs::{ LayerHandleGuard, MountRecord, TarFsView };

use crate::traits::TarFsMount;

const LOCAL_SLAB_POOL_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Dedicated 2 MiB on-demand buddy slab pool (1 MiB arenas, 64 KiB min block) for local mount
/// projection and diffing, isolated from cloud WAN transfer budgets so remote uploads never stall local operations.
fn local_slab_pool() -> Arc<SlabPool> {
    static POOL: OnceLock<Arc<SlabPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        Arc::new(SlabPool::with_block_sizes(
            LOCAL_SLAB_POOL_MAX_BYTES,
            DEFAULT_ARENA_BYTES,
            DEFAULT_LOCAL_MIN_BLOCK_BYTES,
        ))
    })
    .clone()
}

/// Mode for mounting a view onto a local directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountMode {
    /// Remote-backed writable mount: provider registration is mandatory.
    Writable,
    /// Explicit read-only mount: does not register with remote provider.
    ReadOnly,
    /// Explicit local-only writable mount (bypasses remote registration for offline/local views).
    LocalWritable,
}

/// An active file handle opened on `LocalMountHandle`, binding the opened `LayerEntry` and its eviction lease.
pub struct MountedHandleEntry {
    pub path: String,
    pub entry: Option<LayerEntry>,
    pub lease: Option<LayerHandleGuard>,
}

/// Canonicalize a path that may not yet exist on disk by canonicalizing the nearest existing ancestor.
fn canonicalize_mount_path(p: &Path) -> Result<PathBuf> {
    if let Ok(meta) = fs::symlink_metadata(p) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!("Cannot mount at {:?}: mount path is an unsafe symlink", p));
        }
        return Ok(fs::canonicalize(p)?);
    }
    // Walk up to find the closest existing parent
    let mut current = p;
    let mut rel_components = Vec::new();
    while !current.exists() {
        if let Some(fname) = current.file_name() {
            rel_components.push(fname);
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => break,
        }
    }
    let canon_parent = fs::canonicalize(current)?;
    let mut res = canon_parent;
    for comp in rel_components.into_iter().rev() {
        res.push(comp);
    }
    Ok(res)
}

/// Validate that `mount_point` does not overlap (equal, child, or parent) with any backing storage root.
fn validate_mount_path_safety(mount_point: &Path, storage_roots: &[PathBuf]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(mount_point) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!(
                "Cannot mount at {:?}: mount path is an unsafe symlink",
                mount_point
            ));
        }
    }
    let canon_mount = canonicalize_mount_path(mount_point)
        .with_context(|| format!("Failed to canonicalize mount path {:?}", mount_point))?;

    let canon_roots: Vec<PathBuf> = storage_roots
        .iter()
        .map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.clone()))
        .collect();

    // Pass 1: exact equality with any storage root
    for (root, canon_root) in storage_roots.iter().zip(&canon_roots) {
        if &canon_mount == canon_root {
            return Err(anyhow!(
                "Invalid mount path {:?}: overlaps with backing storage root {:?}",
                mount_point,
                root
            ));
        }
    }

    // Pass 2: hierarchical containment in either direction
    for (root, canon_root) in storage_roots.iter().zip(&canon_roots) {
        if canon_mount.starts_with(canon_root) {
            return Err(anyhow!(
                "Invalid mount path {:?}: located inside backing storage directory {:?}",
                mount_point,
                root
            ));
        }
        if canon_root.starts_with(&canon_mount) {
            return Err(anyhow!(
                "Invalid mount path {:?}: contains backing storage directory {:?}",
                mount_point,
                root
            ));
        }
    }
    Ok(())
}

/// Durable record of a mount lease removal that failed during rollback or unmount,
/// preserved in the view cache so that it can be retried and eventually deregistered from the remote provider.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PendingMountCleanup {
    pub view_name: String,
    pub mount_id: String,
    pub created_at: String,
}

pub fn pending_cleanups_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join("pending_mount_cleanups.json")
}

pub fn load_pending_mount_cleanups(cache_dir: &Path) -> Result<Vec<PendingMountCleanup>> {
    let path = pending_cleanups_path(cache_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let data = fs::read(&path)
        .with_context(|| format!("Failed to read pending mount cleanups from {:?}", path))?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let list: Vec<PendingMountCleanup> = serde_json::from_slice(&data)
        .with_context(|| format!("Failed to parse pending mount cleanups from {:?}", path))?;
    Ok(list)
}

pub(crate) fn save_pending_mount_cleanup(
    cache_dir: &Path,
    view_name: &str,
    mount_id: &str,
) -> Result<()> {
    let mut list = load_pending_mount_cleanups(cache_dir).unwrap_or_default();
    if !list.iter().any(|c| c.view_name == view_name && c.mount_id == mount_id) {
        list.push(PendingMountCleanup {
            view_name: view_name.to_string(),
            mount_id: mount_id.to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
        });
        let bytes = serde_json::to_vec_pretty(&list)?;
        tarfs_tar::fsutil::atomic_write(&pending_cleanups_path(cache_dir), &bytes)?;
    }
    Ok(())
}

pub(crate) fn remove_pending_mount_cleanup(
    cache_dir: &Path,
    mount_id: &str,
) -> Result<()> {
    let mut list = load_pending_mount_cleanups(cache_dir).unwrap_or_default();
    let initial_len = list.len();
    list.retain(|c| c.mount_id != mount_id);
    if list.len() != initial_len {
        let path = pending_cleanups_path(cache_dir);
        if list.is_empty() {
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
        } else {
            let bytes = serde_json::to_vec_pretty(&list)?;
            tarfs_tar::fsutil::atomic_write(&path, &bytes)?;
        }
    }
    Ok(())
}

/// Rollback guard for remote mount registrations.
/// Ensures remote provider lease is reliably unmounted if subsequent setup fails,
/// retaining ownership so retry can succeed and persisting durable cleanup records if rollback fails.
pub struct MountRegistrationGuard {
    provider: Arc<dyn tarfs_vfs::RemoteStorageProvider>,
    view_name: String,
    mount_id: String,
    cache_dir: PathBuf,
    active: bool,
}

impl MountRegistrationGuard {
    pub fn new(
        provider: Arc<dyn tarfs_vfs::RemoteStorageProvider>,
        view_name: String,
        mount_id: String,
        cache_dir: PathBuf,
    ) -> Self {
        Self {
            provider,
            view_name,
            mount_id,
            cache_dir,
            active: true,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn mount_id(&self) -> &str {
        &self.mount_id
    }

    pub fn disarm(&mut self) {
        self.active = false;
    }

    /// Roll back remote mount registration.
    /// If removal succeeds, the guard is disarmed and any pending cleanup record is removed.
    /// If removal fails, the guard remains active and persists a durable cleanup record so it can be retried.
    pub fn rollback(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        match self.provider.remove_mount(&self.view_name, &self.mount_id) {
            Ok(_) => {
                self.active = false;
                let _ = remove_pending_mount_cleanup(&self.cache_dir, &self.mount_id);
                Ok(())
            }
            Err(err) => {
                // Keep active = true so caller retains retry ownership, and persist durable record
                let _ = save_pending_mount_cleanup(&self.cache_dir, &self.view_name, &self.mount_id);
                Err(err).with_context(|| {
                    format!(
                        "Failed to remove mount lease '{}' on remote provider '{}'",
                        self.mount_id,
                        self.provider.provider_name()
                    )
                })
            }
        }
    }
}

impl Drop for MountRegistrationGuard {
    fn drop(&mut self) {
        if self.active {
            match self.provider.remove_mount(&self.view_name, &self.mount_id) {
                Ok(_) => {
                    self.active = false;
                    let _ = remove_pending_mount_cleanup(&self.cache_dir, &self.mount_id);
                }
                Err(_) => {
                    // Retain durable record so pending cleanup can be drained on later runs
                    let _ = save_pending_mount_cleanup(&self.cache_dir, &self.view_name, &self.mount_id);
                }
            }
        }
    }
}

pub struct LocalMountHandle {
    pub view: Arc<TarFsView>,
    pub mount_point: PathBuf,
    pub mode: MountMode,
    pub mount_record: Option<MountRecord>,
    pub session_lock: Option<Arc<tarfs_vfs::ProcessLock>>,
    open_handles: Mutex<HashMap<u64, MountedHandleEntry>>,
    next_handle_id: AtomicU64,
}

impl std::fmt::Debug for LocalMountHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalMountHandle")
            .field("mount_point", &self.mount_point)
            .field("mode", &self.mode)
            .field("mount_record", &self.mount_record)
            .finish()
    }
}

impl LocalMountHandle {
    /// Construct a mount adapter without immediately projecting.
    pub fn new(view: Arc<TarFsView>, mount_point: PathBuf) -> Self {
        let session_lock = view.session_lock();
        Self {
            view,
            mount_point,
            mode: MountMode::LocalWritable,
            mount_record: None,
            session_lock,
            open_handles: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(1),
        }
    }

    /// Advance this mount's remote lease `base_head_id` to `new_head_id` after a snapshot or compaction
    /// so this mount no longer pins the superseded pre-compaction / pre-snapshot head.
    pub fn advance_remote_lease_head(&mut self, new_head_id: &str) -> Result<()> {
        let Some(ref mut rec) = self.mount_record else {
            return Ok(());
        };
        if rec.base_head_id == new_head_id {
            return Ok(());
        }
        let Some(provider) = self.view.remote_provider() else {
            rec.base_head_id = new_head_id.to_string();
            return Ok(());
        };
        let mut updated = rec.clone();
        updated.base_head_id = new_head_id.to_string();
        updated.mounted_at = chrono::Utc::now().to_rfc3339();
        updated.validate()?;
        provider
            .register_mount(&self.view.view_name, &updated)
            .with_context(|| {
                format!(
                    "Failed to advance remote mount lease '{}' to head '{}'",
                    updated.mount_id, new_head_id
                )
            })?;
        *rec = updated;
        Ok(())
    }

    /// Mount / project `view` onto `mount_point` with explicit `MountMode` and leasing options.
    pub fn mount_with_mode(
        view: Arc<TarFsView>,
        mount_point: PathBuf,
        mode: MountMode,
        client_id: Option<String>,
        lease_duration_secs: Option<u64>,
    ) -> Result<Self> {
        // Validate that mount_point does not overlap with vault or cache roots
        validate_mount_path_safety(&mount_point, &view.storage_roots())?;

        // Retry any previously failed mount lease rollbacks or cleanups for this view
        let _ = Self::retry_pending_mount_cleanups(&view);

        fs::create_dir_all(&mount_point)?;
        let mut mount_record = None;

        let reg_guard = match mode {
            MountMode::Writable => {
                let provider = view.remote_provider().ok_or_else(|| {
                    anyhow!(
                        "Cannot create writable mount for view '{}': remote storage provider is required for active mount lease registration. (Use read-only mode or local writable mode to mount without a remote provider)",
                        view.view_name
                    )
                })?;

                let (v_mid, v_sid) = view.client_identity();
                let mid = format!(
                    "mount_{}_{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_micros()
                );
                let machine_id = v_mid.unwrap_or_else(|| format!("dev_{}", std::process::id()));
                let session_id = v_sid.unwrap_or_else(|| format!("sess_{}", std::process::id()));
                let base_head = view.head_layer_id().unwrap_or_else(|| "none".to_string());

                let expires_at = lease_duration_secs.map(|s| {
                    let exp = chrono::Utc::now() + chrono::Duration::seconds(s as i64);
                    exp.to_rfc3339()
                });

                let record = if let Some(cid) = client_id {
                    MountRecord::new(&mid, &cid, &base_head, chrono::Utc::now().to_rfc3339(), expires_at)
                } else {
                    MountRecord::new_with_identity(&mid, &machine_id, &session_id, &base_head, chrono::Utc::now().to_rfc3339(), expires_at)
                };

                record.validate()?;
                provider.register_mount(&view.view_name, &record)
                    .with_context(|| format!("Failed to register writable mount on remote provider '{}'", provider.provider_name()))?;

                // Guard mount lease immediately so any post-registration failure rolls back
                let mut guard = MountRegistrationGuard::new(
                    provider.clone(),
                    view.view_name.clone(),
                    record.mount_id.clone(),
                    view.cache_dir.clone(),
                );

                // Mount-side defense: recheck that the referenced base head still exists on the provider
                if base_head != "none" {
                    let head_res = provider.get_view_head_by_id(&view.view_name, &base_head);
                    match head_res {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            let orig_err = anyhow!(
                                "Failed to mount view '{}': base head '{}' no longer exists on remote provider (it may have been trimmed)",
                                view.view_name,
                                base_head
                            );
                            if let Err(rollback_err) = guard.rollback() {
                                return Err(anyhow!("{orig_err:#}; additionally, remote lease rollback failed: {rollback_err:#}"));
                            }
                            return Err(orig_err);
                        }
                        Err(e) => {
                            let orig_err = anyhow!(
                                "Failed to verify base head '{}' on remote provider: {e:#}",
                                base_head
                            );
                            if let Err(rollback_err) = guard.rollback() {
                                return Err(anyhow!("{orig_err:#}; additionally, remote lease rollback failed: {rollback_err:#}"));
                            }
                            return Err(orig_err);
                        }
                    }
                }

                mount_record = Some(record);
                Some(guard)
            }
            MountMode::ReadOnly => None,
            MountMode::LocalWritable => None,
        };

        let session_lock = view.session_lock();
        let handle = Self {
            view,
            mount_point,
            mode,
            mount_record,
            session_lock,
            open_handles: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(1),
        };

        // Execute directory reconciliation and projection, rolling back lease on any failure
        let setup_res = (|| -> Result<()> {
            // If mounting onto an existing directory containing pre-existing user files,
            // reconcile them into VFS before refreshing projection so user edits are not lost.
            if handle.mount_point.exists() && fs::read_dir(&handle.mount_point)?.next().is_some() {
                if handle.mode != MountMode::ReadOnly {
                    handle.sync_from_mount_dir()?;
                } else {
                    let mut seen_on_disk = HashSet::new();
                    if handle.has_disk_modifications_recursive(&handle.mount_point, "", &mut seen_on_disk)? {
                        return Err(anyhow!("EPERM: Read-only mount contains modified files on disk"));
                    }
                }
            }

            handle.project_vfs_to_mount_dir()?;
            Ok(())
        })();

        if let Err(setup_err) = setup_res {
            if let Some(mut guard) = reg_guard {
                if let Err(rollback_err) = guard.rollback() {
                    return Err(anyhow!(
                        "Mount setup failed: {setup_err:#}; additionally, remote lease rollback failed: {rollback_err:#}"
                    ));
                }
            }
            return Err(setup_err);
        }

        if let Some(mut guard) = reg_guard {
            guard.disarm();
        }

        Ok(handle)
    }

    /// Mount / project `view` onto `mount_point` with configurable read-only / writable leasing options.
    pub fn mount_with_options(
        view: Arc<TarFsView>,
        mount_point: PathBuf,
        read_only: bool,
        client_id: Option<String>,
        lease_duration_secs: Option<u64>,
    ) -> Result<Self> {
        let mode = if read_only { MountMode::ReadOnly } else { MountMode::Writable };
        Self::mount_with_mode(view, mount_point, mode, client_id, lease_duration_secs)
    }

    /// Mount / project `view` onto `mount_point` (writable by default; requires remote provider).
    pub fn mount(view: Arc<TarFsView>, mount_point: PathBuf) -> Result<Self> {
        Self::mount_with_mode(view, mount_point, MountMode::Writable, None, None)
    }

    /// Mount / project `view` onto `mount_point` in explicit local-only writable mode.
    pub fn mount_local(view: Arc<TarFsView>, mount_point: PathBuf) -> Result<Self> {
        Self::mount_with_mode(view, mount_point, MountMode::LocalWritable, None, None)
    }

    /// Retries and drains any pending remote mount lease removals for this view.
    pub fn retry_pending_mount_cleanups(view: &TarFsView) -> Result<usize> {
        let pending = load_pending_mount_cleanups(&view.cache_dir)?;
        if pending.is_empty() {
            return Ok(0);
        }
        let provider = match view.remote_provider() {
            Some(p) => p,
            None => return Ok(0),
        };

        let mut cleaned = 0;
        for item in pending {
            match provider.remove_mount(&item.view_name, &item.mount_id) {
                Ok(_) => {
                    let _ = remove_pending_mount_cleanup(&view.cache_dir, &item.mount_id);
                    cleaned += 1;
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed retrying pending mount lease removal '{}' on provider '{}': {:#}",
                        item.mount_id,
                        provider.provider_name(),
                        e
                    );
                }
            }
        }
        Ok(cleaned)
    }

    /// Unmount the projection by reference, automatically synchronizing uncommitted edits on writable mounts,
    /// and releasing any active remote mount lease. If lease removal fails, retains the active `mount_record`
    /// and `session_lock` so that unmount can be retried without losing ownership.
    pub fn release_mount(&mut self) -> Result<()> {
        if self.mode != MountMode::ReadOnly {
            self.sync_from_mount_dir()?;
        }
        if let Some(ref record) = self.mount_record {
            if let Some(provider) = self.view.remote_provider() {
                if let Err(e) = provider.remove_mount(&self.view.view_name, &record.mount_id) {
                    let _ = save_pending_mount_cleanup(&self.view.cache_dir, &self.view.view_name, &record.mount_id);
                    return Err(e);
                } else {
                    let _ = remove_pending_mount_cleanup(&self.view.cache_dir, &record.mount_id);
                }
            }
        }
        self.mount_record = None;
        self.session_lock = None;
        self.open_handles.lock_or_recover().clear();

        // Clear projected plaintext files from the mount directory after syncing & releasing the lease
        // so decrypted vault contents do not remain on disk after unmount.
        if self.mount_point.exists() {
            if let Ok(entries) = std::fs::read_dir(&self.mount_point) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let _ = std::fs::remove_dir_all(&path);
                    } else {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
        Ok(())
    }

    /// Unmount the projection, automatically synchronizing uncommitted edits on writable mounts,
    /// and release any active remote mount lease.
    pub fn unmount(mut self) -> Result<()> {
        self.release_mount()
    }

    /// Open a file handle in the mounted filesystem, binding the opened entry and acquiring a lease
    /// that pins its backing layer in cache for the duration of the handle lifetime.
    pub fn open_file_handle(&self, rel_path: &str) -> Result<u64> {
        let (entry, lease) = self.view.open_file_entry(rel_path)?;
        let hid = self.next_handle_id.fetch_add(1, Ordering::SeqCst);
        let handle_entry = MountedHandleEntry {
            path: rel_path.to_string(),
            entry,
            lease,
        };
        self.open_handles.lock_or_recover().insert(hid, handle_entry);
        Ok(hid)
    }

    /// Read data through an open file handle.
    pub fn read_file_handle(
        &self,
        handle_id: u64,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let guard = self.open_handles.lock_or_recover();
        let handle = guard
            .get(&handle_id)
            .ok_or_else(|| anyhow!("EBADF: invalid file handle {handle_id}"))?;

        if let Some(ref entry) = handle.entry {
            let read_len = size.min(entry.size.saturating_sub(offset) as usize);
            self.view.tar_reader().read_at(entry, offset, read_len)
        } else {
            self.view.read(&handle.path, offset, size)
        }
    }

    /// Close an open file handle, releasing the bound entry and eviction lease on its backing layer.
    pub fn close_file_handle(&self, handle_id: u64) -> Result<()> {
        let mut guard = self.open_handles.lock_or_recover();
        if guard.remove(&handle_id).is_some() {
            Ok(())
        } else {
            Err(anyhow!("EBADF: invalid file handle {handle_id}"))
        }
    }

    /// Check if any active mounted handle currently holds an eviction lease on `layer_id`.
    pub fn has_open_lease_for_layer(&self, layer_id: &str) -> bool {
        self.open_handles
            .lock_or_recover()
            .values()
            .any(|h| h.lease.as_ref().map(|l| l.layer_id() == layer_id).unwrap_or(false))
    }

    /// Refresh only `<mount_point>/.tarfs/` virtual metadata without touching user files.
    pub fn refresh_virtual_tarfs_dir(&self) -> Result<()> {
        self.project_virtual_tarfs_dir()
    }

    /// Incrementally reconcile `mount_point` with the current Union VFS state
    /// (including `.tarfs/merge/` conflicts), preserving existing file inodes for unchanged files.
    pub fn project_vfs_to_mount_dir(&self) -> Result<()> {
        if !self.mount_point.exists() {
            fs::create_dir_all(&self.mount_point)?;
        }
        let _pool_guard = local_slab_pool().acquire_pool_guard();
        let mut expected_paths = HashSet::new();
        self.project_dir_incremental("", &mut expected_paths)?;
        Self::prune_unexpected_disk_entries(&self.mount_point, "", &expected_paths)?;
        self.project_virtual_tarfs_dir()?;
        Ok(())
    }

    fn apply_entry_metadata(target: &Path, entry: &tarfs_vfs::types::VfsAttr) {
        if entry.mtime_sec > 0 {
            if let Ok(f) = fs::File::open(target) {
                let mtime = std::time::UNIX_EPOCH
                    + std::time::Duration::from_secs(entry.mtime_sec as u64);
                let _ = f.set_modified(mtime);
            }
        }
        #[cfg(unix)]
        if entry.mode != 0 {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(entry.mode & 0o7777);
            let _ = fs::set_permissions(target, perms);
        }
    }

    fn is_reserved_virtual_path(rel_path: &str) -> bool {
        rel_path == ".tarfs" || rel_path.starts_with(".tarfs/")
    }

    fn project_dir_incremental(
        &self,
        rel_dir: &str,
        expected_paths: &mut HashSet<String>,
    ) -> Result<()> {
        let entries = self.view.readdir(rel_dir)?;
        for entry in entries {
            if Self::is_reserved_virtual_path(&entry.path) {
                continue;
            }
            expected_paths.insert(entry.path.clone());
            let target = self.mount_point.join(&entry.path);
            match entry.kind {
                EntryKind::Directory => {
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        if !meta.file_type().is_dir() {
                            fs::remove_file(&target)?;
                        } else {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                // Ensure directory is traversable/writable while reconciling children
                                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o755));
                            }
                        }
                    }
                    fs::create_dir_all(&target)?;
                    self.project_dir_incremental(&entry.path, expected_paths)?;
                    Self::apply_entry_metadata(&target, &entry);
                }
                EntryKind::File => {
                    if let Ok(meta) = fs::symlink_metadata(&target) {
                        if meta.file_type().is_file()
                            && meta.len() == entry.size
                            && !self.files_differ_streaming(&target, &entry.path, entry.size)?
                        {
                            // Unchanged bytes: preserve existing disk inode and reconcile metadata only.
                            Self::apply_entry_metadata(&target, &entry);
                            continue;
                        }
                        if meta.file_type().is_dir() {
                            fs::remove_dir_all(&target)?;
                        } else if !meta.file_type().is_file() {
                            fs::remove_file(&target)?;
                        }
                    }
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let lease = self.view.open_file(&entry.path)?;
                    // Stream file content in 64 KiB chunks to avoid unbounded heap allocation
                    let mut disk_file = fs::File::create(&target)?;
                    let mut offset: u64 = 0;
                    let total_size = entry.size;
                    while offset < total_size {
                        let to_read = (total_size - offset).min(64 * 1024) as usize;
                        let chunk = self.view.read(&entry.path, offset, to_read)?;
                        if chunk.is_empty() {
                            break;
                        }
                        use std::io::Write;
                        disk_file.write_all(&chunk)?;
                        offset += chunk.len() as u64;
                    }
                    use std::io::Write;
                    disk_file.flush()?;
                    Self::apply_entry_metadata(&target, &entry);
                    drop(lease);
                }
                EntryKind::Symlink => {
                    if let Ok(link_target) = self.view.readlink(&entry.path) {
                        let mut already_matches = false;
                        if let Ok(meta) = fs::symlink_metadata(&target) {
                            if meta.file_type().is_symlink() {
                                if let Ok(existing) = fs::read_link(&target) {
                                    if existing.to_string_lossy() == link_target {
                                        already_matches = true;
                                    }
                                }
                            }
                            if !already_matches {
                                if meta.file_type().is_dir() {
                                    fs::remove_dir_all(&target)?;
                                } else {
                                    fs::remove_file(&target)?;
                                }
                            }
                        }
                        if !already_matches {
                            if let Some(parent) = target.parent() {
                                fs::create_dir_all(parent)?;
                            }
                            #[cfg(unix)]
                            let _ = std::os::unix::fs::symlink(link_target, &target);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn prune_unexpected_disk_entries(
        dir: &Path,
        rel_prefix: &str,
        expected_paths: &HashSet<String>,
    ) -> Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname == ".tarfs" || fname == ".DS_Store" {
                continue;
            }
            let rel_path = if rel_prefix.is_empty() {
                fname
            } else {
                format!("{rel_prefix}/{fname}")
            };
            let path = entry.path();
            let ft = entry.file_type()?;
            if !expected_paths.contains(&rel_path) {
                if ft.is_dir() {
                    fs::remove_dir_all(&path)?;
                } else {
                    fs::remove_file(&path)?;
                }
            } else if ft.is_dir() {
                Self::prune_unexpected_disk_entries(&path, &rel_path, expected_paths)?;
            }
        }
        Ok(())
    }

    fn project_virtual_tarfs_dir(&self) -> Result<()> {
        let tarfs_dir = self.mount_point.join(".tarfs");
        if tarfs_dir.exists() {
            let _ = fs::remove_dir_all(&tarfs_dir);
        }
        fs::create_dir_all(&tarfs_dir)?;
        let status_bytes = self.view.read(".tarfs/status.json", 0, 65536)?;
        fs::write(tarfs_dir.join("status.json"), status_bytes)?;

        let conflicts = self.view.conflicts();
        if !conflicts.is_empty() {
            let merge_dir = tarfs_dir.join("merge");
            fs::create_dir_all(&merge_dir)?;
            let conflicts_json = self.view.read(".tarfs/merge/conflicts.json", 0, 1024 * 1024)?;
            fs::write(merge_dir.join("conflicts.json"), conflicts_json)?;

            for c in conflicts {
                for branch in ["incoming", "base", "local"] {
                    let vpath = format!(".tarfs/merge/{branch}/{}", c.path);
                    // Stream full conflicting files using exact size without 64 MiB truncation
                    if let Ok(attr) = self.view.getattr(&vpath) {
                        let dest = merge_dir.join(branch).join(&c.path);
                        if let Some(p) = dest.parent() {
                            fs::create_dir_all(p)?;
                        }
                        let mut dest_file = fs::File::create(&dest)?;
                        let mut offset = 0u64;
                        while offset < attr.size {
                            let to_read = (attr.size - offset).min(64 * 1024) as usize;
                            let chunk = self.view.read(&vpath, offset, to_read)?;
                            if chunk.is_empty() {
                                break;
                            }
                            use std::io::Write;
                            dest_file.write_all(&chunk)?;
                            offset += chunk.len() as u64;
                        }
                        use std::io::Write;
                        dest_file.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Synchronize edits made directly inside `mount_point` by standard POSIX apps or Finder
    /// back into `TarFsView` CoW state.
    pub fn sync_from_mount_dir(&self) -> Result<()> {
        if self.mode == MountMode::ReadOnly {
            // Check if any files were changed on disk
            let mut seen_on_disk = HashSet::new();
            if self.has_disk_modifications_recursive(&self.mount_point, "", &mut seen_on_disk)? {
                return Err(anyhow!("EPERM: Cannot sync mutations into a read-only mount: files were modified or created"));
            }
            // Detect if any files were deleted on disk in read-only mount
            if self.has_deleted_entries_recursive("", &seen_on_disk)? {
                return Err(anyhow!("EPERM: Cannot sync mutations into a read-only mount: files or directories were deleted"));
            }
            return Ok(());
        }

        // 1. Conflict resolutions via .tarfs/merge/incoming removal (only if incoming directory was materialized)
        let incoming_dir = self.mount_point.join(".tarfs/merge/incoming");
        if incoming_dir.exists() {
            for c in self.view.conflicts() {
                let incoming_file = incoming_dir.join(&c.path);
                if !incoming_file.exists() {
                    // Propagate conflict resolution unlink errors, ignoring only already-resolved races
                    match self.view.unlink(&format!(".tarfs/merge/incoming/{}", c.path)) {
                        Ok(()) => {}
                        Err(e) => {
                            let msg = e.to_string();
                            if msg.contains("ENOENT") || msg.contains("No active conflict") {
                                // Benign race: already resolved concurrently
                            } else {
                                return Err(e.context(format!(
                                    "Failed to resolve conflict for '{}' via virtual incoming unlink during reconciliation",
                                    c.path
                                )));
                            }
                        }
                    }
                }
            }
        }

        // 2. Scan disk for additions, modifications, symlinks
        let mut seen_on_disk = HashSet::new();
        let mut files_to_ingest = Vec::new();
        self.scan_mount_dir_recursive(&self.mount_point, "", &mut seen_on_disk, &mut files_to_ingest)?;

        if !files_to_ingest.is_empty() {
            let batch: Vec<(&str, &Path)> = files_to_ingest
                .iter()
                .map(|(r, p)| (r.as_str(), p.as_path()))
                .collect();
            self.view.ingest_files_from_disk(&batch)?;
        }

        // 3. Bottom-up detection of deleted files and directories
        self.detect_deleted_entries_recursive("", &seen_on_disk)?;

        // 4. Update virtual .tarfs directory
        self.project_virtual_tarfs_dir()?;
        Ok(())
    }

    /// Stream and compare file contents in 64 KiB chunks without full-file heap allocations.
    /// When `TarFsView::file_blake3_hex` is available, compares local disk `BLAKE3` against `composite.db`
    /// / `upper/` without reading or downloading `.tar` chunks.
    fn files_differ_streaming(&self, disk_path: &Path, rel_path: &str, disk_len: u64) -> Result<bool> {
        let mut disk_file = fs::File::open(disk_path)?;
        let pool = local_slab_pool();
        let _pool_guard = pool.acquire_pool_guard();
        let mut disk_slab = pool.acquire_slab(64 * 1024, None)?;
        let disk_buf = disk_slab.as_mut_slice();

        if let Some(expected_hex) = self.view.file_blake3_hex(rel_path)? {
            let mut hasher = blake3::Hasher::new();
            let mut remaining = disk_len;
            while remaining > 0 {
                let to_read = remaining.min(64 * 1024) as usize;
                use std::io::Read;
                disk_file.read_exact(&mut disk_buf[..to_read])?;
                hasher.update(&disk_buf[..to_read]);
                remaining -= to_read as u64;
            }
            return Ok(hasher.finalize().to_hex().as_str() != expected_hex);
        }

        let mut offset = 0u64;
        while offset < disk_len {
            let to_read = (disk_len - offset).min(64 * 1024) as usize;
            use std::io::Read;
            disk_file.read_exact(&mut disk_buf[..to_read])?;
            let vfs_bytes = self.view.read(rel_path, offset, to_read)?;
            if vfs_bytes != disk_buf[..to_read] {
                return Ok(true);
            }
            offset += to_read as u64;
        }
        Ok(false)
    }

    #[cfg(unix)]
    fn disk_mode(meta: &fs::Metadata) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    }

    fn has_disk_modifications_recursive(
        &self,
        dir: &Path,
        rel_prefix: &str,
        seen_on_disk: &mut HashSet<String>,
    ) -> Result<bool> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname == ".tarfs" || fname == ".DS_Store" {
                continue;
            }
            let rel_path = if rel_prefix.is_empty() {
                fname
            } else {
                format!("{rel_prefix}/{fname}")
            };
            seen_on_disk.insert(rel_path.clone());
            let ft = entry.file_type()?;
            if ft.is_dir() {
                match self.view.getattr(&rel_path) {
                    Ok(attr) => {
                        #[cfg(unix)]
                        {
                            let mode = Self::disk_mode(&entry.metadata()?);
                            if attr.mode != 0 && mode != (attr.mode & 0o7777) {
                                return Ok(true);
                            }
                        }
                    }
                    Err(_) => return Ok(true),
                }
                if self.has_disk_modifications_recursive(&entry.path(), &rel_path, seen_on_disk)? {
                    return Ok(true);
                }
            } else if ft.is_file() {
                let meta = entry.metadata()?;
                let disk_len = meta.len();
                match self.view.getattr(&rel_path) {
                    Ok(attr) => {
                        if attr.size != disk_len {
                            return Ok(true);
                        }
                        #[cfg(unix)]
                        {
                            let mode = Self::disk_mode(&meta);
                            if attr.mode != 0 && mode != (attr.mode & 0o7777) {
                                return Ok(true);
                            }
                        }
                        if self.files_differ_streaming(&entry.path(), &rel_path, disk_len)? {
                            return Ok(true);
                        }
                    }
                    Err(_) => return Ok(true),
                }
            }
        }
        Ok(false)
    }

    fn has_deleted_entries_recursive(
        &self,
        rel_dir: &str,
        seen_on_disk: &HashSet<String>,
    ) -> Result<bool> {
        let entries = self.view.readdir(rel_dir)?;
        for entry in entries {
            if Self::is_reserved_virtual_path(&entry.path) {
                continue;
            }
            if !seen_on_disk.contains(&entry.path) {
                return Ok(true);
            }
            if entry.kind == EntryKind::Directory {
                if self.has_deleted_entries_recursive(&entry.path, seen_on_disk)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn detect_deleted_entries_recursive(
        &self,
        rel_dir: &str,
        seen_on_disk: &HashSet<String>,
    ) -> Result<()> {
        let entries = self.view.readdir(rel_dir)?;
        for entry in entries {
            if Self::is_reserved_virtual_path(&entry.path) {
                continue;
            }
            if entry.kind == EntryKind::Directory {
                // Bottom-up recursion: remove child files before directory
                self.detect_deleted_entries_recursive(&entry.path, seen_on_disk)?;
                if !seen_on_disk.contains(&entry.path) {
                    // Propagate rmdir errors, ignoring only concurrent absence (ENOENT)
                    if let Err(e) = self.view.rmdir(&entry.path) {
                        let err_str = e.to_string();
                        if !err_str.contains("ENOENT") && !err_str.contains("not found") {
                            return Err(e).with_context(|| format!("Failed to remove directory '{}' in VFS during sync", entry.path));
                        }
                    }
                }
            } else if !seen_on_disk.contains(&entry.path) {
                // Propagate unlink errors, ignoring only concurrent absence (ENOENT)
                if let Err(e) = self.view.unlink(&entry.path) {
                    let err_str = e.to_string();
                    if !err_str.contains("ENOENT") && !err_str.contains("not found") {
                        return Err(e).with_context(|| format!("Failed to unlink '{}' in VFS during sync", entry.path));
                    }
                }
            }
        }
        Ok(())
    }

    fn scan_mount_dir_recursive(
        &self,
        dir: &Path,
        rel_prefix: &str,
        seen_on_disk: &mut HashSet<String>,
        files_to_ingest: &mut Vec<(String, PathBuf)>,
    ) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            // Virtual control directory and OS metadata ignored
            if fname == ".tarfs" || fname == ".DS_Store" {
                continue;
            }
            let rel_path = if rel_prefix.is_empty() {
                fname
            } else {
                format!("{rel_prefix}/{fname}")
            };
            seen_on_disk.insert(rel_path.clone());
            let ft = entry.file_type()?;

            if ft.is_dir() {
                let meta = entry.metadata()?;
                #[cfg(unix)]
                let dir_mode = Self::disk_mode(&meta);
                #[cfg(not(unix))]
                let dir_mode = 0o755u32;

                match self.view.getattr(&rel_path) {
                    Ok(attr) => {
                        #[cfg(unix)]
                        if dir_mode != (attr.mode & 0o7777) {
                            self.view.chmod(&rel_path, dir_mode)?;
                        }
                    }
                    Err(_) => {
                        // Propagate mkdir errors, ignoring only concurrent creation (EEXIST)
                        if let Err(e) = self.view.mkdir(&rel_path, dir_mode) {
                            let err_str = e.to_string();
                            if !err_str.contains("EEXIST") && !err_str.contains("already exists") {
                                return Err(e).with_context(|| {
                                    format!("Failed to create directory '{}' in VFS during sync", rel_path)
                                });
                            }
                        }
                    }
                }
                self.scan_mount_dir_recursive(&entry.path(), &rel_path, seen_on_disk, files_to_ingest)?;
            } else if ft.is_file() {
                let meta = entry.metadata()?;
                let disk_len = meta.len();
                let mut needs_write = true;
                if let Ok(attr) = self.view.getattr(&rel_path) {
                    if attr.size == disk_len
                        && !self.files_differ_streaming(&entry.path(), &rel_path, disk_len)?
                    {
                        needs_write = false;
                        #[cfg(unix)]
                        {
                            let file_mode = Self::disk_mode(&meta);
                            if file_mode != (attr.mode & 0o7777) {
                                self.view.chmod(&rel_path, file_mode)?;
                            }
                        }
                    }
                }
                if needs_write {
                    files_to_ingest.push((rel_path, entry.path()));
                }
            } else if ft.is_symlink() {
                // Propagate read_link, unlink, and symlink errors
                let link_target = fs::read_link(entry.path())
                    .with_context(|| format!("Failed to read symlink at {:?}", entry.path()))?;
                let target_str = link_target.to_string_lossy().to_string();
                let needs_update = match self.view.readlink(&rel_path) {
                    Ok(existing) => existing != target_str,
                    Err(_) => true,
                };
                if needs_update {
                    if let Err(e) = self.view.unlink(&rel_path) {
                        let err_str = e.to_string();
                        if !err_str.contains("ENOENT") && !err_str.contains("not found") {
                            return Err(e).with_context(|| format!("Failed to unlink existing entry for symlink '{}' in VFS", rel_path));
                        }
                    }
                    self.view.symlink(&target_str, &rel_path)
                        .with_context(|| format!("Failed to create symlink '{}' -> '{}' in VFS", rel_path, target_str))?;
                }
            } else {
                // Unsupported filesystem object (FIFO, socket, character/block device).
                // Log and safely skip to avoid corrupting or dropping ordinary files.
                tracing::warn!("Skipping unsupported file type at {:?}", entry.path());
            }
        }
        Ok(())
    }
}

impl TarFsMount for LocalMountHandle {
    fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    fn view(&self) -> &Arc<TarFsView> {
        &self.view
    }

    fn is_read_only(&self) -> bool {
        self.mode == MountMode::ReadOnly
    }

    fn sync(&self) -> Result<()> {
        self.sync_from_mount_dir()
    }

    fn unmount(self: Box<Self>) -> Result<()> {
        (*self).unmount()
    }

    fn open_handle(&self, rel_path: &str) -> Result<u64> {
        self.open_file_handle(rel_path)
    }

    fn read_handle(&self, handle_id: u64, offset: u64, size: usize) -> Result<Vec<u8>> {
        self.read_file_handle(handle_id, offset, size)
    }

    fn close_handle(&self, handle_id: u64) -> Result<()> {
        self.close_file_handle(handle_id)
    }
}

impl Drop for LocalMountHandle {
    fn drop(&mut self) {
        if let Some(ref record) = self.mount_record {
            if let Some(provider) = self.view.remote_provider() {
                if let Err(_) = provider.remove_mount(&self.view.view_name, &record.mount_id) {
                    let _ = save_pending_mount_cleanup(&self.view.cache_dir, &self.view.view_name, &record.mount_id);
                } else {
                    let _ = remove_pending_mount_cleanup(&self.view.cache_dir, &record.mount_id);
                }
            }
        }
    }
}
