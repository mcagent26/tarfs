//! VFS attribute types, Copy-on-Write dirty tracking, merge conflicts, and action reports.

use serde::{ Deserialize, Serialize };
use std::collections::HashMap;
use std::path::PathBuf;
use tarfs_tar::{ EntryKind, LayerEntry };

/// Status of a file in a mount view (exposed via `user.tarfs.status` xattr and Finder badges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSyncStatus {
    /// Unmodified file served directly from an immutable `.tar` layer
    Clean,
    /// Modified via Full-File Copy-Up in local `upper/` cache
    DirtyModified,
    /// Newly created in local `upper/` cache
    DirtyAdded,
    /// Metadata/rename updated in local CoW state without modifying blob bytes
    DirtyMetadata,
    /// Unresolved 3-way merge conflict present in `.tarfs/merge/incoming/`
    Conflict,
    /// Synthesized virtual control file inside `.tarfs/`
    VirtualControl,
}

impl FileSyncStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::DirtyModified => "dirty_modified",
            Self::DirtyAdded => "dirty_added",
            Self::DirtyMetadata => "dirty_metadata",
            Self::Conflict => "conflict",
            Self::VirtualControl => "virtual",
        }
    }
}

/// Type of dirty CoW change tracked in the view's local `wal.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "change_kind", rename_all = "snake_case")]
pub enum DirtyEntry {
    /// File created or copied-up & modified in `upper/<staging_rel_path>`
    StagedFile {
        path: String,
        staging_file_name: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
        origin_existed: bool,
        xattrs: HashMap<String, Vec<u8>>,
    },
    /// Zero-copy rename, chmod, or fast-forward merged file that still points to an existing `.tar` blob
    MetadataOnlyFile {
        entry: LayerEntry,
    },
    /// Directory created or modified in CoW layer
    Directory {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
        xattrs: HashMap<String, Vec<u8>>,
    },
    /// Symlink created in CoW layer
    Symlink {
        path: String,
        target: String,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
    },
    /// Whiteout marking a lower-layer path as deleted
    Whiteout {
        path: String,
        mtime_sec: i64,
    },
}

/// Classification of a 3-way merge conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    ModifyModify,
    ModifyDelete,
    DeleteModify,
    AddAdd,
}

/// A single unresolved file conflict during an active 3-way merge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeConflict {
    pub path: String,
    pub kind: ConflictKind,
    pub source_view: String,
    pub base_entry: Option<LayerEntry>,
    pub local_entry: Option<LayerEntry>,
    pub incoming_entry: Option<LayerEntry>,
}

/// Strategy to resolve a merge conflict on a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    /// Keep current target mount point version (`local`)
    Local,
    /// Overwrite working path with incoming source mount point version (`incoming`)
    Incoming,
    /// Keep local at `<path>` AND save incoming alongside as `<path>.incoming-<source_view>`
    Both,
}

/// Persisted state of a frozen `upper_gen1` overlay while a non-blocking WAN snapshot is in flight.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrozenOverlayWal {
    pub layer_id: String,
    pub dirty: HashMap<String, DirtyEntry>,
    #[serde(default)]
    pub pending_merge_parent: Option<String>,
    #[serde(default)]
    pub pending_merge_source_view: Option<String>,
}

/// Persisted local CoW and active merge state for a single Mount View (`wal.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ViewWalState {
    pub dirty: HashMap<String, DirtyEntry>,
    pub pending_merge_parent: Option<String>,
    pub pending_merge_source_view: Option<String>,
    pub conflicts: HashMap<String, MergeConflict>,
    #[serde(default)]
    pub frozen_overlay: Option<FrozenOverlayWal>,
}

/// Unified file attributes returned by `TarFsView::getattr` and `readdir`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsAttr {
    pub path: String,
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_sec: i64,
    pub status: FileSyncStatus,
    pub blob_layer_id: Option<String>,
}

/// Summary returned after taking an incremental snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotPhaseTimings {
    pub scan_ms: f64,
    pub pack_encrypt_ms: f64,
    pub index_merge_ms: f64,
    pub publish_ms: f64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotReport {
    pub view_name: String,
    pub layer_id: String,
    pub parents: Vec<String>,
    pub files_committed: usize,
    pub whiteouts_committed: usize,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divergent_view: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_timings: Option<SnapshotPhaseTimings>,
}

/// Summary returned after starting a 3-way merge between two views.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeReport {
    pub target_view: String,
    pub source_view: String,
    pub lca_layer_id: Option<String>,
    pub auto_merged_paths: Vec<String>,
    pub conflict_paths: Vec<String>,
}

/// Summary returned after running a Backup action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    pub view_name: String,
    pub snapshot_taken: Option<SnapshotReport>,
    pub verified_layers: usize,
    pub backup_manifest_path: PathBuf,
    pub synced_destination: Option<PathBuf>,
}

/// Active mount registration record stored at `mounts/<view_name>/<mount_id>.mount`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRecord {
    pub mount_id: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub base_head_id: String,
    pub mounted_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl MountRecord {
    pub fn new(
        mount_id: impl Into<String>,
        client_id: impl Into<String>,
        base_head_id: impl Into<String>,
        mounted_at: impl Into<String>,
        expires_at: Option<String>,
    ) -> Self {
        Self {
            mount_id: mount_id.into(),
            client_id: client_id.into(),
            machine_id: None,
            session_id: None,
            base_head_id: base_head_id.into(),
            mounted_at: mounted_at.into(),
            expires_at,
        }
    }

    pub fn new_with_identity(
        mount_id: impl Into<String>,
        machine_id: impl Into<String>,
        session_id: impl Into<String>,
        base_head_id: impl Into<String>,
        mounted_at: impl Into<String>,
        expires_at: Option<String>,
    ) -> Self {
        let mid = machine_id.into();
        let sid = session_id.into();
        let cid = format!("{mid}__{sid}");
        Self {
            mount_id: mount_id.into(),
            client_id: cid,
            machine_id: Some(mid),
            session_id: Some(sid),
            base_head_id: base_head_id.into(),
            mounted_at: mounted_at.into(),
            expires_at,
        }
    }

    /// Check if this mount lease has expired relative to current UTC time.
    /// If `expires_at` is None, the lease never expires (returns false).
    pub fn is_expired(&self) -> bool {
        if let Some(exp) = &self.expires_at {
            if let Ok(exp_time) = chrono::DateTime::parse_from_rfc3339(exp) {
                return chrono::Utc::now() > exp_time;
            }
        }
        false
    }

    /// Validate all identifiers and timestamp formats.
    pub fn validate(&self) -> anyhow::Result<()> {
        tarfs_tar::validate::validate_id("mount id", &self.mount_id)?;
        tarfs_tar::validate::validate_id("client id", &self.client_id)?;
        if let Some(ref mid) = self.machine_id {
            tarfs_tar::validate::validate_id("machine id", mid)?;
        }
        if let Some(ref sid) = self.session_id {
            tarfs_tar::validate::validate_id("session id", sid)?;
        }
        tarfs_tar::validate::validate_id("base head id", &self.base_head_id)?;
        tarfs_tar::validate::validate_rfc3339_timestamp("mounted_at", &self.mounted_at)?;
        if let Some(exp) = &self.expires_at {
            tarfs_tar::validate::validate_rfc3339_timestamp("expires_at", exp)?;
        }
        Ok(())
    }
}

/// Unkeyed inspection summary produced by `VaultManager::inspect_backup`.
///
/// Validates `tarfs.vault` header structure and enumerates on-disk files, but does **not**
/// cryptographically authenticate encrypted heads/layers or unsigned `backup_*.json` manifests.
/// Full cryptographic verification requires unlocking with `MasterKey` (e.g. in `restore_backup_to_target`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupInspectionReport {
    pub backup_dir: PathBuf,
    pub vault_id: String,
    pub views: Vec<String>,
    pub layer_count: usize,
    pub has_complete_layer_pairs: bool,
    pub manifest_authenticated: bool,
    pub untrusted_manifest_layer_count: Option<usize>,
    pub untrusted_manifest_timestamp: Option<String>,
}

/// Summary produced by `VaultManager::restore_backup_to_target`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub vault_id: String,
    pub target_vault_dir: PathBuf,
    pub restored_views: Vec<String>,
    pub restored_layers: usize,
    pub published_to_remote: bool,
}
