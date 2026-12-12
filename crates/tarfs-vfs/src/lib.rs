//! `tarfs-vfs`: Multi-View UnionFS, Full-File Copy-on-Write (CoW), Zero-Copy Renames,
//! 3-Way DAG Merge Engine with `.tarfs/merge/` Virtual Conflict Namespace, Backup Engine,
//! and In-Band Extended Attributes (`xattr`) / `.tarfs/ctl` actions for macOS extensions.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod manager;
pub mod merge;
pub mod pending;
pub mod provider;
pub mod stash;
pub mod types;
pub mod view;

#[cfg(test)]
mod tests;

pub use manager::{DetachedViewState, VaultLayerSummary, VaultManager, is_provider_unavailable};
pub use provider::{
    DEFAULT_STREAM_BUFFER_SIZE,
    MAX_STREAM_BUFFER_SIZE,
    MIN_STREAM_BUFFER_SIZE,
    FilesystemRemoteStorageProvider,
    MockRemoteStorageProvider,
    ProcessLock,
    RemoteStorageError,
    RemoteStorageProvider,
    RemoteTransferProgress,
    StagedLayerWriter,
    SubsumptionProof,
    TaskProgress,
    is_operation_cancelled,
};
pub use types::{
    BackupInspectionReport,
    BackupReport,
    ConflictKind,
    ConflictResolution,
    DirtyEntry,
    FileSyncStatus,
    FrozenOverlayWal,
    MergeConflict,
    MergeReport,
    MountRecord,
    RestoreReport,
    SnapshotPhaseTimings,
    SnapshotReport,
    VfsAttr,
    ViewWalState,
};
pub use tarfs_tar::{ EntryKind, LayerCache, LayerHandleGuard };
pub use view::{ TarFsView, VfsFileHandle, VFS_O_DIRECT };
