//! Abstract trait for TarFS OS mount adapters (`TarFsMount`).

use anyhow::Result;
use std::path::Path;
use std::sync::Arc;
use tarfs_vfs::TarFsView;

/// Cross-platform abstraction for TarFS mount backends
/// (Local Directory Projection, Loopback, FUSE, macOS FSKit).
pub trait TarFsMount: Send + Sync {
    /// Filesystem mount point path on the host OS.
    fn mount_point(&self) -> &Path;

    /// The underlying VFS view exposed by this mount.
    fn view(&self) -> &Arc<TarFsView>;

    /// Whether this mount is configured in read-only mode.
    fn is_read_only(&self) -> bool;

    /// Synchronize external file mutations from the mount point back into VFS CoW state.
    fn sync(&self) -> Result<()>;

    /// Unmount the filesystem and release all leases and locks.
    fn unmount(self: Box<Self>) -> Result<()>;

    /// Open a file handle with eviction leasing.
    fn open_handle(&self, rel_path: &str) -> Result<u64>;

    /// Read data through an open file handle.
    fn read_handle(&self, handle_id: u64, offset: u64, size: usize) -> Result<Vec<u8>>;

    /// Close an open file handle and release the eviction lease.
    fn close_handle(&self, handle_id: u64) -> Result<()>;
}
