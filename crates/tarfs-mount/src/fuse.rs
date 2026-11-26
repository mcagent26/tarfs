//! POSIX FUSE Mount Adapter (`fuser`), feature-gated by `features = ["fuse"]`.

#[cfg(feature = "fuse")]
mod imp {
    use anyhow::Result;
    use std::path::{ Path, PathBuf };
    use std::sync::Arc;
    use tarfs_vfs::TarFsView;

    /// FUSE Filesystem implementation dispatching POSIX operations to `TarFsView`.
    pub struct TarFsFuseAdapter {
        pub view: Arc<TarFsView>,
        pub mount_point: PathBuf,
    }

    impl TarFsFuseAdapter {
        pub fn new(view: Arc<TarFsView>, mount_point: PathBuf) -> Self {
            Self { view, mount_point }
        }
    }
}

#[cfg(feature = "fuse")]
pub use imp::*;

#[cfg(not(feature = "fuse"))]
/// Stub indicating that POSIX FUSE support requires compiling with `--features fuse`.
pub struct TarFsFuseAdapter;
