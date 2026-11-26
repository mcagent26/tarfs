//! OS Namespace Singleton Lock Manager for `tarfsd`.
//!
//! Enforces that exactly one daemon instance runs per OS filesystem namespace:
//! - On Linux: exactly one daemon per Linux mount namespace (`/proc/self/ns/mnt`).
//! - On macOS: exactly one daemon per logged-in user environment (`~/.local/run/tarfs/` or `/tmp/tarfs-<uid>/`).

use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use tarfs_vfs::ProcessLock;

/// Holds the advisory singleton lock for the daemon in its OS namespace.
/// When dropped, the lock is automatically released.
pub struct DaemonSingletonLock {
    _lock: ProcessLock,
    pub lock_path: PathBuf,
}

impl DaemonSingletonLock {
    /// Acquire the singleton lock for this process within its OS namespace scope.
    ///
    /// If `custom_runtime_dir` is provided, the lock is placed there.
    /// Otherwise, a namespace-scoped directory is determined:
    /// - On Linux: derived from `/proc/self/ns/mnt` (e.g. `mnt_4026531840`).
    /// - On macOS: user runtime directory (e.g. `~/.local/run/tarfs/` or `/tmp/tarfs-<uid>/`).
    pub fn acquire(custom_runtime_dir: Option<&Path>) -> Result<Self> {
        let (runtime_dir, lock_name) = match custom_runtime_dir {
            Some(dir) => (dir.to_path_buf(), "tarfsd".to_string()),
            None => default_namespace_runtime_dir_and_lock_name()?,
        };

        std::fs::create_dir_all(&runtime_dir)
            .with_context(|| format!("Failed to create runtime dir {:?}", runtime_dir))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = std::fs::metadata(&runtime_dir)
                .with_context(|| format!("Failed to read metadata of runtime dir {:?}", runtime_dir))?;

            // Validate directory ownership matches current process UID
            let current_uid = unsafe { libc::getuid() };
            if meta.uid() != current_uid {
                return Err(anyhow!(
                    "Runtime directory {:?} is owned by UID {} but current process UID is {}",
                    runtime_dir,
                    meta.uid(),
                    current_uid
                ));
            }

            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(&runtime_dir, perms)
                .with_context(|| format!("Failed to set 0o700 permissions on runtime dir {:?}", runtime_dir))?;

            let updated_meta = std::fs::metadata(&runtime_dir)
                .with_context(|| format!("Failed to verify permissions of runtime dir {:?}", runtime_dir))?;
            let mode = updated_meta.permissions().mode() & 0o777;
            if mode != 0o700 {
                return Err(anyhow!(
                    "Runtime directory {:?} mode {:#o} does not match required owner-only mode 0o700",
                    runtime_dir,
                    mode
                ));
            }
        }

        let lock_file_path = runtime_dir.join(format!("{lock_name}.lock"));
        let lock = ProcessLock::try_acquire(&runtime_dir, &lock_name)?
            .ok_or_else(|| {
                anyhow!(
                    "Another tarfsd daemon is already running in this filesystem namespace (lock held at {:?})",
                    lock_file_path
                )
            })?;

        Ok(Self {
            _lock: lock,
            lock_path: lock_file_path,
        })
    }
}

pub fn default_namespace_runtime_dir_and_lock_name() -> Result<(PathBuf, String)> {
    #[cfg(target_os = "linux")]
    {
        let ns_id = match std::fs::read_link("/proc/self/ns/mnt") {
            Ok(link) => {
                let s = link.to_string_lossy().to_string();
                s.replace(['[', ']', ':', '/'], "_")
            }
            Err(_) => "default_mnt_ns".to_string(),
        };
        let uid = unsafe { libc::getuid() };
        let base = std::env::var("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(format!("/run/user/{uid}")));
        let runtime_dir = if base.exists() {
            base.join("tarfs")
        } else {
            std::env::temp_dir().join(format!("tarfs-{}", uid))
        };
        Ok((runtime_dir, format!("tarfsd_{ns_id}")))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let uid = unsafe { libc::getuid() };
        let home = std::env::var("HOME").map(PathBuf::from).ok();
        let runtime_dir = if let Some(h) = home {
            h.join(".local").join("run").join("tarfs")
        } else {
            std::env::temp_dir().join(format!("tarfs-{}", uid))
        };
        Ok((runtime_dir, "tarfsd".to_string()))
    }
}
