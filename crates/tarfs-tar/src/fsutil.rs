//! Crash-safe file helpers: owner-only temp files, `sync_all`, atomic rename, parent-dir sync.

use anyhow::{ anyhow, Context, Result };
use std::fs::{ self, File, OpenOptions };
use std::io::Write;
use std::path::{ Path, PathBuf };

/// Create a collision-resistant hidden temp path next to `path` (`.<name>.tmp.<uuid>`).
/// Temp names never end in `.tar`, `.idx.enc` or `.head.enc`, so directory scans ignore them.
pub fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_name = format!(".{name}.tmp.{}", uuid::Uuid::new_v4().simple());
    match path.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

/// Create a brand-new file (fails if it exists) with owner-only `0o600` permissions.
pub fn create_new_private(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("Failed to create temp file {:?}", path))
}

/// Configure a data file handle for unbuffered Direct-I/O (bypassing the OS page cache).
///
/// On macOS (Darwin), applies `fcntl(fd, F_NOCACHE, 1)` to disable data caching in Darwin's
/// Unified Buffer Cache (UBC).
/// On Linux, applies `posix_fadvise(fd, 0, 0, POSIX_FADV_NOREUSE)`.
pub fn set_direct_io(file: &File) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let ret = unsafe { libc::fcntl(fd, libc::F_NOCACHE, 1) };
        if ret == -1 {
            return Err(std::io::Error::last_os_error())
                .context("Failed to set F_NOCACHE on data file");
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        unsafe {
            libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_NOREUSE);
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = file;
    }
    Ok(())
}

/// Open an existing data file with unbuffered Direct-I/O enabled.
pub fn open_data_file(path: &Path) -> Result<File> {
    let f = File::open(path)
        .with_context(|| format!("Failed to open data file {:?}", path))?;
    let _ = set_direct_io(&f);
    Ok(f)
}

/// Create a brand-new data file with owner-only `0o600` permissions and unbuffered Direct-I/O enabled.
pub fn create_new_data_file(path: &Path) -> Result<File> {
    let f = create_new_private(path)?;
    let _ = set_direct_io(&f);
    Ok(f)
}

/// Open an existing or new data file for read/write with owner-only `0o600` permissions and unbuffered Direct-I/O enabled.
pub fn open_data_file_for_write(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)
        .with_context(|| format!("Failed to open data file {:?}", path))?;
    let _ = set_direct_io(&f);
    Ok(f)
}

/// `fsync` a directory so a preceding rename/create is durable.
pub fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("Failed to sync directory {:?}", dir))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Create a directory and all missing parent directories, ensuring that newly created TarFS directories
/// are restricted to owner-only `0o700` permissions on Unix, while preserving pre-existing
/// caller-supplied directories (such as `/tmp` or `.`).
pub fn create_dir_all_private(dir: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cursor = dir;
    while !cursor.as_os_str().is_empty() && !cursor.exists() {
        missing.push(cursor.to_path_buf());
        match cursor.parent() {
            Some(p) => cursor = p,
            None => break,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(dir)
            .with_context(|| format!("Failed to create directory {:?}", dir))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create directory {:?}", dir))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in missing.iter().rev() {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("Failed to enforce 0o700 permissions on newly created directory {:?}", d))?;
        }
    }
    Ok(())
}

/// Atomic no-replace commit via hard link + unlink fallback (fails atomically if `final_path` exists).
/// If linking succeeds but removing `tmp` fails, the error is propagated so the caller
/// is notified that staging cleanup failed, while preserving the committed file at `final_path`.
pub fn hard_link_no_replace(tmp: &Path, final_path: &Path) -> Result<()> {
    fs::hard_link(tmp, final_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow!("Refusing to overwrite existing file {:?}", final_path)
        } else {
            anyhow!("Failed to link {:?} -> {:?}: {e}", tmp, final_path)
        }
    })?;
    fs::remove_file(tmp).with_context(|| {
        format!(
            "Committed {:?} via hard link but failed to remove staging file {:?}",
            final_path, tmp
        )
    })?;
    Ok(())
}

fn rename_no_replace(tmp: &Path, final_path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_from), Ok(c_to)) = (
            CString::new(tmp.as_os_str().as_bytes()),
            CString::new(final_path.as_os_str().as_bytes()),
        ) {
            // RENAME_EXCL = 0x00000004
            let res = unsafe { libc::renamex_np(c_from.as_ptr(), c_to.as_ptr(), 4) };
            if res == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                return Err(anyhow!("Refusing to overwrite existing file {:?}", final_path));
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(c_from), Ok(c_to)) = (
            CString::new(tmp.as_os_str().as_bytes()),
            CString::new(final_path.as_os_str().as_bytes()),
        ) {
            // RENAME_NOREPLACE = 1
            let res = unsafe {
                libc::renameat2(libc::AT_FDCWD, c_from.as_ptr(), libc::AT_FDCWD, c_to.as_ptr(), 1)
            };
            if res == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                return Err(anyhow!("Refusing to overwrite existing file {:?}", final_path));
            }
        }
    }
    // Cross-platform atomic link + unlink fallback (fails atomically if final_path exists)
    hard_link_no_replace(tmp, final_path)
}

/// Promote a fully written and synced temp file to `final_path` by atomic rename.
/// With `overwrite == false` an atomic no-replace operation is performed (immutable layer files).
/// Enforces `0o600` owner-only permissions before and after atomic rename.
pub fn commit_temp(tmp: &Path, final_path: &Path, overwrite: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set 0o600 permissions on temp file {:?}", tmp))?;
    }
    if overwrite {
        fs::rename(tmp, final_path)
            .with_context(|| format!("Failed to rename {:?} -> {:?}", tmp, final_path))?;
    } else {
        rename_no_replace(tmp, final_path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(final_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set 0o600 permissions on committed file {:?}", final_path))?;
    }
    if let Some(parent) = final_path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

/// Atomically replace `path` with `bytes` (temp file + `sync_all` + rename + parent sync).
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = temp_sibling(path);
    let result = (|| -> Result<()> {
        let mut f = create_new_private(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        commit_temp(&tmp, path, true)
    })();
    cleanup_on_err(result, &[&tmp])
}

/// If `result` is an error, remove the staged `paths`; a failed cleanup is reported together
/// with the original error instead of being swallowed. Missing paths are fine.
pub fn cleanup_on_err<T>(result: Result<T>, paths: &[&Path]) -> Result<T> {
    let Err(err) = result else {
        return result;
    };
    let mut cleanup_failures = Vec::new();
    for p in paths {
        if let Err(e) = fs::remove_file(p) {
            if e.kind() != std::io::ErrorKind::NotFound {
                cleanup_failures.push(format!("{:?}: {e}", p));
            }
        }
    }
    if cleanup_failures.is_empty() {
        Err(err)
    } else {
        Err(err.context(format!(
            "additionally failed to clean up staged files: {}",
            cleanup_failures.join("; ")
        )))
    }
}
