//! Open-file handle types: writable-handle tracking and `VfsFileHandle`.

use super::*;

/// Tracks open writable `VfsFileHandle`s so background snapshot CoW overlay rotation
/// can drain active writable handles before freezing `upper_gen1`.
pub(crate) struct WritableHandleTracker {
    pub(super) count: Mutex<usize>,
    pub(super) drained: Condvar,
}

impl WritableHandleTracker {
    pub(crate) fn new() -> Self {
        Self {
            count: Mutex::new(0),
            drained: Condvar::new(),
        }
    }

    pub(crate) fn acquire(self: &Arc<Self>) -> WritableHandleGuard {
        let mut c = self.count.lock_or_recover();
        *c += 1;
        WritableHandleGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) fn current_count(&self) -> usize {
        *self.count.lock_or_recover()
    }

    pub(crate) fn wait_for_drain(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut c = self.count.lock_or_recover();
        while *c > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!(
                    "Timed out waiting for {} open writable file handle(s) to drain before snapshot rotation",
                    *c
                ));
            }
            let (guard, _) = self.drained.wait_timeout(c, remaining).unwrap();
            c = guard;
        }
        Ok(())
    }
}

pub struct WritableHandleGuard {
    pub(super) tracker: Arc<WritableHandleTracker>,
}

impl Drop for WritableHandleGuard {
    fn drop(&mut self) {
        let mut c = self.tracker.count.lock_or_recover();
        *c = c.saturating_sub(1);
        if *c == 0 {
            self.tracker.drained.notify_all();
        }
    }
}

/// Portable Direct-I/O flag mask for `TarFsView::open_file_with_flags`.
/// If requested by the caller/user, direct unbuffered I/O is enforced on upper files.
/// Otherwise, upper regular files remain buffered by the host OS buffer cache.
pub const VFS_O_DIRECT: i32 = 0x0004_0000;

/// File handle representing an open regular file in a `TarFsView`.
/// - Staged upper files hold an open `fs::File` with I/O passing through directly to the underlying filesystem,
///   honoring requested open flags (e.g. `O_DIRECT`, `O_SYNC`).
/// - Lower-layer files hold the `LayerEntry` and `LayerHandleGuard` lease pinning the backing tar layer.
pub struct VfsFileHandle {
    pub path: String,
    pub flags: i32,
    pub upper_file: Option<fs::File>,
    pub lower_entry: Option<LayerEntry>,
    pub lower_lease: Option<LayerHandleGuard>,
    pub(crate) _writable_guard: Option<WritableHandleGuard>,
}

impl VfsFileHandle {
    pub fn is_direct_io(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            (self.flags & (libc::O_DIRECT | VFS_O_DIRECT)) != 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            (self.flags & VFS_O_DIRECT) != 0
        }
    }

    pub fn read(&self, view: &TarFsView, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if let Some(ref f) = self.upper_file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                let n = f.read_at(buf, offset)?;
                Ok(n)
            }
            #[cfg(not(unix))]
            {
                let mut f_clone = f.try_clone()?;
                f_clone.seek(SeekFrom::Start(offset))?;
                let n = f_clone.read(buf)?;
                Ok(n)
            }
        } else if let Some(ref entry) = self.lower_entry {
            let n = buf.len().min(entry.size.saturating_sub(offset) as usize);
            if n == 0 {
                return Ok(0);
            }
            let data = view.tar_reader.read_at(entry, offset, n)?;
            buf[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        } else {
            Ok(0)
        }
    }

    pub fn write(&mut self, view: &TarFsView, offset: u64, data: &[u8]) -> Result<usize> {
        if let Some(ref f) = self.upper_file {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                f.write_all_at(data, offset)?;
            }
            #[cfg(not(unix))]
            {
                let mut f_clone = f.try_clone()?;
                f_clone.seek(SeekFrom::Start(offset))?;
                f_clone.write_all(data)?;
            }
            let mut guard = view.inner.lock_checked()?;
            let now = Utc::now().timestamp();
            if let Some(DirtyEntry::StagedFile { mtime_sec, .. }) = guard.wal.dirty.get_mut(&self.path) {
                *mtime_sec = now;
            }
            Ok(data.len())
        } else {
            Err(anyhow!("Cannot write to read-only lower file handle; file must be opened with write flags"))
        }
    }

    pub fn sync(&self) -> Result<()> {
        if let Some(ref f) = self.upper_file {
            f.sync_all()?;
        }
        Ok(())
    }
}
