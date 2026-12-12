//! Read path: attributes, directory listing, file reads and file opens.

use super::*;

impl TarFsView {
    pub(crate) fn synthesize_virtual_bytes(&self, guard: &ViewInner, rel: &str) -> Option<Vec<u8>> {
        if rel == ".tarfs/status.json" {
            let status = serde_json::json!({
                "view_name": self.view_name,
                "head_layer_id": guard.head.head_layer_id,
                "dirty_count": guard.wal.dirty.len(),
                "conflict_count": guard.wal.conflicts.len(),
                "pending_merge_source": guard.wal.pending_merge_source_view,
                "pending_merge_parent": guard.wal.pending_merge_parent,
            });
            return Some(serde_json::to_vec_pretty(&status).unwrap_or_default());
        }
        if rel == ".tarfs/ctl" {
            return Some(
                b"TarFS Control Node. Write commands: snapshot[:msg] | backup[:dest] | resolve:<path>:<local|incoming|both>\n"
                    .to_vec(),
            );
        }
        if rel == ".tarfs/merge/conflicts.json" {
            let mut conflicts: Vec<&MergeConflict> = guard.wal.conflicts.values().collect();
            conflicts.sort_by(|a, b| a.path.cmp(&b.path));
            return Some(serde_json::to_vec_pretty(&conflicts).unwrap_or_default());
        }
        if let Some(sub) = rel.strip_prefix(".tarfs/merge/incoming/") {
            let conflict = guard.wal.conflicts.get(sub)?;
            let entry = conflict.incoming_entry.as_ref()?;
            return self.tar_reader.read_full_file(entry).ok();
        }
        if let Some(sub) = rel.strip_prefix(".tarfs/merge/base/") {
            let conflict = guard.wal.conflicts.get(sub)?;
            let entry = conflict.base_entry.as_ref()?;
            return self.tar_reader.read_full_file(entry).ok();
        }
        if let Some(sub) = rel.strip_prefix(".tarfs/merge/local/") {
            if !guard.wal.conflicts.contains_key(sub) {
                return None;
            }
            return self.read_working_file_unlocked(guard, sub, 0, usize::MAX).ok();
        }
        None
    }

    // =========================================================================
    // Core POSIX VFS Operations (Getattr / Readdir / Read / Write / Unlink / Rename)
    // =========================================================================

    pub fn getattr(&self, path: &str) -> Result<VfsAttr> {
        let rel = normalize_rel_path(path);
        let guard = self.inner.lock_checked()?;

        if rel.is_empty() {
            return Ok(VfsAttr {
                path: "".to_string(),
                name: "".to_string(),
                kind: EntryKind::Directory,
                size: 0,
                mode: 0o755,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                status: FileSyncStatus::Clean,
                blob_layer_id: guard.head.head_layer_id.clone(),
            });
        }
        validate_rel_path(&rel)?;

        if rel == ".tarfs"
            || rel == ".tarfs/merge"
            || rel == ".tarfs/merge/incoming"
            || rel == ".tarfs/merge/base"
            || rel == ".tarfs/merge/local"
        {
            let (_, name) = split_parent_name(&rel);
            return Ok(VfsAttr {
                path: rel,
                name,
                kind: EntryKind::Directory,
                size: 0,
                mode: 0o755,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                status: FileSyncStatus::VirtualControl,
                blob_layer_id: None,
            });
        }

        if let Some(bytes) = self.synthesize_virtual_bytes(&guard, &rel) {
            let (_, name) = split_parent_name(&rel);
            return Ok(VfsAttr {
                path: rel,
                name,
                kind: EntryKind::File,
                size: bytes.len() as u64,
                mode: 0o644,
                uid: 501,
                gid: 20,
                mtime_sec: 1700000000,
                status: FileSyncStatus::VirtualControl,
                blob_layer_id: None,
            });
        }

        for prefix in [
            ".tarfs/merge/incoming/",
            ".tarfs/merge/base/",
            ".tarfs/merge/local/",
        ] {
            if let Some(sub_dir) = rel.strip_prefix(prefix) {
                let sub_prefix = format!("{sub_dir}/");
                if guard
                    .wal
                    .conflicts
                    .keys()
                    .any(|k| k.starts_with(&sub_prefix))
                {
                    let (_, name) = split_parent_name(&rel);
                    return Ok(VfsAttr {
                        path: rel,
                        name,
                        kind: EntryKind::Directory,
                        size: 0,
                        mode: 0o755,
                        uid: 501,
                        gid: 20,
                        mtime_sec: 1700000000,
                        status: FileSyncStatus::VirtualControl,
                        blob_layer_id: None,
                    });
                }
            }
        }

        self.getattr_unlocked(&guard, &rel)
    }

    /// Return the expected BLAKE3 hex digest for a regular VFS file without reading `.tar` chunks.
    ///
    /// - Clean/metadata-only files return `LayerEntry.blake3_hex` from `composite.db` / WAL.
    /// - Locally staged CoW files hash the local staging file in `upper/` using 64 KiB streaming.
    pub fn file_blake3_hex(&self, path: &str) -> Result<Option<String>> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Ok(None);
        }
        validate_rel_path(&rel)?;

        enum TargetHashSource {
            Known(String),
            LocalFile(PathBuf),
            None,
        }

        let source = {
            let guard = self.inner.lock_checked()?;
            let resolved_dirty = if let Some(d) = guard.wal.dirty.get(&rel) {
                Some((d, None))
            } else if let Some(ref frozen) = guard.frozen_overlay {
                frozen.dirty.get(&rel).map(|d| (d, Some(frozen.frozen_dir.as_path())))
            } else {
                None
            };

            if let Some((dirty, frozen_dir_opt)) = resolved_dirty {
                match dirty {
                    DirtyEntry::StagedFile {
                        staging_file_name, ..
                    } => {
                        let staging_path = match frozen_dir_opt {
                            Some(dir) => dir.join(staging_file_name),
                            None => self.upper_file_path(staging_file_name),
                        };
                        TargetHashSource::LocalFile(staging_path)
                    }
                    DirtyEntry::MetadataOnlyFile { entry } => {
                        if entry.blake3_hex.is_empty() {
                            TargetHashSource::None
                        } else {
                            TargetHashSource::Known(entry.blake3_hex.clone())
                        }
                    }
                    DirtyEntry::Whiteout { .. }
                    | DirtyEntry::Directory { .. }
                    | DirtyEntry::Symlink { .. } => TargetHashSource::None,
                }
            } else if let Some(entry) = guard.composite.get_entry(&rel)? {
                if entry.kind == EntryKind::File && !entry.blake3_hex.is_empty() {
                    TargetHashSource::Known(entry.blake3_hex)
                } else {
                    TargetHashSource::None
                }
            } else {
                TargetHashSource::None
            }
        };

        match source {
            TargetHashSource::Known(hex) => Ok(Some(hex)),
            TargetHashSource::None => Ok(None),
            TargetHashSource::LocalFile(staging_path) => {
                if !staging_path.exists() {
                    return Ok(None);
                }
                let mut f = fs::File::open(&staging_path)?;
                let mut hasher = blake3::Hasher::new();
                let mut buf = [0u8; 64 * 1024];
                loop {
                    use std::io::Read;
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
                Ok(Some(hasher.finalize().to_hex().to_string()))
            }
        }
    }

    pub(crate) fn getattr_unlocked(&self, guard: &ViewInner, rel: &str) -> Result<VfsAttr> {
        let (_, name) = split_parent_name(rel);
        let is_conflicted = guard.wal.conflicts.contains_key(rel);

        let resolved_dirty = if let Some(d) = guard.wal.dirty.get(rel) {
            Some((d, None))
        } else if let Some(ref frozen) = guard.frozen_overlay {
            frozen.dirty.get(rel).map(|d| (d, Some(frozen.frozen_dir.as_path())))
        } else {
            None
        };

        if let Some((dirty, frozen_dir_opt)) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted (whiteout)"));
                }
                DirtyEntry::StagedFile {
                    staging_file_name,
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    origin_existed,
                    ..
                } => {
                    let staging_path = match frozen_dir_opt {
                        Some(dir) => dir.join(staging_file_name),
                        None => self.upper_file_path(staging_file_name),
                    };
                    let meta = fs::metadata(&staging_path)?;
                    let status = if is_conflicted {
                        FileSyncStatus::Conflict
                    } else if *origin_existed {
                        FileSyncStatus::DirtyModified
                    } else {
                        FileSyncStatus::DirtyAdded
                    };
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: EntryKind::File,
                        size: meta.len(),
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        status,
                        blob_layer_id: None,
                    });
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    let status = if is_conflicted {
                        FileSyncStatus::Conflict
                    } else {
                        FileSyncStatus::DirtyMetadata
                    };
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: entry.kind,
                        size: entry.size,
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime_sec: entry.mtime_sec,
                        status,
                        blob_layer_id: Some(entry.blob_layer_id.clone()),
                    });
                }
                DirtyEntry::Directory {
                    mode,
                    uid,
                    gid,
                    mtime_sec,
                    ..
                } => {
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: EntryKind::Directory,
                        size: 0,
                        mode: *mode,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        status: FileSyncStatus::DirtyAdded,
                        blob_layer_id: None,
                    });
                }
                DirtyEntry::Symlink {
                    target,
                    uid,
                    gid,
                    mtime_sec,
                    ..
                } => {
                    return Ok(VfsAttr {
                        path: rel.to_string(),
                        name,
                        kind: EntryKind::Symlink,
                        size: target.len() as u64,
                        mode: 0o777,
                        uid: *uid,
                        gid: *gid,
                        mtime_sec: *mtime_sec,
                        status: FileSyncStatus::DirtyAdded,
                        blob_layer_id: None,
                    });
                }
            }
        }

        if let Some(anc) = Self::is_ancestor_whited_out(&guard, rel) {
            return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
        }

        if !is_conflicted {
            { let mut cache = self.attr_cache.lock_or_recover();
                if let Some(attr) = cache.get(rel) {
                    return Ok(attr.clone());
                }
            }
        }

        if let Some(entry) = guard.composite.get_entry(rel)? {
            let status = if is_conflicted {
                FileSyncStatus::Conflict
            } else {
                FileSyncStatus::Clean
            };
            let attr = VfsAttr {
                path: rel.to_string(),
                name,
                kind: entry.kind,
                size: entry.size,
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
                mtime_sec: entry.mtime_sec,
                status,
                blob_layer_id: Some(entry.blob_layer_id),
            };
            if !is_conflicted {
                { let mut cache = self.attr_cache.lock_or_recover();
                    cache.put(rel.to_string(), attr.clone());
                }
            }
            return Ok(attr);
        }

        Err(anyhow!("ENOENT: Path '{rel}' not found"))
    }

    pub fn readdir(&self, dir_path: &str) -> Result<Vec<VfsAttr>> {
        let rel_dir = normalize_rel_path(dir_path);
        let guard = self.inner.lock_checked()?;

        if rel_dir == ".tarfs" {
            return Ok(vec![
                self.getattr_virtual_item(
                    "status.json",
                    ".tarfs/status.json",
                    EntryKind::File,
                    128,
                ),
                self.getattr_virtual_item("ctl", ".tarfs/ctl", EntryKind::File, 64),
                self.getattr_virtual_item("merge", ".tarfs/merge", EntryKind::Directory, 0),
            ]);
        }
        if rel_dir == ".tarfs/merge" {
            return Ok(vec![
                self.getattr_virtual_item(
                    "conflicts.json",
                    ".tarfs/merge/conflicts.json",
                    EntryKind::File,
                    128,
                ),
                self.getattr_virtual_item(
                    "incoming",
                    ".tarfs/merge/incoming",
                    EntryKind::Directory,
                    0,
                ),
                self.getattr_virtual_item("base", ".tarfs/merge/base", EntryKind::Directory, 0),
                self.getattr_virtual_item("local", ".tarfs/merge/local", EntryKind::Directory, 0),
            ]);
        }
        for root_prefix in [
            ".tarfs/merge/incoming",
            ".tarfs/merge/base",
            ".tarfs/merge/local",
        ] {
            if rel_dir == root_prefix || rel_dir.starts_with(&format!("{root_prefix}/")) {
                let sub_dir = rel_dir
                    .strip_prefix(root_prefix)
                    .unwrap_or("")
                    .trim_matches('/');
                let mut child_names = BTreeSet::new();
                let mut out = Vec::new();
                for conflict_path in guard.wal.conflicts.keys() {
                    let rem = if sub_dir.is_empty() {
                        Some(conflict_path.as_str())
                    } else {
                        conflict_path.strip_prefix(&format!("{sub_dir}/"))
                    };
                    if let Some(rem_str) = rem {
                        let first_seg = rem_str.split('/').next().unwrap_or("");
                        if !first_seg.is_empty() && child_names.insert(first_seg.to_string()) {
                            let child_full = format!("{rel_dir}/{first_seg}");
                            let is_dir = rem_str.contains('/');
                            let kind = if is_dir {
                                EntryKind::Directory
                            } else {
                                EntryKind::File
                            };
                            out.push(self.getattr_virtual_item(first_seg, &child_full, kind, 0));
                        }
                    }
                }
                return Ok(out);
            }
        }

        if !rel_dir.is_empty() {
            let dir_attr = self.getattr_unlocked(&guard, &rel_dir)?;
            if dir_attr.kind != EntryKind::Directory {
                return Err(anyhow!("ENOTDIR: Path '{rel_dir}' is not a directory"));
            }
        }

        // Single SQL query for all children, eliminating the N+1 query loop
        let mut entries_by_name: BTreeMap<String, VfsAttr> = BTreeMap::new();

        for entry in guard.composite.list_children(&rel_dir)? {
            let (_, name) = split_parent_name(&entry.path);
            let is_conflicted = guard.wal.conflicts.contains_key(&entry.path);
            let status = if is_conflicted {
                FileSyncStatus::Conflict
            } else {
                FileSyncStatus::Clean
            };
            entries_by_name.insert(
                name.clone(),
                VfsAttr {
                    path: entry.path.clone(),
                    name,
                    kind: entry.kind,
                    size: entry.size,
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    mtime_sec: entry.mtime_sec,
                    status,
                    blob_layer_id: Some(entry.blob_layer_id),
                },
            );
        }

        // Overlay frozen upper_gen1 changes (middle layer) before active dirty WAL changes
        if let Some(ref frozen) = guard.frozen_overlay {
            for (frozen_path, frozen_entry) in &frozen.dirty {
                let (parent, name) = split_parent_name(frozen_path);
                if parent == rel_dir {
                    if matches!(frozen_entry, DirtyEntry::Whiteout { .. }) {
                        entries_by_name.remove(&name);
                    } else if !guard.wal.dirty.contains_key(frozen_path) {
                        if let Ok(attr) = self.getattr_unlocked(&guard, frozen_path) {
                            entries_by_name.insert(name, attr);
                        }
                    }
                }
            }
        }

        // Overlay dirty WAL changes for this directory
        for (dirty_path, dirty_entry) in &guard.wal.dirty {
            let (parent, name) = split_parent_name(dirty_path);
            if parent == rel_dir {
                if matches!(dirty_entry, DirtyEntry::Whiteout { .. }) {
                    entries_by_name.remove(&name);
                } else if let Ok(attr) = self.getattr_unlocked(&guard, dirty_path) {
                    entries_by_name.insert(name, attr);
                }
            }
        }

        let results: Vec<VfsAttr> = entries_by_name.into_values().collect();
        // Warm the LRU attribute cache only for clean, non-dirty entries (matching getattr_unlocked)
        { let mut cache = self.attr_cache.lock_or_recover();
            for attr in &results {
                let in_frozen = guard
                    .frozen_overlay
                    .as_ref()
                    .is_some_and(|f| f.dirty.contains_key(&attr.path));
                if attr.status == FileSyncStatus::Clean
                    && !guard.wal.dirty.contains_key(&attr.path)
                    && !in_frozen
                {
                    cache.put(attr.path.clone(), attr.clone());
                }
            }
        }
        Ok(results)
    }

    pub(super) fn getattr_virtual_item(&self, name: &str, path: &str, kind: EntryKind, size: u64) -> VfsAttr {
        VfsAttr {
            path: path.to_string(),
            name: name.to_string(),
            kind,
            size,
            mode: if kind == EntryKind::Directory {
                0o755
            } else {
                0o644
            },
            uid: 501,
            gid: 20,
            mtime_sec: 1700000000,
            status: FileSyncStatus::VirtualControl,
            blob_layer_id: None,
        }
    }

    pub fn read(&self, path: &str, offset: u64, size: usize) -> Result<Vec<u8>> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;
        let guard = self.inner.lock_checked()?;

        if let Some(virt_bytes) = self.synthesize_virtual_bytes(&guard, &rel) {
            if offset >= virt_bytes.len() as u64 {
                return Ok(Vec::new());
            }
            let start = offset as usize;
            let end = (start + size).min(virt_bytes.len());
            return Ok(virt_bytes[start..end].to_vec());
        }

        self.read_working_file_unlocked(&guard, &rel, offset, size)
    }

    pub(crate) fn read_working_file_unlocked(
        &self,
        guard: &ViewInner,
        rel: &str,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let resolved_dirty = if let Some(d) = guard.wal.dirty.get(rel) {
            Some((d, None))
        } else if let Some(ref frozen) = guard.frozen_overlay {
            frozen.dirty.get(rel).map(|d| (d, Some(frozen.frozen_dir.as_path())))
        } else {
            None
        };

        if let Some((dirty, frozen_dir_opt)) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: '{rel}' is deleted"));
                }
                DirtyEntry::StagedFile {
                    staging_file_name, ..
                } => {
                    let staging_path = match frozen_dir_opt {
                        Some(dir) => dir.join(staging_file_name),
                        None => self.upper_file_path(staging_file_name),
                    };
                    let mut f = tarfs_tar::open_data_file(&staging_path)?;
                    let file_len = f.metadata()?.len();
                    if offset >= file_len || size == 0 {
                        return Ok(Vec::new());
                    }
                    let to_read = size.min((file_len - offset) as usize);
                    f.seek(SeekFrom::Start(offset))?;
                    let mut buf = vec![0u8; to_read];
                    f.read_exact(&mut buf)?;
                    return Ok(buf);
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    let read_len = size.min(entry.size.saturating_sub(offset) as usize);
                    return self.tar_reader.read_at(entry, offset, read_len);
                }
                _ => return Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
            }
        }

        if let Some(anc) = Self::is_ancestor_whited_out(&guard, rel) {
            return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
        }

        if let Some(entry) = guard.composite.get_entry(rel)? {
            let read_len = size.min(entry.size.saturating_sub(offset) as usize);
            return self.tar_reader.read_at(&entry, offset, read_len);
        }

        Err(anyhow!("ENOENT: '{rel}' not found"))
    }

    /// Open a regular file in the view and return its resolved `LayerEntry` (if lower-layer backed)
    /// together with an open-handle lease guard on its backing layer.
    pub fn open_file_entry(
        &self,
        path: &str,
    ) -> Result<(Option<LayerEntry>, Option<LayerHandleGuard>)> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;
        let guard = self.inner.lock_checked()?;

        let resolved_dirty = guard
            .wal
            .dirty
            .get(&rel)
            .or_else(|| guard.frozen_overlay.as_ref().and_then(|f| f.dirty.get(&rel)));

        if let Some(dirty) = resolved_dirty {
            match dirty {
                DirtyEntry::Whiteout { .. } => Err(anyhow!("ENOENT: '{rel}' is deleted")),
                DirtyEntry::StagedFile { .. } => Ok((None, None)),
                DirtyEntry::MetadataOnlyFile { entry } => {
                    let lease = self.tar_reader.open_handle(entry)?;
                    Ok((Some(entry.clone()), lease))
                }
                _ => Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
            }
        } else {
            if let Some(anc) = Self::is_ancestor_whited_out(&guard, &rel) {
                return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
            }
            if let Some(entry) = guard.composite.get_entry(&rel)? {
                if entry.kind != EntryKind::File {
                    return Err(anyhow!("EISDIR: '{rel}' is not a regular file"));
                }
                let lease = self.tar_reader.open_handle(&entry)?;
                Ok((Some(entry), lease))
            } else {
                Err(anyhow!("ENOENT: '{rel}' not found"))
            }
        }
    }

    /// Open a regular file in the view and acquire an open-handle lease on its backing layer.
    /// Returns `Ok(None)` if the file is staged in upper (not backed by a vault layer),
    /// or `Ok(Some(guard))` holding a lease on the layer in `LayerCache`.
    pub fn open_file(&self, path: &str) -> Result<Option<LayerHandleGuard>> {
        self.open_file_entry(path).map(|(_, lease)| lease)
    }

    /// Open a regular file in the view honoring requested open flags (e.g. `O_RDONLY`, `O_WRONLY`, `O_RDWR`,
    /// `O_DIRECT` / `VFS_O_DIRECT`, `O_SYNC`).
    /// - For upper regular files: user I/O passes through to the host filesystem. Regular files remain
    ///   buffered by the host OS buffer cache by default, unless the user explicitly requested Direct-I/O.
    /// - For lower files: the underlying tar ball archive layer is read with unbuffered Direct-I/O
    ///   (preventing OS cache pollution), and an open-handle lease is held on the layer.
    ///   Opening with write flags automatically triggers full-file copy-up to `upper/`.
    pub fn open_file_with_flags(&self, path: &str, flags: i32) -> Result<VfsFileHandle> {
        let rel = normalize_rel_path(path);
        validate_rel_path(&rel)?;

        let is_write = (flags & libc::O_ACCMODE) == libc::O_WRONLY || (flags & libc::O_ACCMODE) == libc::O_RDWR;
        let is_direct = {
            #[cfg(target_os = "linux")]
            {
                (flags & (libc::O_DIRECT | VFS_O_DIRECT)) != 0
            }
            #[cfg(not(target_os = "linux"))]
            {
                (flags & VFS_O_DIRECT) != 0
            }
        };

        if is_write {
            self.write(&rel, 0, &[])?;
        }

        let guard = self.inner.lock_checked()?;
        if let Some(dirty) = guard.wal.dirty.get(&rel) {
            match dirty {
                DirtyEntry::Whiteout { .. } => Err(anyhow!("ENOENT: '{rel}' is deleted")),
                DirtyEntry::StagedFile { staging_file_name, .. } => {
                    let mut opts = fs::OpenOptions::new();
                    opts.read((flags & libc::O_ACCMODE) != libc::O_WRONLY);
                    opts.write((flags & libc::O_ACCMODE) != libc::O_RDONLY);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let f = opts.open(self.upper_file_path(staging_file_name))?;
                    if is_direct {
                        tarfs_tar::set_direct_io(&f)?;
                    }
                    let writable_guard = if is_write {
                        Some(self.writable_tracker.acquire())
                    } else {
                        None
                    };
                    Ok(VfsFileHandle {
                        path: rel,
                        flags,
                        upper_file: Some(f),
                        lower_entry: None,
                        lower_lease: None,
                        _writable_guard: writable_guard,
                    })
                }
                DirtyEntry::MetadataOnlyFile { entry } => {
                    if is_write {
                        drop(guard);
                        self.write(&rel, 0, &[])?;
                        return self.open_file_with_flags(&rel, flags);
                    }
                    let lease = self.tar_reader.open_handle(entry)?;
                    Ok(VfsFileHandle {
                        path: rel,
                        flags,
                        upper_file: None,
                        lower_entry: Some(entry.clone()),
                        lower_lease: lease,
                        _writable_guard: None,
                    })
                }
                _ => Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
            }
        } else {
            if let Some(ref frozen) = guard.frozen_overlay {
                if let Some(frozen_entry) = frozen.dirty.get(&rel) {
                    match frozen_entry {
                        DirtyEntry::Whiteout { .. } => {
                            return Err(anyhow!("ENOENT: '{rel}' is deleted"));
                        }
                        DirtyEntry::StagedFile { staging_file_name, .. } => {
                            let mut opts = fs::OpenOptions::new();
                            opts.read(true);
                            opts.write(false);
                            let f = opts.open(frozen.frozen_dir.join(staging_file_name))?;
                            return Ok(VfsFileHandle {
                                path: rel,
                                flags,
                                upper_file: Some(f),
                                lower_entry: None,
                                lower_lease: None,
                                _writable_guard: None,
                            });
                        }
                        DirtyEntry::MetadataOnlyFile { entry } => {
                            let lease = self.tar_reader.open_handle(entry)?;
                            return Ok(VfsFileHandle {
                                path: rel,
                                flags,
                                upper_file: None,
                                lower_entry: Some(entry.clone()),
                                lower_lease: lease,
                                _writable_guard: None,
                            });
                        }
                        _ => return Err(anyhow!("EISDIR: '{rel}' is not a regular file")),
                    }
                }
            }
        if let Some(anc) = Self::is_ancestor_whited_out(&guard, &rel) {
            return Err(anyhow!("ENOENT: Ancestor '{anc}' is deleted"));
        }
            if let Some(entry) = guard.composite.get_entry(&rel)? {
                if entry.kind != EntryKind::File {
                    return Err(anyhow!("EISDIR: '{rel}' is not a regular file"));
                }
                if is_write {
                    drop(guard);
                    self.write(&rel, 0, &[])?;
                    return self.open_file_with_flags(&rel, flags);
                }
                let lease = self.tar_reader.open_handle(&entry)?;
                Ok(VfsFileHandle {
                    path: rel,
                    flags,
                    upper_file: None,
                    lower_entry: Some(entry),
                    lower_lease: lease,
                    _writable_guard: None,
                })
            } else {
                Err(anyhow!("ENOENT: '{rel}' not found"))
            }
        }
    }
}
