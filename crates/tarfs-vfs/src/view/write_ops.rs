//! Write path: copy-on-write writes, full-file writes, ingest and truncate.

use super::*;

impl TarFsView {
    pub fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<usize> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs/ctl" {
            let cmd = String::from_utf8_lossy(data).trim().to_string();
            self.execute_control_action(&cmd)?;
            return Ok(data.len());
        }
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: .tarfs virtual directory is read-only"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();

        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        let staging_file_name = match guard.wal.dirty.get_mut(&rel) {
            Some(DirtyEntry::StagedFile {
                staging_file_name,
                mtime_sec,
                ..
            }) => {
                *mtime_sec = now;
                staging_file_name.clone()
            }
            Some(DirtyEntry::MetadataOnlyFile { entry }) => {
                let plain = self.tar_reader.read_full_file(entry)?;
                let staging_name = format!("{}.cow", Uuid::new_v4());
                let mut cow_file = tarfs_tar::create_new_data_file(&self.upper_file_path(&staging_name))?;
                cow_file.write_all(&plain)?;
                let mode = entry.mode;
                let uid = entry.uid;
                let gid = entry.gid;
                let xattrs = entry.xattrs.clone();
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::StagedFile {
                        path: rel.clone(),
                        staging_file_name: staging_name.clone(),
                        mode,
                        uid,
                        gid,
                        mtime_sec: now,
                        origin_existed: true,
                        xattrs,
                    },
                );
                staging_name
            }
            _ => {
                if let Some(lower_entry) = guard.composite.get_entry(&rel)? {
                    if lower_entry.kind != EntryKind::File {
                        return Err(anyhow!("EISDIR: '{rel}' is not a regular file"));
                    }
                    let plain = self.tar_reader.read_full_file(&lower_entry)?;
                    let staging_name = format!("{}.cow", Uuid::new_v4());
                    let mut cow_file = tarfs_tar::create_new_data_file(&self.upper_file_path(&staging_name))?;
                    cow_file.write_all(&plain)?;
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::StagedFile {
                            path: rel.clone(),
                            staging_file_name: staging_name.clone(),
                            mode: lower_entry.mode,
                            uid: lower_entry.uid,
                            gid: lower_entry.gid,
                            mtime_sec: now,
                            origin_existed: true,
                            xattrs: lower_entry.xattrs,
                        },
                    );
                    staging_name
                } else {
                    let staging_name = format!("{}.cow", Uuid::new_v4());
                    let _ = tarfs_tar::create_new_data_file(&self.upper_file_path(&staging_name))?;
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::StagedFile {
                            path: rel.clone(),
                            staging_file_name: staging_name.clone(),
                            mode: 0o644,
                            uid: 501,
                            gid: 20,
                            mtime_sec: now,
                            origin_existed: false,
                            xattrs: HashMap::new(),
                        },
                    );
                    staging_name
                }
            }
        };

        let mut f = tarfs_tar::open_data_file_for_write(&self.upper_file_path(&staging_file_name))?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        f.flush()?;

        self.save_wal(&guard.wal)?;
        self.invalidate_attr_cache(&rel);
        Ok(data.len())
    }

    pub fn write_full_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: .tarfs virtual directory is read-only"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();
        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;

        let staging_file_name = match guard.wal.dirty.get_mut(&rel) {
            Some(DirtyEntry::StagedFile {
                staging_file_name,
                mtime_sec,
                ..
            }) => {
                *mtime_sec = now;
                staging_file_name.clone()
            }
            _ => {
                let staging_name = format!("{}.cow", Uuid::new_v4());
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::StagedFile {
                        path: rel.clone(),
                        staging_file_name: staging_name.clone(),
                        mode: 0o644,
                        uid: 501,
                        gid: 20,
                        mtime_sec: now,
                        origin_existed: false,
                        xattrs: HashMap::new(),
                    },
                );
                staging_name
            }
        };

        let mut f = tarfs_tar::open_data_file_for_write(&self.upper_file_path(&staging_file_name))?;
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(data)?;
        f.flush()?;

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    /// Ingest a batch of files directly from disk into VFS CoW upper storage,
    /// streaming in bounded buffers and atomically committing a single WAL update.
    pub fn ingest_files_from_disk(&self, items: &[(&str, &std::path::Path)]) -> Result<()> {
        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();
        for (rel_path, src_disk_path) in items {
            let rel = normalize_rel_path(rel_path);
            if rel == ".tarfs" || rel.starts_with(".tarfs/") {
                continue;
            }
            validate_rel_path(&rel)?;
            self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;

            let src_meta = std::fs::metadata(src_disk_path).ok();
            #[cfg(unix)]
            let disk_mode = {
                use std::os::unix::fs::PermissionsExt;
                src_meta
                    .as_ref()
                    .map(|m| m.permissions().mode() & 0o7777)
                    .unwrap_or(0o644)
            };
            #[cfg(not(unix))]
            let disk_mode = 0o644u32;
            let disk_mtime = src_meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(now);

            let staging_file_name = match guard.wal.dirty.get_mut(&rel) {
                Some(DirtyEntry::StagedFile {
                    staging_file_name,
                    mode,
                    mtime_sec,
                    ..
                }) => {
                    *mode = disk_mode;
                    *mtime_sec = disk_mtime;
                    staging_file_name.clone()
                }
                _ => {
                    let staging_name = format!("{}.cow", Uuid::new_v4());
                    guard.wal.dirty.insert(
                        rel.clone(),
                        DirtyEntry::StagedFile {
                            path: rel.clone(),
                            staging_file_name: staging_name.clone(),
                            mode: disk_mode,
                            uid: 501,
                            gid: 20,
                            mtime_sec: disk_mtime,
                            origin_existed: false,
                            xattrs: HashMap::new(),
                        },
                    );
                    staging_name
                }
            };

            let dest_path = self.upper_file_path(&staging_file_name);
            let mut src = std::fs::File::open(src_disk_path)?;
            let mut dst = tarfs_tar::open_data_file_for_write(&dest_path)?;
            dst.set_len(0)?;
            std::io::copy(&mut src, &mut dst)?;
            dst.flush()?;
        }
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn truncate(&self, path: &str, new_len: u64) -> Result<()> {
        let rel = normalize_rel_path(path);
        self.write(&rel, 0, &[])?;
        let guard = self.inner.lock_checked()?;
        if let Some(DirtyEntry::StagedFile {
            staging_file_name, ..
        }) = guard.wal.dirty.get(&rel)
        {
            let f = tarfs_tar::open_data_file_for_write(&self.upper_file_path(staging_file_name))?;
            f.set_len(new_len)?;
        }
        Ok(())
    }

    pub(super) fn ensure_parent_dirs_unlocked(
        &self,
        guard: &mut ViewInner,
        rel_path: &str,
        now: i64,
    ) -> Result<()> {
        let mut parts: Vec<&str> = rel_path.split('/').collect();
        parts.pop();
        let mut accum = String::new();
        for p in parts {
            if p.is_empty() {
                continue;
            }
            if !accum.is_empty() {
                accum.push('/');
            }
            accum.push_str(p);
            let exists_in_lower = guard.composite.get_entry(&accum)?.is_some();
            let exists_in_upper = matches!(
                guard.wal.dirty.get(&accum),
                Some(DirtyEntry::Directory { .. })
            );
            if !exists_in_lower && !exists_in_upper {
                guard.wal.dirty.insert(
                    accum.clone(),
                    DirtyEntry::Directory {
                        path: accum.clone(),
                        mode: 0o755,
                        uid: 501,
                        gid: 20,
                        mtime_sec: now,
                        xattrs: HashMap::new(),
                    },
                );
            }
        }
        Ok(())
    }
}
