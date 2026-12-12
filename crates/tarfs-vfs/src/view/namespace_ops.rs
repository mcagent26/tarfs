//! Namespace mutations: mkdir, unlink, rmdir, symlink, readlink, chmod, chown and rename.

use super::*;

impl TarFsView {
    pub fn mkdir(&self, path: &str, mode: u32) -> Result<VfsAttr> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("Cannot mkdir on root or .tarfs virtual namespace"));
        }
        validate_rel_path(&rel)?;
        let mut guard = self.inner.lock_checked()?;
        if self.getattr_unlocked(&guard, &rel).is_ok() {
            return Err(anyhow!("EEXIST: File exists: {:?}", rel));
        }
        let now = Utc::now().timestamp();
        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;
        guard.wal.dirty.insert(
            rel.clone(),
            DirtyEntry::Directory {
                path: rel.clone(),
                mode,
                uid: 501,
                gid: 20,
                mtime_sec: now,
                xattrs: HashMap::new(),
            },
        );
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        self.getattr_unlocked(&guard, &rel)
    }

    pub fn unlink(&self, path: &str) -> Result<()> {
        let rel = normalize_rel_path(path);

        if let Some(conflict_sub) = rel.strip_prefix(".tarfs/merge/incoming/") {
            validate_rel_path(conflict_sub)?;
            let mut guard = self.inner.lock_checked()?;
            if let Some(conflict) = guard.wal.conflicts.remove(conflict_sub) {
                let prev_dirty = guard.wal.dirty.get(conflict_sub).cloned();
                if prev_dirty.is_none() {
                    if let Some(ref loc) = conflict.local_entry {
                        guard.wal.dirty.insert(
                            conflict_sub.to_string(),
                            DirtyEntry::MetadataOnlyFile { entry: loc.clone() },
                        );
                    }
                }
                if let Err(e) = self.save_wal(&guard.wal) {
                    // Restore in-memory state on failed WAL write to avoid split-brain with disk WAL
                    guard.wal.conflicts.insert(conflict_sub.to_string(), conflict);
                    match prev_dirty {
                        Some(d) => guard.wal.dirty.insert(conflict_sub.to_string(), d),
                        None => guard.wal.dirty.remove(conflict_sub),
                    };
                    return Err(e);
                }
                self.invalidate_attr_cache(conflict_sub);
                return Ok(());
            } else {
                return Err(anyhow!("ENOENT: No active conflict for '{conflict_sub}'"));
            }
        }

        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot unlink virtual control files"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();

        let lower_entry = guard.composite.get_entry(&rel)?;
        let frozen_entry = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&rel).cloned());
        let frozen_exists = frozen_entry
            .as_ref()
            .is_some_and(|e| !matches!(e, DirtyEntry::Whiteout { .. }));
        let was_dirty = guard.wal.dirty.remove(&rel);

        let is_dir = match &was_dirty {
            Some(DirtyEntry::Directory { .. }) => true,
            Some(_) => false,
            None => match &frozen_entry {
                Some(DirtyEntry::Directory { .. }) => true,
                Some(_) => false,
                None => lower_entry.as_ref().map(|e| e.kind == EntryKind::Directory).unwrap_or(false),
            },
        };
        if is_dir {
            if let Some(w) = was_dirty {
                guard.wal.dirty.insert(rel.clone(), w);
            }
            return Err(anyhow!("EISDIR: Cannot unlink a directory, use rmdir: {:?}", rel));
        }

        let missing_in_frozen = matches!(frozen_entry, Some(DirtyEntry::Whiteout { .. }))
            || (frozen_entry.is_none() && lower_entry.is_none());
        if matches!(was_dirty, Some(DirtyEntry::Whiteout { .. }))
            || (was_dirty.is_none() && missing_in_frozen)
        {
            if let Some(w) = was_dirty {
                guard.wal.dirty.insert(rel.clone(), w);
            }
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        if let Some(DirtyEntry::StagedFile { staging_file_name, .. }) = was_dirty {
            let _ = fs::remove_file(self.upper_file_path(&staging_file_name));
        }

        if frozen_exists || (frozen_entry.is_none() && lower_entry.is_some()) {
            guard.wal.dirty.insert(
                rel.clone(),
                DirtyEntry::Whiteout {
                    path: rel,
                    mtime_sec: now,
                },
            );
        }
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn rmdir(&self, path: &str) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("Cannot rmdir root or .tarfs virtual namespace"));
        }
        validate_rel_path(&rel)?;

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();

        let exists_in_dirty = guard.wal.dirty.get(&rel);
        let exists_in_frozen = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&rel));
        let exists_in_lower = guard.composite.get_entry(&rel)?;

        let is_dir = match exists_in_dirty {
            Some(DirtyEntry::Whiteout { .. }) => return Err(anyhow!("ENOENT: Path '{rel}' is deleted")),
            Some(DirtyEntry::Directory { .. }) => true,
            Some(_) => return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory")),
            None => match exists_in_frozen {
                Some(DirtyEntry::Whiteout { .. }) => return Err(anyhow!("ENOENT: Path '{rel}' is deleted")),
                Some(DirtyEntry::Directory { .. }) => true,
                Some(_) => return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory")),
                None => match exists_in_lower.as_ref() {
                    Some(entry) if entry.kind == EntryKind::Directory => true,
                    Some(_) => return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory")),
                    None => return Err(anyhow!("ENOENT: Path '{rel}' not found")),
                },
            },
        };
        if !is_dir {
            return Err(anyhow!("ENOTDIR: Path '{rel}' is not a directory"));
        }

        let mut child_names = BTreeSet::new();
        for entry in guard.composite.list_children(&rel)? {
            let (_, name) = split_parent_name(&entry.path);
            child_names.insert(name);
        }
        if let Some(ref frozen) = guard.frozen_overlay {
            for (frozen_path, frozen_entry) in &frozen.dirty {
                let (parent, name) = split_parent_name(frozen_path);
                if parent == rel {
                    if matches!(frozen_entry, DirtyEntry::Whiteout { .. }) {
                        child_names.remove(&name);
                    } else {
                        child_names.insert(name);
                    }
                }
            }
        }
        for (dirty_path, dirty_entry) in &guard.wal.dirty {
            let (parent, name) = split_parent_name(dirty_path);
            if parent == rel {
                if matches!(dirty_entry, DirtyEntry::Whiteout { .. }) {
                    child_names.remove(&name);
                } else {
                    child_names.insert(name);
                }
            }
        }
        if !child_names.is_empty() {
            return Err(anyhow!("ENOTEMPTY: Directory '{rel}' is not empty"));
        }

        let existed_below = exists_in_frozen
            .is_some_and(|e| !matches!(e, DirtyEntry::Whiteout { .. }))
            || (exists_in_frozen.is_none() && exists_in_lower.is_some());
        guard.wal.dirty.remove(&rel);
        if existed_below {
            guard.wal.dirty.insert(
                rel.clone(),
                DirtyEntry::Whiteout {
                    path: rel,
                    mtime_sec: now,
                },
            );
        }
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn symlink(&self, target: &str, link_path: &str) -> Result<VfsAttr> {
        let rel = normalize_rel_path(link_path);
        if rel.is_empty() || rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("Cannot create symlink at root or inside .tarfs"));
        }
        validate_rel_path(&rel)?;
        if target.is_empty() {
            return Err(anyhow!("Symlink target cannot be empty"));
        }

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();

        if let Some(dirty) = guard.wal.dirty.get(&rel) {
            if !matches!(dirty, DirtyEntry::Whiteout { .. }) {
                return Err(anyhow!("EEXIST: File exists '{rel}'"));
            }
        } else if let Some(frozen_dirty) = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&rel))
        {
            if !matches!(frozen_dirty, DirtyEntry::Whiteout { .. }) {
                return Err(anyhow!("EEXIST: File exists '{rel}'"));
            }
        } else if guard.composite.get_entry(&rel)?.is_some() {
            return Err(anyhow!("EEXIST: File exists '{rel}'"));
        }

        self.ensure_parent_dirs_unlocked(&mut guard, &rel, now)?;
        guard.wal.dirty.insert(
            rel.clone(),
            DirtyEntry::Symlink {
                path: rel.clone(),
                target: target.to_string(),
                uid: 501,
                gid: 20,
                mtime_sec: now,
            },
        );
        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        self.getattr_unlocked(&guard, &rel)
    }

    pub fn readlink(&self, path: &str) -> Result<String> {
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
                DirtyEntry::Whiteout { .. } => return Err(anyhow!("ENOENT: Path '{rel}' is deleted")),
                DirtyEntry::Symlink { target, .. } => return Ok(target.clone()),
                _ => return Err(anyhow!("EINVAL: Path '{rel}' is not a symlink")),
            }
        }

        if let Some(entry) = guard.composite.get_entry(&rel)? {
            if entry.kind == EntryKind::Symlink {
                return entry
                    .symlink_target
                    .ok_or_else(|| anyhow!("Symlink entry '{rel}' missing target"));
            }
            return Err(anyhow!("EINVAL: Path '{rel}' is not a symlink"));
        }

        Err(anyhow!("ENOENT: Path '{rel}' not found"))
    }

    pub fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot chmod .tarfs virtual namespace"));
        }
        if !rel.is_empty() {
            validate_rel_path(&rel)?;
        }
        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        if let Some(dirty) = guard.wal.dirty.get_mut(&rel) {
            match dirty {
                DirtyEntry::StagedFile {
                    mode: ref mut m,
                    mtime_sec,
                    ..
                } => {
                    *m = mode;
                    *mtime_sec = now;
                }
                DirtyEntry::MetadataOnlyFile { ref mut entry } => {
                    entry.mode = mode;
                    entry.mtime_sec = now;
                }
                DirtyEntry::Directory {
                    mode: ref mut m,
                    mtime_sec,
                    ..
                } => {
                    *m = mode;
                    *mtime_sec = now;
                }
                DirtyEntry::Symlink { .. } => return Ok(()),
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
            }
        } else if let Some(mut lower_entry) = guard.composite.get_entry(&rel)? {
            if lower_entry.kind == EntryKind::Directory {
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::Directory {
                        path: rel.clone(),
                        mode,
                        uid: lower_entry.uid,
                        gid: lower_entry.gid,
                        mtime_sec: now,
                        xattrs: lower_entry.xattrs,
                    },
                );
            } else if lower_entry.kind == EntryKind::Symlink {
                return Ok(());
            } else {
                lower_entry.mode = mode;
                lower_entry.mtime_sec = now;
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::MetadataOnlyFile { entry: lower_entry },
                );
            }
        } else {
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn chown(&self, path: &str, uid: u32, gid: u32) -> Result<()> {
        let rel = normalize_rel_path(path);
        if rel == ".tarfs" || rel.starts_with(".tarfs/") {
            return Err(anyhow!("EACCES: Cannot chown .tarfs virtual namespace"));
        }
        if !rel.is_empty() {
            validate_rel_path(&rel)?;
        }
        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();
        self.promote_frozen_entry_for_mutation(&mut guard, &rel)?;

        if let Some(dirty) = guard.wal.dirty.get_mut(&rel) {
            match dirty {
                DirtyEntry::StagedFile {
                    uid: ref mut u,
                    gid: ref mut g,
                    mtime_sec,
                    ..
                } => {
                    *u = uid;
                    *g = gid;
                    *mtime_sec = now;
                }
                DirtyEntry::MetadataOnlyFile { ref mut entry } => {
                    entry.uid = uid;
                    entry.gid = gid;
                    entry.mtime_sec = now;
                }
                DirtyEntry::Directory {
                    uid: ref mut u,
                    gid: ref mut g,
                    mtime_sec,
                    ..
                } => {
                    *u = uid;
                    *g = gid;
                    *mtime_sec = now;
                }
                DirtyEntry::Symlink {
                    uid: ref mut u,
                    gid: ref mut g,
                    mtime_sec,
                    ..
                } => {
                    *u = uid;
                    *g = gid;
                    *mtime_sec = now;
                }
                DirtyEntry::Whiteout { .. } => {
                    return Err(anyhow!("ENOENT: Path '{rel}' is deleted"));
                }
            }
        } else if let Some(mut lower_entry) = guard.composite.get_entry(&rel)? {
            if lower_entry.kind == EntryKind::Directory {
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::Directory {
                        path: rel.clone(),
                        mode: lower_entry.mode,
                        uid,
                        gid,
                        mtime_sec: now,
                        xattrs: lower_entry.xattrs,
                    },
                );
            } else {
                lower_entry.uid = uid;
                lower_entry.gid = gid;
                lower_entry.mtime_sec = now;
                guard.wal.dirty.insert(
                    rel.clone(),
                    DirtyEntry::MetadataOnlyFile { entry: lower_entry },
                );
            }
        } else {
            return Err(anyhow!("ENOENT: Path '{rel}' not found"));
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }

    pub fn rename(&self, src_path: &str, dst_path: &str) -> Result<()> {
        let src = normalize_rel_path(src_path);
        let dst = normalize_rel_path(dst_path);
        if src.is_empty() || dst.is_empty() {
            return Err(anyhow!("Cannot rename root path"));
        }
        if src == dst {
            return Ok(());
        }
        if src == ".tarfs"
            || src.starts_with(".tarfs/")
            || dst == ".tarfs"
            || dst.starts_with(".tarfs/")
        {
            return Err(anyhow!("EACCES: Cannot rename .tarfs virtual namespace paths"));
        }
        validate_rel_path(&src)?;
        validate_rel_path(&dst)?;

        let mut guard = self.inner.lock_checked()?;
        let now = Utc::now().timestamp();

        let src_dirty = guard.wal.dirty.get(&src);
        let src_frozen = guard
            .frozen_overlay
            .as_ref()
            .and_then(|f| f.dirty.get(&src).cloned());
        let src_existed_in_frozen = src_frozen
            .as_ref()
            .is_some_and(|e| !matches!(e, DirtyEntry::Whiteout { .. }));
        let src_lower = guard.composite.get_entry(&src)?;
        let src_existed_below =
            src_existed_in_frozen || (src_frozen.is_none() && src_lower.is_some());
        let is_src_dir = match src_dirty {
            Some(DirtyEntry::Whiteout { .. }) => return Err(anyhow!("ENOENT: '{src}' is deleted")),
            Some(DirtyEntry::Directory { .. }) => true,
            Some(_) => false,
            None => match &src_frozen {
                Some(DirtyEntry::Whiteout { .. }) => {
                    return Err(anyhow!("ENOENT: '{src}' is deleted"));
                }
                Some(DirtyEntry::Directory { .. }) => true,
                Some(_) => false,
                None => match &src_lower {
                    Some(entry) if entry.kind == EntryKind::Directory => true,
                    Some(_) => false,
                    None => return Err(anyhow!("ENOENT: Source '{src}' not found")),
                },
            },
        };

        let dst_attr = self.getattr_unlocked(&guard, &dst);

        if is_src_dir {
            if dst.starts_with(&format!("{src}/")) {
                return Err(anyhow!("EINVAL: Cannot rename directory into a subdirectory of itself"));
            }
            if let Ok(attr) = dst_attr {
                if attr.kind != EntryKind::Directory {
                    return Err(anyhow!("ENOTDIR: Cannot overwrite non-directory with directory"));
                }
                let mut child_names = BTreeSet::new();
                for entry in guard.composite.list_children(&dst)? {
                    let (_, name) = split_parent_name(&entry.path);
                    child_names.insert(name);
                }
                if let Some(ref frozen) = guard.frozen_overlay {
                    for (frozen_path, frozen_entry) in &frozen.dirty {
                        let (parent, name) = split_parent_name(frozen_path);
                        if parent == dst {
                            if matches!(frozen_entry, DirtyEntry::Whiteout { .. }) {
                                child_names.remove(&name);
                            } else {
                                child_names.insert(name);
                            }
                        }
                    }
                }
                for (dirty_path, dirty_entry) in &guard.wal.dirty {
                    let (parent, name) = split_parent_name(dirty_path);
                    if parent == dst {
                        if matches!(dirty_entry, DirtyEntry::Whiteout { .. }) {
                            child_names.remove(&name);
                        } else {
                            child_names.insert(name);
                        }
                    }
                }
                if !child_names.is_empty() {
                    return Err(anyhow!("ENOTEMPTY: Destination directory is not empty"));
                }
            }
        } else if let Ok(attr) = dst_attr {
            if attr.kind == EntryKind::Directory {
                return Err(anyhow!("EISDIR: Cannot overwrite directory with non-directory"));
            }
        }

        self.ensure_parent_dirs_unlocked(&mut guard, &dst, now)?;

        if is_src_dir {
            let src_prefix = format!("{src}/");
            let dst_prefix = format!("{dst}/");

            // Promote any frozen_overlay descendants under src/ not yet in wal.dirty so they move to dst/
            let frozen_descendants: Vec<String> = guard
                .frozen_overlay
                .as_ref()
                .map(|f| {
                    f.dirty
                        .keys()
                        .filter(|k| k.starts_with(&src_prefix) && !guard.wal.dirty.contains_key(*k))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            for fk in frozen_descendants {
                self.promote_frozen_entry_for_mutation(&mut guard, &fk)?;
            }

            let dirty_keys: Vec<String> = guard
                .wal
                .dirty
                .keys()
                .filter(|k| k.starts_with(&src_prefix))
                .cloned()
                .collect();
            let mut migrated_dirty = Vec::new();
            for k in dirty_keys {
                let dirty = guard.wal.dirty.remove(&k).unwrap();
                let suffix = &k[src_prefix.len()..];
                let new_path = format!("{dst_prefix}{suffix}");
                let moved_entry = match dirty {
                    DirtyEntry::StagedFile {
                        staging_file_name,
                        mode,
                        uid,
                        gid,
                        origin_existed,
                        xattrs,
                        ..
                    } => {
                        let dst_in_lower = guard.composite.get_entry(&new_path)?.is_some();
                        DirtyEntry::StagedFile {
                            path: new_path.clone(),
                            staging_file_name,
                            mode,
                            uid,
                            gid,
                            mtime_sec: now,
                            origin_existed: origin_existed || dst_in_lower,
                            xattrs,
                        }
                    }
                    DirtyEntry::MetadataOnlyFile { mut entry } => {
                        entry.path = new_path.clone();
                        entry.mtime_sec = now;
                        DirtyEntry::MetadataOnlyFile { entry }
                    }
                    DirtyEntry::Directory {
                        mode,
                        uid,
                        gid,
                        xattrs,
                        ..
                    } => DirtyEntry::Directory {
                        path: new_path.clone(),
                        mode,
                        uid,
                        gid,
                        mtime_sec: now,
                        xattrs,
                    },
                    DirtyEntry::Symlink {
                        target, uid, gid, ..
                    } => DirtyEntry::Symlink {
                        path: new_path.clone(),
                        target,
                        uid,
                        gid,
                        mtime_sec: now,
                    },
                    DirtyEntry::Whiteout { .. } => DirtyEntry::Whiteout {
                        path: new_path.clone(),
                        mtime_sec: now,
                    },
                };
                migrated_dirty.push((new_path, moved_entry));
            }
            for (new_path, moved_entry) in migrated_dirty {
                guard.wal.dirty.insert(new_path, moved_entry);
            }

            let lower_descendants = guard.composite.list_descendants(&src)?;
            for lower_entry in lower_descendants {
                let suffix = &lower_entry.path[src_prefix.len()..];
                let new_path = format!("{dst_prefix}{suffix}");
                if !guard.wal.dirty.contains_key(&new_path) {
                    match lower_entry.kind {
                        EntryKind::Directory => {
                            guard.wal.dirty.insert(
                                new_path.clone(),
                                DirtyEntry::Directory {
                                    path: new_path,
                                    mode: lower_entry.mode,
                                    uid: lower_entry.uid,
                                    gid: lower_entry.gid,
                                    mtime_sec: now,
                                    xattrs: lower_entry.xattrs,
                                },
                            );
                        }
                        EntryKind::Symlink => {
                            guard.wal.dirty.insert(
                                new_path.clone(),
                                DirtyEntry::Symlink {
                                    path: new_path,
                                    target: lower_entry.symlink_target.unwrap_or_default(),
                                    uid: lower_entry.uid,
                                    gid: lower_entry.gid,
                                    mtime_sec: now,
                                },
                            );
                        }
                        EntryKind::File => {
                            let mut entry = lower_entry;
                            entry.path = new_path.clone();
                            entry.mtime_sec = now;
                            guard.wal.dirty.insert(
                                new_path,
                                DirtyEntry::MetadataOnlyFile { entry },
                            );
                        }
                        EntryKind::Whiteout => {}
                    }
                }
            }

            let src_dirty_root = match guard.wal.dirty.remove(&src) {
                Some(d) => Some(d),
                None => src_frozen.clone(),
            };
            let moved_root = match src_dirty_root {
                Some(DirtyEntry::Directory {
                    mode,
                    uid,
                    gid,
                    xattrs,
                    ..
                }) => DirtyEntry::Directory {
                    path: dst.clone(),
                    mode,
                    uid,
                    gid,
                    mtime_sec: now,
                    xattrs,
                },
                _ => {
                    let entry = src_lower.as_ref().unwrap();
                    DirtyEntry::Directory {
                        path: dst.clone(),
                        mode: entry.mode,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime_sec: now,
                        xattrs: entry.xattrs.clone(),
                    }
                }
            };
            guard.wal.dirty.insert(dst, moved_root);

            if src_existed_below {
                guard.wal.dirty.insert(
                    src.clone(),
                    DirtyEntry::Whiteout {
                        path: src,
                        mtime_sec: now,
                    },
                );
            }
        } else {
            self.promote_frozen_entry_for_mutation(&mut guard, &src)?;
            if let Some(dirty) = guard.wal.dirty.remove(&src) {
                let moved = match dirty {
                    DirtyEntry::StagedFile {
                        staging_file_name,
                        mode,
                        uid,
                        gid,
                        xattrs,
                        ..
                    } => {
                        let dst_in_lower = guard.composite.get_entry(&dst)?.is_some();
                        DirtyEntry::StagedFile {
                            path: dst.clone(),
                            staging_file_name,
                            mode,
                            uid,
                            gid,
                            mtime_sec: now,
                            origin_existed: dst_in_lower,
                            xattrs,
                        }
                    }
                    DirtyEntry::MetadataOnlyFile { mut entry } => {
                        entry.path = dst.clone();
                        entry.mtime_sec = now;
                        DirtyEntry::MetadataOnlyFile { entry }
                    }
                    DirtyEntry::Symlink {
                        target,
                        uid,
                        gid,
                        ..
                    } => DirtyEntry::Symlink {
                        path: dst.clone(),
                        target,
                        uid,
                        gid,
                        mtime_sec: now,
                    },
                    DirtyEntry::Directory { .. } => unreachable!(),
                    DirtyEntry::Whiteout { .. } => {
                        return Err(anyhow!("ENOENT: '{src}' is deleted"));
                    }
                };
                guard.wal.dirty.insert(dst, moved);
            } else if let Some(mut lower_entry) = src_lower {
                lower_entry.path = dst.clone();
                lower_entry.mtime_sec = now;
                guard
                    .wal
                    .dirty
                    .insert(dst, DirtyEntry::MetadataOnlyFile { entry: lower_entry });
            }

            if src_existed_below {
                guard.wal.dirty.insert(
                    src.clone(),
                    DirtyEntry::Whiteout {
                        path: src,
                        mtime_sec: now,
                    },
                );
            }
        }

        self.save_wal(&guard.wal)?;
        self.clear_attr_cache();
        Ok(())
    }
}
