//! Encrypted local CoW stash for offline unmount without leaving plaintext on disk.

use tarfs_crypto::sync::MutexExt;
use anyhow::{Context, Result};
use chrono::Utc;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use tarfs_crypto::decrypt_range_at;
use tarfs_tar::fsutil::{
    atomic_write, cleanup_on_err, commit_temp, create_dir_all_private, create_new_data_file,
    create_new_private, open_data_file, temp_sibling,
};
use tarfs_tar::index::open_index;
use tarfs_tar::types::EntryKind;
use tarfs_tar::writer::write_layer_tar_to_writer;
use uuid::Uuid;

use crate::types::DirtyEntry;
use crate::view::TarFsView;

const STASH_LAYER_ID: &str = "stash";
const STASH_CHUNK_READ: usize = 1024 * 1024;

impl TarFsView {
    pub(crate) fn stash_tar_path(&self) -> PathBuf {
        self.cache_dir.join("stash.tar")
    }

    pub(crate) fn stash_idx_path(&self) -> PathBuf {
        self.cache_dir.join("stash.idx.enc")
    }

    pub fn has_local_stash(&self) -> bool {
        self.stash_idx_path().exists() && self.stash_tar_path().exists()
    }

    /// Seal all uncommitted CoW dirty entries into an AEAD-encrypted local delta stash
    /// (`stash.tar` + `stash.idx.enc`) and remove plaintext staging/WAL files.
    pub fn seal_dirty_to_stash(&self) -> Result<usize> {
        let mut guard = self.inner.lock_checked()?;
        if guard.wal.dirty.is_empty() {
            return Ok(0);
        }

        let count = guard.wal.dirty.len();
        let (items, _, _) = self.build_layer_items_from_dirty(&guard.wal.dirty, None);
        let parents: Vec<String> = guard.head.head_layer_id.iter().cloned().collect();
        let now = Utc::now().to_rfc3339();

        create_dir_all_private(&self.cache_dir)?;
        let stash_tar = self.stash_tar_path();
        let stash_idx = self.stash_idx_path();
        let tmp_tar = temp_sibling(&stash_tar);

        let write_res: Result<Vec<u8>> = (|| {
            let mut out = create_new_data_file(&tmp_tar)?;
            let (_idx, idx_enc) = write_layer_tar_to_writer(
                &mut out,
                &self.master_key,
                STASH_LAYER_ID,
                parents,
                &self.view_name,
                "Encrypted offline CoW stash",
                &now,
                items,
                &self.vault_dir,
                None,
            )?;
            out.sync_all()?;
            Ok(idx_enc)
        })();
        let idx_enc = cleanup_on_err(write_res, &[&tmp_tar])?;
        commit_temp(&tmp_tar, &stash_tar, true)?;
        atomic_write(&stash_idx, &idx_enc)?;

        let staged_files: Vec<String> = guard
            .wal
            .dirty
            .values()
            .filter_map(|d| match d {
                DirtyEntry::StagedFile { staging_file_name, .. } => Some(staging_file_name.clone()),
                _ => None,
            })
            .collect();

        guard.wal.dirty.clear();
        self.save_wal(&guard.wal)?;
        for fname in staged_files {
            let _ = fs::remove_file(self.upper_file_path(&fname));
        }
        self.clear_attr_cache();

        eprintln!(
            "tarfs: stashed {} dirty item(s) encrypted locally for view '{}' (base_head={:?})",
            count, self.view_name, guard.head.head_layer_id
        );
        Ok(count)
    }

    /// Decrypt and restore any local encrypted stash (`stash.tar` + `stash.idx.enc`)
    /// back into CoW staging and the WAL.
    pub fn restore_dirty_from_stash(&self) -> Result<usize> {
        let stash_tar = self.stash_tar_path();
        let stash_idx = self.stash_idx_path();
        if !stash_idx.exists() || !stash_tar.exists() {
            return Ok(0);
        }

        let idx_bytes = fs::read(&stash_idx)
            .with_context(|| format!("Failed to read local stash index {:?}", stash_idx))?;
        let idx = open_index(&self.master_key, STASH_LAYER_ID, &idx_bytes)
            .with_context(|| format!("Failed to authenticate local stash index {:?}", stash_idx))?;
        let mut tar_file = open_data_file(&stash_tar)
            .with_context(|| format!("Failed to open local stash archive {:?}", stash_tar))?;

        let upper_dir = self.cache_dir.join("upper");
        create_dir_all_private(&upper_dir)?;

        let mut guard = self.inner.lock_checked()?;
        let mut restored = 0usize;
        let mut created_staging_paths = Vec::new();

        let restore_res: Result<()> = (|| {
            for entry in &idx.entries {
                match entry.kind {
                    EntryKind::File => {
                        if entry.blob_layer_id == STASH_LAYER_ID {
                            let staging_file_name = format!("{}.bin", Uuid::new_v4().simple());
                            let staging_path = self.upper_file_path(&staging_file_name);
                            let mut out = create_new_private(&staging_path)?;
                            created_staging_paths.push(staging_path);

                            let mut off = 0u64;
                            while off < entry.size {
                                let len = ((entry.size - off) as usize).min(STASH_CHUNK_READ);
                                let chunk = decrypt_range_at(
                                    &self.master_key,
                                    &entry.file_id,
                                    &mut tar_file,
                                    entry.tar_offset,
                                    entry.tar_length,
                                    entry.size,
                                    off,
                                    len,
                                )?;
                                out.write_all(&chunk)?;
                                off += chunk.len() as u64;
                            }
                            out.sync_all()?;

                            let origin_existed = guard.composite.get_entry(&entry.path)?.is_some();
                            guard.wal.dirty.insert(
                                entry.path.clone(),
                                DirtyEntry::StagedFile {
                                    path: entry.path.clone(),
                                    staging_file_name,
                                    mode: entry.mode,
                                    uid: entry.uid,
                                    gid: entry.gid,
                                    mtime_sec: entry.mtime_sec,
                                    origin_existed,
                                    xattrs: entry.xattrs.clone(),
                                },
                            );
                        } else {
                            guard.wal.dirty.insert(
                                entry.path.clone(),
                                DirtyEntry::MetadataOnlyFile {
                                    entry: entry.clone(),
                                },
                            );
                        }
                    }
                    EntryKind::Directory => {
                        guard.wal.dirty.insert(
                            entry.path.clone(),
                            DirtyEntry::Directory {
                                path: entry.path.clone(),
                                mode: entry.mode,
                                uid: entry.uid,
                                gid: entry.gid,
                                mtime_sec: entry.mtime_sec,
                                xattrs: entry.xattrs.clone(),
                            },
                        );
                    }
                    EntryKind::Symlink => {
                        let target = entry.symlink_target.clone().unwrap_or_default();
                        guard.wal.dirty.insert(
                            entry.path.clone(),
                            DirtyEntry::Symlink {
                                path: entry.path.clone(),
                                target,
                                uid: entry.uid,
                                gid: entry.gid,
                                mtime_sec: entry.mtime_sec,
                            },
                        );
                    }
                    EntryKind::Whiteout => {
                        guard.wal.dirty.insert(
                            entry.path.clone(),
                            DirtyEntry::Whiteout {
                                path: entry.path.clone(),
                                mtime_sec: entry.mtime_sec,
                            },
                        );
                    }
                }
                restored += 1;
            }
            self.save_wal(&guard.wal)?;
            Ok(())
        })();

        if let Err(e) = restore_res {
            for p in created_staging_paths {
                let _ = fs::remove_file(p);
            }
            return Err(e);
        }

        self.clear_attr_cache();
        let _ = fs::remove_file(&stash_tar);
        let _ = fs::remove_file(&stash_idx);

        eprintln!(
            "tarfs: restored {} stashed dirty item(s) into CoW staging for view '{}'",
            restored, self.view_name
        );
        Ok(restored)
    }
}
