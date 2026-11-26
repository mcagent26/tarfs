//! Zero-re-encryption compaction of `.tar` layers.

use anyhow::{ anyhow, Context, Result };
use std::collections::{ HashMap, HashSet };
use std::fs::File;
use std::io::{ Cursor, Read, Seek, SeekFrom, Write };
use std::path::Path;
use tar::{ Builder, Header };
use tarfs_crypto::{ FileId, MasterKey };

use crate::blob::{ blob_tar_name, check_blob_header, META_ENTRY_NAME };
use crate::fsutil::{
    atomic_write,
    cleanup_on_err,
    commit_temp,
    create_dir_all_private,
    create_new_data_file,
    open_data_file,
    temp_sibling,
};
use crate::index::seal_index;
use crate::types::{ EntryKind, LayerEntry, LayerIndex };
use crate::validate::{ validate_entry, validate_id, validate_index, validate_rfc3339_timestamp, TAR_BLOCK };

/// Merges the live entries of a view into a single new root layer by copying the raw encrypted
/// byte range of each live blob (`blobs/<file_id>.enc`) from its source `.tar` into the new
/// `.tar`, **without decrypting or re-encrypting** payloads. Only `blob_layer_id`/`tar_offset`
/// change in the new index.
///
/// * Whiteout entries are dropped; dead blobs (overwritten/deleted) are never copied.
/// * Several paths that reference the same blob (renames, cross-layer references) share one copy.
/// * Every source range is verified against its blob header before copying, so malformed offsets
///   fail the whole compaction instead of copying unrelated bytes.
/// * Crash-safe and non-destructive: the new layer is staged in a temp file, synced and renamed
///   (never over an existing layer); source layers are never modified or deleted here.
///
/// The result is a *root* layer (`parents == []`): history before it is collapsed. Use
/// `plan_layer_retention` to see which other layers are still referenced by branches.
pub fn compact_layers_zero_reencrypt(
    vault_dir: &Path,
    master_key: &MasterKey,
    new_layer_id: &str,
    view_name: &str,
    created_at: &str,
    live_entries: Vec<LayerEntry>,
) -> Result<LayerIndex> {
    compact_layers_with_parents(
        vault_dir,
        master_key,
        new_layer_id,
        Vec::new(),
        view_name,
        "Compacted base layer",
        created_at,
        live_entries,
    )
}

/// Compact a contiguous chain of layers into a single new layer with explicit `parents`.
///
/// When `parents` is empty, whiteout entries are dropped (producing a self-contained root layer).
/// When `parents` is non-empty, whiteout entries are preserved so deletions relative to `parents`
/// remain effective. Raw encrypted blobs are copied zero-reencryption from their source `.tar`s.
pub fn compact_layers_with_parents(
    vault_dir: &Path,
    master_key: &MasterKey,
    new_layer_id: &str,
    parents: Vec<String>,
    view_name: &str,
    message: &str,
    created_at: &str,
    live_entries: Vec<LayerEntry>,
) -> Result<LayerIndex> {
    validate_id("layer id", new_layer_id)?;
    validate_id("view name", view_name)?;
    for p in &parents {
        validate_id("parent layer id", p)?;
    }
    validate_rfc3339_timestamp("created_at", created_at)?;
    let layers_dir = vault_dir.join("layers");
    create_dir_all_private(&layers_dir)?;
    let new_tar_path = layers_dir.join(format!("{new_layer_id}.tar"));
    let new_idx_path = layers_dir.join(format!("{new_layer_id}.idx.enc"));
    if new_tar_path.exists() || new_idx_path.exists() {
        return Err(anyhow!("Layer {new_layer_id} already exists; layers are immutable"));
    }

    let tmp_tar = temp_sibling(&new_tar_path);
    let built = build_compacted(
        &layers_dir,
        &tmp_tar,
        master_key,
        new_layer_id,
        parents,
        view_name,
        message,
        created_at,
        live_entries,
    );
    let (index, enc) = cleanup_on_err(built, &[&tmp_tar])?;

    commit_temp(&tmp_tar, &new_tar_path, false)?;
    atomic_write(&new_idx_path, &enc)?;
    Ok(index)
}

fn build_compacted(
    layers_dir: &Path,
    tmp_tar: &Path,
    master_key: &MasterKey,
    new_layer_id: &str,
    parents: Vec<String>,
    view_name: &str,
    message: &str,
    created_at: &str,
    live_entries: Vec<LayerEntry>,
) -> Result<(LayerIndex, Vec<u8>)> {
    let mut builder = Builder::new(create_new_data_file(tmp_tar)?);
    let mut sources: HashMap<String, File> = HashMap::new();
    let mut copied: HashMap<(String, FileId, u64), u64> = HashMap::new();
    let mut seen_paths = HashSet::new();
    let mut compacted_entries = Vec::with_capacity(live_entries.len());
    let drop_whiteouts = parents.is_empty();

    for mut entry in live_entries {
        if entry.kind == EntryKind::Whiteout && drop_whiteouts {
            continue;
        }
        validate_entry(&entry)?;
        if !seen_paths.insert(entry.path.clone()) {
            return Err(anyhow!("Duplicate live path {:?} passed to compaction", entry.path));
        }

        if entry.kind == EntryKind::File {
            let key = (entry.blob_layer_id.clone(), entry.file_id, entry.tar_offset);
            let new_offset = match copied.get(&key) {
                Some(off) => *off,
                None => {
                    if !sources.contains_key(&entry.blob_layer_id) {
                        let p = layers_dir.join(format!("{}.tar", entry.blob_layer_id));
                        let f = open_data_file(&p).with_context(|| {
                            format!("Failed to open source layer tar {:?} during compaction", p)
                        })?;
                        sources.insert(entry.blob_layer_id.clone(), f);
                    }
                    let src = sources.get_mut(&entry.blob_layer_id).unwrap();
                    check_blob_header(src, entry.tar_offset, entry.tar_length, &entry.file_id)
                        .with_context(|| format!("Cannot compact {:?}", entry.path))?;

                    let mut header = Header::new_ustar();
                    header.set_path(blob_tar_name(&entry.file_id))?;
                    header.set_size(entry.tar_length);
                    header.set_mode(0o600);
                    header.set_uid(0);
                    header.set_gid(0);
                    header.set_mtime(entry.mtime_sec.max(0) as u64);
                    header.set_cksum();

                    let w = builder.get_mut();
                    let header_pos = w.stream_position()?;
                    w.write_all(header.as_bytes())?;
                    src.seek(SeekFrom::Start(entry.tar_offset))?;
                    let n = std::io::copy(&mut src.take(entry.tar_length), &mut *w)?;
                    if n != entry.tar_length {
                        return Err(anyhow!("Short raw copy for {:?}: {n}/{}", entry.path, entry.tar_length));
                    }
                    let pad = ((TAR_BLOCK - n % TAR_BLOCK) % TAR_BLOCK) as usize;
                    w.write_all(&vec![0u8; pad])?;

                    let off = header_pos + TAR_BLOCK;
                    copied.insert(key, off);
                    off
                }
            };
            entry.tar_offset = new_offset;
        }
        entry.blob_layer_id = new_layer_id.to_string();
        compacted_entries.push(entry);
    }

    let compacted_index = LayerIndex {
        layer_id: new_layer_id.to_string(),
        parents,
        view_name: view_name.to_string(),
        message: message.to_string(),
        created_at: created_at.to_string(),
        entries: compacted_entries,
    };
    validate_index(&compacted_index, Some(new_layer_id))?;
    let enc = seal_index(master_key, &compacted_index)?;

    let mut meta_header = Header::new_ustar();
    meta_header.set_path(META_ENTRY_NAME)?;
    meta_header.set_size(enc.len() as u64);
    meta_header.set_mode(0o600);
    meta_header.set_mtime(0);
    meta_header.set_cksum();
    builder.append(&meta_header, Cursor::new(&enc))?;
    builder.finish()?;
    builder.into_inner()?.sync_all()?;
    Ok((compacted_index, enc))
}
