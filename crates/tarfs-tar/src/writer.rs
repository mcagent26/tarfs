//! Incremental `.tar` layer writer (opaque `blobs/<file_id>.enc` USTAR entries).

use anyhow::{ anyhow, Context, Result };
use std::collections::HashMap;
use std::fs::File;
use std::io::{ Cursor, Write };
use std::path::Path;
use tar::{ Builder, Header };
use tarfs_crypto::{ checked_encrypted_stream_size, encrypt_file_stream, generate_file_id, MasterKey };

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
use crate::types::{ EntryKind, LayerEntry, LayerIndex, NewLayerItem };
use crate::validate::{ validate_entry, validate_id, validate_index, validate_rel_path, validate_rfc3339_timestamp, TAR_BLOCK };

fn payload_less(path: String, kind: EntryKind, layer_id: &str) -> LayerEntry {
    LayerEntry {
        path,
        kind,
        mode: 0,
        uid: 0,
        gid: 0,
        size: 0,
        mtime_sec: 0,
        blob_layer_id: layer_id.to_string(),
        tar_offset: 0,
        tar_length: 0,
        file_id: [0u8; 16],
        blake3_hex: String::new(),
        symlink_target: None,
        xattrs: HashMap::new(),
    }
}

/// Write a new immutable layer `layers/<layer_id>.tar` plus its sidecar `layers/<layer_id>.idx.enc`.
///
/// Crash safety: the archive is built in a hidden temp file, `sync_all`'d, and atomically renamed
/// (never over an existing layer); then the sidecar is written atomically. A crash between the two
/// leaves a complete tar whose index is recoverable via `rebuild_index_from_tar`. Failures before
/// commit remove the staged temp file.
///
/// Payloads are streamed directly into the archive (no whole-file buffering): the USTAR header is
/// emitted from the source length, the encrypted stream follows, and the source is rejected if its
/// length changed mid-read. Recorded offsets come from the real file position, not arithmetic.
pub fn write_layer_tar(
    vault_dir: &Path,
    master_key: &MasterKey,
    layer_id: &str,
    parents: Vec<String>,
    view_name: &str,
    message: &str,
    created_at: &str,
    items: Vec<NewLayerItem>,
) -> Result<LayerIndex> {
    validate_id("layer id", layer_id)?;
    validate_id("view name", view_name)?;
    validate_rfc3339_timestamp("created_at", created_at)?;

    let layers_dir = vault_dir.join("layers");
    create_dir_all_private(&layers_dir)?;
    let tar_path = layers_dir.join(format!("{layer_id}.tar"));
    let idx_path = layers_dir.join(format!("{layer_id}.idx.enc"));
    if tar_path.exists() || idx_path.exists() {
        return Err(anyhow!("Layer {layer_id} already exists; layers are immutable"));
    }

    let tmp_tar = temp_sibling(&tar_path);
    let built = (|| -> Result<(LayerIndex, Vec<u8>)> {
        let mut out = create_new_data_file(&tmp_tar)?;
        let res = write_layer_tar_to_writer(
            &mut out,
            master_key,
            layer_id,
            parents,
            view_name,
            message,
            created_at,
            items,
            vault_dir,
            None,
        )?;
        out.sync_all()?;
        Ok(res)
    })();
    let (index, idx_encrypted) = cleanup_on_err(built, &[&tmp_tar])?;

    commit_temp(&tmp_tar, &tar_path, false)?;
    atomic_write(&idx_path, &idx_encrypted)?;
    Ok(index)
}

/// Helper adapter that wraps any `Write` implementation and maintains an accurate
/// byte counter, avoiding requiring `Seek` from streaming/staging writers.
struct CountingWriter<W: Write> {
    inner: W,
    written: u64,
}

impl<W: Write> CountingWriter<W> {
    fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }

    fn position(&self) -> u64 {
        self.written
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written = self.written.checked_add(n as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "Offset overflow in CountingWriter")
        })?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn write_layer_tar_to_writer<W: Write>(
    writer: &mut W,
    master_key: &MasterKey,
    layer_id: &str,
    parents: Vec<String>,
    view_name: &str,
    message: &str,
    created_at: &str,
    items: Vec<NewLayerItem>,
    vault_dir: &Path,
    range_reader: Option<&dyn crate::reader::LayerRangeReader>,
) -> Result<(LayerIndex, Vec<u8>)> {
    validate_id("layer id", layer_id)?;
    validate_id("view name", view_name)?;
    validate_rfc3339_timestamp("created_at", created_at)?;

    let layers_dir = vault_dir.join("layers");
    let counting_writer = CountingWriter::new(writer);
    let mut builder = Builder::new(counting_writer);
    let mut entries = Vec::with_capacity(items.len());

    for item in items {
        match item {
            NewLayerItem::NewFile { path, mode, uid, gid, mtime_sec, source_path, xattrs } => {
                validate_rel_path(&path)?;
                let file_id = generate_file_id();
                let src = File::open(&source_path)
                    .with_context(|| format!("Failed to open staging file {:?}", source_path))?;
                let src_len = src.metadata()?.len();
                let expected_enc = checked_encrypted_stream_size(src_len)?;

                let mut header = Header::new_ustar();
                header.set_path(blob_tar_name(&file_id))?;
                header.set_size(expected_enc);
                header.set_mode(0o600);
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(mtime_sec.max(0) as u64);
                header.set_cksum();

                let w = builder.get_mut();
                let header_pos = w.position();
                if header_pos % TAR_BLOCK != 0 {
                    return Err(anyhow!("Internal error: unaligned tar header at {header_pos}"));
                }
                w.write_all(header.as_bytes())?;
                let data_offset = header_pos + TAR_BLOCK;

                let (enc_len, plain_len, blake3_hex) =
                    encrypt_file_stream(master_key, &file_id, src, &mut *w)?;
                if enc_len != expected_enc || plain_len != src_len {
                    return Err(anyhow!(
                        "Source {:?} changed length while being archived ({src_len} -> {plain_len})",
                        source_path
                    ));
                }
                let pad = ((TAR_BLOCK - enc_len % TAR_BLOCK) % TAR_BLOCK) as usize;
                w.write_all(&vec![0u8; pad])?;
                let end_pos = w.position();
                if end_pos != data_offset + enc_len + pad as u64 {
                    return Err(anyhow!("Internal error: tar position drift while writing {path}"));
                }

                entries.push(LayerEntry {
                    path,
                    kind: EntryKind::File,
                    mode,
                    uid,
                    gid,
                    size: plain_len,
                    mtime_sec,
                    blob_layer_id: layer_id.to_string(),
                    tar_offset: data_offset,
                    tar_length: enc_len,
                    file_id,
                    blake3_hex,
                    symlink_target: None,
                    xattrs,
                });
            }
            NewLayerItem::ExistingBlobFile { entry } => {
                validate_entry(&entry)?;
                if entry.kind != EntryKind::File {
                    return Err(anyhow!("ExistingBlobFile {:?} is not a file entry", entry.path));
                }
                if entry.blob_layer_id == layer_id {
                    return Err(anyhow!(
                        "ExistingBlobFile {:?} cannot reference the layer being written",
                        entry.path
                    ));
                }
                let src_tar = layers_dir.join(format!("{}.tar", entry.blob_layer_id));
                if src_tar.exists() {
                    let mut f = open_data_file(&src_tar).with_context(|| {
                        format!("Referenced blob layer {:?} for {:?} is missing", src_tar, entry.path)
                    })?;
                    check_blob_header(&mut f, entry.tar_offset, entry.tar_length, &entry.file_id)
                        .with_context(|| format!("Invalid blob reference for {:?}", entry.path))?;
                } else if let Some(rr) = range_reader {
                    if entry.tar_offset < TAR_BLOCK || entry.tar_offset % TAR_BLOCK != 0 {
                        return Err(anyhow!("tar_offset {} is not 512-aligned", entry.tar_offset));
                    }
                    let header_bytes = rr.read_layer_range(&entry.blob_layer_id, entry.tar_offset - TAR_BLOCK, 512)?;
                    if header_bytes.len() != 512 {
                        return Err(anyhow!("Incomplete blob header read for {:?}", entry.path));
                    }
                    let mut block = [0u8; 512];
                    block.copy_from_slice(&header_bytes);
                    crate::blob::check_blob_header_block(&block, entry.tar_offset, entry.tar_length, &entry.file_id)
                        .with_context(|| format!("Invalid remote blob reference for {:?}", entry.path))?;
                } else {
                    return Err(anyhow!(
                        "Referenced blob layer {:?} for {:?} is missing and no range reader available",
                        src_tar,
                        entry.path
                    ));
                }
                entries.push(entry);
            }
            NewLayerItem::Directory { path, mode, uid, gid, mtime_sec, xattrs } => {
                let mut e = payload_less(path, EntryKind::Directory, layer_id);
                e.mode = mode;
                e.uid = uid;
                e.gid = gid;
                e.mtime_sec = mtime_sec;
                e.xattrs = xattrs;
                entries.push(e);
            }
            NewLayerItem::Symlink { path, target, uid, gid, mtime_sec } => {
                let mut e = payload_less(path, EntryKind::Symlink, layer_id);
                e.mode = 0o777;
                e.uid = uid;
                e.gid = gid;
                e.mtime_sec = mtime_sec;
                e.size = target.len() as u64;
                e.blake3_hex = blake3::hash(target.as_bytes()).to_hex().to_string();
                e.symlink_target = Some(target);
                entries.push(e);
            }
            NewLayerItem::Whiteout { path, mtime_sec } => {
                let mut e = payload_less(path, EntryKind::Whiteout, layer_id);
                e.mtime_sec = mtime_sec;
                entries.push(e);
            }
        }
    }

    let layer_index = LayerIndex {
        layer_id: layer_id.to_string(),
        parents,
        view_name: view_name.to_string(),
        message: message.to_string(),
        created_at: created_at.to_string(),
        entries,
    };
    validate_index(&layer_index, Some(layer_id))?;
    let idx_encrypted = seal_index(master_key, &layer_index)?;

    let mut meta_header = Header::new_ustar();
    meta_header.set_path(META_ENTRY_NAME)?;
    meta_header.set_size(idx_encrypted.len() as u64);
    meta_header.set_mode(0o600);
    meta_header.set_mtime(0);
    meta_header.set_cksum();
    builder.append(&meta_header, Cursor::new(&idx_encrypted))?;
    builder.finish()?;
    let mut counting = builder.into_inner()?;
    counting.flush()?;
    Ok((layer_index, idx_encrypted))
}
