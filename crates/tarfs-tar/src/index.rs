//! Encrypted per-layer index (`<layer>.idx.enc` / embedded `.tarfs_meta.enc`): seal, open,
//! load, and disaster-recovery rebuild from the `.tar` alone.

use anyhow::{ anyhow, Context, Result };
use bincode::Options;
use std::collections::HashMap;
use std::fs::{ self, File };
use std::io::{ BufReader, Read };
use std::path::Path;
use tar::Archive;
use tarfs_crypto::{ decrypt_metadata_blob, encrypt_metadata_blob, MasterKey };

use crate::blob::{ blob_tar_name, META_ENTRY_NAME };
use crate::fsutil::atomic_write;
use crate::types::{ EntryKind, LayerIndex };
use crate::validate::{ validate_id, validate_index, validate_metadata_size };

fn index_aad(layer_id: &str) -> String {
    format!("tarfs.index.v1:{layer_id}")
}

fn codec() -> impl Options {
    bincode::options().with_fixint_encoding().reject_trailing_bytes()
}

/// Validate that an encrypted index length does not exceed `MAX_METADATA_BYTES` (1 GiB).
pub fn ensure_metadata_size(len: u64, layer_id: &str) -> Result<()> {
    validate_metadata_size(&format!("Encrypted index for {layer_id}"), len)
}

/// Validate and encrypt a layer index with the per-layer `index_key`.
pub fn seal_index(master_key: &MasterKey, index: &LayerIndex) -> Result<Vec<u8>> {
    validate_index(index, None)?;
    let plain = codec().serialize(index)?;
    let subkey = master_key.index_key(&index.layer_id);
    let enc = encrypt_metadata_blob(&subkey, index_aad(&index.layer_id).as_bytes(), &plain)?;
    ensure_metadata_size(enc.len() as u64, &index.layer_id)?;
    Ok(enc)
}

/// Authenticate, decode and validate an encrypted index for `layer_id`.
pub fn open_index(master_key: &MasterKey, layer_id: &str, enc: &[u8]) -> Result<LayerIndex> {
    validate_id("layer id", layer_id)?;
    ensure_metadata_size(enc.len() as u64, layer_id)?;
    let subkey = master_key.index_key(layer_id);
    let plain = decrypt_metadata_blob(&subkey, index_aad(layer_id).as_bytes(), enc)
        .with_context(|| format!("Failed to authenticate index of layer {layer_id}"))?;
    let index: LayerIndex = codec()
        .with_limit(plain.len() as u64)
        .deserialize(&plain)
        .with_context(|| format!("Malformed index payload for layer {layer_id}"))?;
    validate_index(&index, Some(layer_id))?;
    Ok(index)
}

/// Load and decrypt `<layer_id>.idx.enc`. Does **not** fall back to the tar; see
/// [`load_layer_index_with_recovery`].
pub fn load_layer_index(
    vault_dir: &Path,
    master_key: &MasterKey,
    layer_id: &str,
) -> Result<LayerIndex> {
    validate_id("layer id", layer_id)?;
    let idx_path = vault_dir.join("layers").join(format!("{layer_id}.idx.enc"));
    let len = fs::metadata(&idx_path)
        .with_context(|| format!("Failed to stat layer index {:?}", idx_path))?
        .len();
    ensure_metadata_size(len, layer_id)?;
    let enc = fs::read(&idx_path)
        .with_context(|| format!("Failed to read layer index {:?}", idx_path))?;
    open_index(master_key, layer_id, &enc)
}

/// Load the sidecar; if it is missing or fails authentication/validation, rebuild it from the
/// embedded `.tarfs_meta.enc` (rewriting the sidecar). Both failures are reported if recovery fails too.
pub fn load_layer_index_with_recovery(
    vault_dir: &Path,
    master_key: &MasterKey,
    layer_id: &str,
) -> Result<LayerIndex> {
    match load_layer_index(vault_dir, master_key, layer_id) {
        Ok(index) => Ok(index),
        Err(sidecar_err) => rebuild_index_from_tar(vault_dir, master_key, layer_id).map_err(
            |rebuild_err| {
                anyhow!(
                    "Sidecar unusable ({sidecar_err:#}) and tar recovery failed ({rebuild_err:#})"
                )
            },
        ),
    }
}

/// Disaster recovery: reconstruct `<layer_id>.idx.enc` from `<layer_id>.tar` alone.
///
/// The archive must consist of `blobs/<id>.enc` entries followed by exactly one final
/// `.tarfs_meta.enc`. The decrypted index must name this layer and every blob it claims to
/// hold in this tar must match a real tar entry (offset and length). Any mismatch is an error;
/// a partial index is never returned.
pub fn rebuild_index_from_tar(
    vault_dir: &Path,
    master_key: &MasterKey,
    layer_id: &str,
) -> Result<LayerIndex> {
    validate_id("layer id", layer_id)?;
    let tar_path = vault_dir.join("layers").join(format!("{layer_id}.tar"));
    let file = File::open(&tar_path).with_context(|| format!("Failed to open {:?}", tar_path))?;
    let mut archive = Archive::new(BufReader::new(file));

    let mut blobs: HashMap<String, (u64, u64)> = HashMap::new();
    let mut meta: Option<Vec<u8>> = None;
    for entry in archive.entries().context("Unreadable tar archive")? {
        let mut entry = entry.context("Corrupt or truncated tar entry")?;
        if meta.is_some() {
            return Err(anyhow!("Unexpected tar entry after {META_ENTRY_NAME} in {:?}", tar_path));
        }
        let name = entry.path()?.to_string_lossy().into_owned();
        if name == META_ENTRY_NAME {
            let size = entry.size();
            ensure_metadata_size(size, layer_id)?;
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf)?;
            if buf.len() as u64 != size {
                return Err(anyhow!("{META_ENTRY_NAME} is truncated"));
            }
            meta = Some(buf);
        } else if name.starts_with("blobs/") && name.ends_with(".enc") {
            if blobs.insert(name.clone(), (entry.raw_file_position(), entry.size())).is_some() {
                return Err(anyhow!("Duplicate blob entry {name} in {:?}", tar_path));
            }
        } else {
            return Err(anyhow!("Unexpected tar entry {name:?} in {:?}", tar_path));
        }
    }
    let enc = meta.ok_or_else(|| anyhow!("No {META_ENTRY_NAME} entry found inside {:?}", tar_path))?;
    let index = open_index(master_key, layer_id, &enc)?;

    for e in &index.entries {
        if e.kind == EntryKind::File && e.blob_layer_id == layer_id {
            match blobs.get(&blob_tar_name(&e.file_id)) {
                Some(&(off, len)) if off == e.tar_offset && len == e.tar_length => {}
                _ => {
                    return Err(anyhow!(
                        "Index entry {:?} does not match any blob in {:?} (offset {}, length {})",
                        e.path,
                        tar_path,
                        e.tar_offset,
                        e.tar_length
                    ));
                }
            }
        }
    }

    atomic_write(
        &vault_dir.join("layers").join(format!("{layer_id}.idx.enc")),
        &enc,
    )?;
    Ok(index)
}
