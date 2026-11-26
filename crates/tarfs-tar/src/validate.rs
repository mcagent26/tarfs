//! Structural validation of identifiers, paths, layer entries and layer indexes.
//!
//! Everything read from disk (even AEAD-authenticated metadata) is validated before use so
//! malformed offsets, traversal paths or oversized counts return `Err` instead of panicking
//! or driving unbounded allocation.

use anyhow::{ anyhow, Context, Result };
use std::collections::HashSet;
use tarfs_crypto::checked_encrypted_stream_size;

use crate::types::{ EntryKind, LayerEntry, LayerIndex };

pub const TAR_BLOCK: u64 = 512;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_SEGMENT_BYTES: usize = 255;
pub const MAX_INDEX_ENTRIES: usize = 10_000_000;
pub const MAX_PARENTS: usize = 2;
pub const MAX_XATTRS: usize = 1024;
pub const MAX_XATTR_KEY_BYTES: usize = 255;
pub const MAX_XATTR_VALUE_BYTES: usize = 64 * 1024;
/// Upper bound for standard POSIX USTAR 12-byte octal size field (8^11 - 1 = 8 GiB - 1).
pub const MAX_USTAR_FILE_SIZE: u64 = 8_589_934_591;
/// Upper bound for any encrypted metadata file (`.idx.enc`, `.head.enc`, `.tarfs_meta.enc`).
pub const MAX_METADATA_BYTES: u64 = 1 << 30;

/// Validate that metadata size does not exceed `MAX_METADATA_BYTES` (1 GiB).
pub fn validate_metadata_size(what: &str, len: u64) -> Result<()> {
    if len > MAX_METADATA_BYTES {
        return Err(anyhow!(
            "{what} exceeds maximum metadata size of {MAX_METADATA_BYTES} bytes ({len} bytes)"
        ));
    }
    Ok(())
}

/// Validate a timestamp is a valid RFC 3339 string.
pub fn validate_rfc3339_timestamp(what: &str, ts: &str) -> Result<()> {
    if ts.is_empty() || ts.len() > 64 {
        return Err(anyhow!("Invalid {what}: timestamp length out of bounds"));
    }
    chrono::DateTime::parse_from_rfc3339(ts)
        .with_context(|| format!("Invalid {what} {ts:?}: must be valid RFC 3339 format"))?;
    Ok(())
}

/// Validate a layer ID or view name: 1..=128 chars of `[A-Za-z0-9_.-]`, no leading `.`, no `..`.
/// Such IDs are safe to embed in file names (no separators, no traversal, no hidden temp clash).
pub fn validate_id(what: &str, id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err(anyhow!("Invalid {what}: length must be 1..={MAX_ID_LEN}"));
    }
    if id.starts_with('.') || id.contains("..") {
        return Err(anyhow!("Invalid {what} {id:?}: must not start with '.' or contain '..'"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(anyhow!("Invalid {what} {id:?}: only [A-Za-z0-9_.-] allowed"));
    }
    Ok(())
}

/// Validate a normalized relative path (no leading/trailing `/`, no empty, `.` or `..` segments).
pub fn validate_rel_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(anyhow!("Invalid path: length must be 1..={MAX_PATH_BYTES} bytes"));
    }
    if path.contains('\0') || path.contains('\\') {
        return Err(anyhow!("Invalid path {path:?}: NUL or backslash"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.len() > MAX_SEGMENT_BYTES {
            return Err(anyhow!("Invalid path {path:?}: bad segment {seg:?}"));
        }
    }
    Ok(())
}

fn is_hex_blake3(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate one entry's internal consistency (sizes, offsets, kind-specific fields).
pub fn validate_entry(e: &LayerEntry) -> Result<()> {
    validate_rel_path(&e.path)?;
    if e.xattrs.len() > MAX_XATTRS {
        return Err(anyhow!("Entry {:?}: too many xattrs", e.path));
    }
    for (k, v) in &e.xattrs {
        if k.is_empty() || k.len() > MAX_XATTR_KEY_BYTES || v.len() > MAX_XATTR_VALUE_BYTES {
            return Err(anyhow!("Entry {:?}: xattr out of bounds", e.path));
        }
    }
    match e.kind {
        EntryKind::File => {
            validate_id("blob layer id", &e.blob_layer_id)?;
            if e.tar_length > MAX_USTAR_FILE_SIZE {
                return Err(anyhow!(
                    "Entry {:?}: tar_length {} exceeds maximum USTAR entry size of {MAX_USTAR_FILE_SIZE} bytes",
                    e.path,
                    e.tar_length
                ));
            }
            let expected = checked_encrypted_stream_size(e.size)?;
            if e.tar_length != expected {
                return Err(anyhow!(
                    "Entry {:?}: tar_length {} != expected {} for size {}",
                    e.path,
                    e.tar_length,
                    expected,
                    e.size
                ));
            }
            if e.tar_offset < TAR_BLOCK || e.tar_offset % TAR_BLOCK != 0 {
                return Err(anyhow!(
                    "Entry {:?}: tar_offset {} is not a 512-aligned payload offset",
                    e.path,
                    e.tar_offset
                ));
            }
            e.tar_offset
                .checked_add(e.tar_length)
                .ok_or_else(|| anyhow!("Entry {:?}: tar range overflows u64", e.path))?;
            if !is_hex_blake3(&e.blake3_hex) {
                return Err(anyhow!("Entry {:?}: malformed blake3_hex", e.path));
            }
            if e.file_id == [0u8; 16] {
                return Err(anyhow!("Entry {:?}: zero FileId", e.path));
            }
            if e.symlink_target.is_some() {
                return Err(anyhow!("Entry {:?}: file with symlink target", e.path));
            }
        }
        EntryKind::Directory | EntryKind::Whiteout => {
            if e.size != 0 || e.tar_length != 0 || e.tar_offset != 0 || e.symlink_target.is_some() {
                return Err(anyhow!("Entry {:?}: {:?} must carry no payload", e.path, e.kind));
            }
        }
        EntryKind::Symlink => {
            let target = e
                .symlink_target
                .as_ref()
                .ok_or_else(|| anyhow!("Entry {:?}: symlink without target", e.path))?;
            if target.is_empty() || target.len() > MAX_PATH_BYTES || target.contains('\0') {
                return Err(anyhow!("Entry {:?}: invalid symlink target", e.path));
            }
            if e.size != target.len() as u64 || e.tar_length != 0 || e.tar_offset != 0 {
                return Err(anyhow!("Entry {:?}: inconsistent symlink size/offsets", e.path));
            }
        }
    }
    Ok(())
}

/// Validate a whole layer index. `expected_layer_id`, when given, must match `index.layer_id`.
pub fn validate_index(index: &LayerIndex, expected_layer_id: Option<&str>) -> Result<()> {
    validate_id("layer id", &index.layer_id)?;
    if let Some(expected) = expected_layer_id {
        if index.layer_id != expected {
            return Err(anyhow!(
                "Layer index declares id {:?} but {:?} was expected",
                index.layer_id,
                expected
            ));
        }
    }
    validate_id("view name", &index.view_name)?;
    validate_rfc3339_timestamp("created_at", &index.created_at)?;
    if index.parents.len() > MAX_PARENTS {
        return Err(anyhow!("Layer {:?}: more than {MAX_PARENTS} parents", index.layer_id));
    }
    let mut seen_parents = HashSet::new();
    for p in &index.parents {
        validate_id("parent layer id", p)?;
        if p == &index.layer_id {
            return Err(anyhow!("Layer {:?} lists itself as a parent", index.layer_id));
        }
        if !seen_parents.insert(p.as_str()) {
            return Err(anyhow!("Layer {:?}: duplicate parent {p:?}", index.layer_id));
        }
    }
    if index.entries.len() > MAX_INDEX_ENTRIES {
        return Err(anyhow!("Layer {:?}: too many entries", index.layer_id));
    }
    let mut seen_paths = HashSet::new();
    for e in &index.entries {
        validate_entry(e)?;
        // A whiteout may be followed by a re-creation of the same path; two live entries may not.
        if e.kind != EntryKind::Whiteout && !seen_paths.insert(e.path.as_str()) {
            return Err(anyhow!("Layer {:?}: duplicate path {:?}", index.layer_id, e.path));
        }
    }
    Ok(())
}
