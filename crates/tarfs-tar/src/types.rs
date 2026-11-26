//! Core data structures for TarFS layer entries, indexes, and mount view heads.

use anyhow::{ anyhow, Context, Result };
use serde::{ Deserialize, Serialize };
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{ Path, PathBuf };
use crate::fsutil::{ atomic_write, create_dir_all_private };
use crate::validate::{
    validate_id,
    validate_metadata_size,
    validate_rfc3339_timestamp,
};
use tarfs_crypto::{ decrypt_metadata_blob, encrypt_metadata_blob, FileId, MasterKey };

/// Entry type stored in a TarFS layer index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EntryKind {
    File = 1,
    Directory = 2,
    Symlink = 3,
    /// Marks a path deleted in this incremental layer (UnionFS whiteout)
    Whiteout = 4,
}

impl EntryKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::File),
            2 => Ok(Self::Directory),
            3 => Ok(Self::Symlink),
            4 => Ok(Self::Whiteout),
            _ => Err(anyhow!("Invalid EntryKind byte: {v}")),
        }
    }
}

/// Metadata for a single file, directory, symlink, or whiteout in a layer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerEntry {
    /// Normalized relative path from mount root (e.g., `"docs/spec.md"`, no leading slash)
    pub path: String,
    pub kind: EntryKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Logical plaintext size in bytes
    pub size: u64,
    pub mtime_sec: i64,
    /// Layer ID where the underlying `blobs/<file_id>.enc` actually lives.
    pub blob_layer_id: String,
    /// Exact 512-byte aligned byte offset of the encrypted stream inside `<blob_layer_id>.tar`
    pub tar_offset: u64,
    /// Length in bytes of the encrypted stream inside `<blob_layer_id>.tar`
    pub tar_length: u64,
    /// 16-byte `FileId` used for HKDF key derivation and chunk AAD
    pub file_id: FileId,
    /// Hex-encoded `BLAKE3` hash of the plaintext content (for instant 3-way merge diffing)
    pub blake3_hex: String,
    /// Target path if `kind == EntryKind::Symlink`
    pub symlink_target: Option<String>,
    /// Extended attributes (`xattr`) key-value map
    pub xattrs: HashMap<String, Vec<u8>>,
}

/// Complete per-layer metadata stored in `<layer_id>.idx.enc` and embedded in `.tarfs_meta.enc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerIndex {
    pub layer_id: String,
    /// Parent layer IDs in the DAG (0 for initial base layer, 1 for normal snapshot, 2 for merge snapshot)
    pub parents: Vec<String>,
    pub view_name: String,
    pub message: String,
    pub created_at: String,
    pub entries: Vec<LayerEntry>,
}

/// Encrypted head pointer stored at `heads/<view_name>.head.enc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ViewHead {
    pub view_name: String,
    pub head_layer_id: Option<String>,
    #[serde(default)]
    pub parent_heads: Vec<String>,
    #[serde(default)]
    pub generation: u64,
    pub updated_at: String,
}

impl ViewHead {
    /// Encrypt the view head into authenticated metadata bytes without saving to disk.
    pub fn encrypt_to_bytes(&self, master_key: &MasterKey) -> Result<Vec<u8>> {
        validate_id("view name", &self.view_name)?;
        validate_rfc3339_timestamp("updated_at", &self.updated_at)?;
        if let Some(id) = &self.head_layer_id {
            validate_id("head layer id", id)?;
        }
        for parent in &self.parent_heads {
            validate_id("parent head id", parent)?;
        }
        let subkey = master_key.head_key(&self.view_name);
        let aad = format!("tarfs.head.v1:{}", self.view_name);
        let bytes = serde_json::to_vec(self)?;
        encrypt_metadata_blob(&subkey, aad.as_bytes(), &bytes)
    }

    /// Authenticate and decrypt a view head from raw metadata bytes.
    pub fn decrypt_from_bytes(master_key: &MasterKey, view_name: &str, bytes: &[u8]) -> Result<Self> {
        validate_id("view name", view_name)?;
        validate_metadata_size(&format!("View head {view_name}"), bytes.len() as u64)?;
        let subkey = master_key.head_key(view_name);
        let aad = format!("tarfs.head.v1:{view_name}");
        let plain = decrypt_metadata_blob(&subkey, aad.as_bytes(), bytes)
            .with_context(|| format!("Failed to authenticate view head {view_name:?}"))?;
        let head: Self = serde_json::from_slice(&plain)?;
        if head.view_name != view_name {
            return Err(anyhow!(
                "View head {:?} declares view {:?}",
                view_name,
                head.view_name
            ));
        }
        validate_rfc3339_timestamp("updated_at", &head.updated_at)?;
        if let Some(id) = &head.head_layer_id {
            validate_id("head layer id", id)?;
        }
        for parent in &head.parent_heads {
            validate_id("parent head id", parent)?;
        }
        Ok(head)
    }

    /// Validate and atomically persist the encrypted head pointer (`heads/<view>.head.enc`).
    pub fn save(&self, vault_dir: &Path, master_key: &MasterKey) -> Result<()> {
        let heads_dir = vault_dir.join("heads");
        create_dir_all_private(&heads_dir)?;
        let path = heads_dir.join(format!("{}.head.enc", self.view_name));
        let enc = self.encrypt_to_bytes(master_key)?;
        atomic_write(&path, &enc)
    }

    /// Atomically persist the encrypted head pointer (`heads/<view>.head.enc`), failing if the destination file already exists.
    pub fn save_no_replace(&self, vault_dir: &Path, master_key: &MasterKey) -> Result<()> {
        let heads_dir = vault_dir.join("heads");
        create_dir_all_private(&heads_dir)?;
        let path = heads_dir.join(format!("{}.head.enc", self.view_name));
        let enc = self.encrypt_to_bytes(master_key)?;
        let tmp = crate::fsutil::temp_sibling(&path);
        let res = (|| -> Result<()> {
            let mut f = crate::fsutil::create_new_private(&tmp)?;
            f.write_all(&enc)?;
            f.sync_all()?;
            crate::fsutil::commit_temp(&tmp, &path, false)
        })();
        crate::fsutil::cleanup_on_err(res, &[&tmp])
    }

    pub fn load(vault_dir: &Path, view_name: &str, master_key: &MasterKey) -> Result<Self> {
        validate_id("view name", view_name)?;
        let path = vault_dir
            .join("heads")
            .join(format!("{view_name}.head.enc"));
        let len = fs::metadata(&path)
            .with_context(|| format!("Failed to read view head file {:?}", path))?
            .len();
        validate_metadata_size(&format!("View head file {:?}", path), len)?;
        let enc = fs::read(&path)
            .with_context(|| format!("Failed to read view head file {:?}", path))?;
        Self::decrypt_from_bytes(master_key, view_name, &enc)
    }

    /// List every view head. A head that fails to decrypt or validate is an error (never
    /// silently skipped), so callers cannot mistake a corrupt head for a missing view.
    pub fn list_views(vault_dir: &Path, master_key: &MasterKey) -> Result<Vec<Self>> {
        let heads_dir = vault_dir.join("heads");
        if !heads_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(heads_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.starts_with('.') {
                continue; // staged temp files
            }
            if let Some(view_name) = fname.strip_suffix(".head.enc") {
                out.push(Self::load(vault_dir, view_name, master_key)?);
            }
        }
        out.sort_by(|a, b| a.view_name.cmp(&b.view_name));
        Ok(out)
    }
}

/// Input specification for building a new incremental `.tar` layer.
pub enum NewLayerItem {
    /// A new or modified file whose plaintext bytes should be encrypted and written into this `.tar`
    NewFile {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
        source_path: PathBuf,
        xattrs: HashMap<String, Vec<u8>>,
    },
    /// A metadata-only update (e.g. `rename`/`mv`, `chmod`, or fast-forward merge) referencing an existing blob
    ExistingBlobFile {
        entry: LayerEntry,
    },
    /// A directory entry
    Directory {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
        xattrs: HashMap<String, Vec<u8>>,
    },
    /// A symbolic link
    Symlink {
        path: String,
        target: String,
        uid: u32,
        gid: u32,
        mtime_sec: i64,
    },
    /// A whiteout entry marking `path` as deleted in this layer
    Whiteout {
        path: String,
        mtime_sec: i64,
    },
}

pub fn normalize_rel_path(path: &str) -> String {
    path.trim_matches('/').to_string()
}

pub fn split_parent_name(path: &str) -> (String, String) {
    let norm = normalize_rel_path(path);
    match norm.rfind('/') {
        Some(idx) => (norm[..idx].to_string(), norm[idx + 1..].to_string()),
        None => ("".to_string(), norm),
    }
}
