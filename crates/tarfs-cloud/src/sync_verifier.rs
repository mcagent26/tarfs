//! Desktop sync folder durability verifier.
//!
//! Verifies that layers written to local cloud sync folders (Google Drive for Desktop, OneDrive, Dropbox)
//! or direct cloud providers have been durably acknowledged by the remote cloud before marking them
//! remotely durable in `LayerCache`.

use anyhow::Result;
use std::collections::HashMap;
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tarfs_tar::cache::LayerCache;
use tarfs_tar::validate::validate_id;
use tarfs_vfs::RemoteStorageProvider;

/// Abstraction for reading extended attributes / sync metadata on local sync-folder files.
pub trait SyncAttributeReader: Send + Sync {
    fn read_xattrs(&self, path: &Path) -> Result<HashMap<String, Vec<u8>>>;
}

/// Native OS extended-attribute reader using `listxattr` / `getxattr` (macOS & Linux).
#[derive(Default)]
pub struct OsSyncAttributeReader;

impl SyncAttributeReader for OsSyncAttributeReader {
    fn read_xattrs(&self, path: &Path) -> Result<HashMap<String, Vec<u8>>> {
        read_os_xattrs(path)
    }
}

#[cfg(unix)]
fn read_os_xattrs(path: &Path) -> Result<HashMap<String, Vec<u8>>> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())?;
    let mut attrs = HashMap::new();

    #[cfg(target_os = "macos")]
    let list_len = unsafe { libc::listxattr(c_path.as_ptr(), std::ptr::null_mut(), 0, 0) };
    #[cfg(not(target_os = "macos"))]
    let list_len = unsafe { libc::listxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };

    if list_len <= 0 {
        return Ok(attrs);
    }

    let mut name_buf = vec![0u8; list_len as usize];
    #[cfg(target_os = "macos")]
    let actual_len = unsafe {
        libc::listxattr(
            c_path.as_ptr(),
            name_buf.as_mut_ptr() as *mut libc::c_char,
            name_buf.len(),
            0,
        )
    };
    #[cfg(not(target_os = "macos"))]
    let actual_len = unsafe {
        libc::listxattr(
            c_path.as_ptr(),
            name_buf.as_mut_ptr() as *mut libc::c_char,
            name_buf.len(),
        )
    };

    if actual_len <= 0 {
        return Ok(attrs);
    }

    name_buf.truncate(actual_len as usize);
    for raw_name in name_buf.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Ok(c_name) = CString::new(raw_name) else {
            continue;
        };
        let Ok(name_str) = c_name.to_str() else {
            continue;
        };

        #[cfg(target_os = "macos")]
        let val_len = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        #[cfg(not(target_os = "macos"))]
        let val_len = unsafe {
            libc::getxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0)
        };

        if val_len < 0 {
            continue;
        }
        let mut val_buf = vec![0u8; val_len as usize];
        #[cfg(target_os = "macos")]
        let got = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                val_buf.as_mut_ptr() as *mut libc::c_void,
                val_buf.len(),
                0,
                0,
            )
        };
        #[cfg(not(target_os = "macos"))]
        let got = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                val_buf.as_mut_ptr() as *mut libc::c_void,
                val_buf.len(),
            )
        };
        if got >= 0 {
            val_buf.truncate(got as usize);
            attrs.insert(name_str.to_string(), val_buf);
        }
    }

    Ok(attrs)
}

#[cfg(not(unix))]
fn read_os_xattrs(_path: &Path) -> Result<HashMap<String, Vec<u8>>> {
    Ok(HashMap::new())
}

/// Evaluate extended attributes on a single file in a local desktop sync folder.
///
/// Fails closed (`false`) if any transient upload/sync state is detected or if no positive
/// cloud-sync attribute is present.
pub fn is_file_xattr_synced(attrs: &HashMap<String, Vec<u8>>) -> bool {
    const TRANSIENT_ATTR_KEYS: &[&str] = &[
        "com.apple.fileprovider.upload-pending",
        "com.apple.fileprovider.uploading",
        "com.google.drivefs.uploading",
        "com.microsoft.OneDrive.uploading",
        "com.dropbox.uploading",
    ];
    for key in TRANSIENT_ATTR_KEYS {
        if attrs.contains_key(*key) {
            return false;
        }
    }

    let mut has_positive_sync_attr = false;
    for (key, val) in attrs {
        let val_lower = String::from_utf8_lossy(val).to_ascii_lowercase();
        let is_transient_val = val_lower.contains("uploading")
            || val_lower.contains("pending")
            || val_lower.contains("queued")
            || val_lower.contains("syncing")
            || val_lower.contains("dirty")
            || val_lower.contains("in_progress");

        if is_transient_val {
            return false;
        }

        if key == "com.apple.fileprovider.item-id"
            || key == "com.apple.fileprovider.sync-root"
            || key.starts_with("com.google.drivefs.")
            || key.starts_with("com.microsoft.OneDrive.")
            || key.starts_with("com.dropbox.")
            || (key == "user.tarfs.synced" && val_lower == "1")
        {
            has_positive_sync_attr = true;
        }
    }

    has_positive_sync_attr
}

/// Bridge verifying cloud sync status before allowing local cache eviction.
pub struct DesktopSyncVerifier {
    provider: Arc<dyn RemoteStorageProvider>,
    local_sync_folder: Option<PathBuf>,
    attr_reader: Arc<dyn SyncAttributeReader>,
}

impl DesktopSyncVerifier {
    pub fn new(provider: Arc<dyn RemoteStorageProvider>) -> Self {
        Self {
            provider,
            local_sync_folder: None,
            attr_reader: Arc::new(OsSyncAttributeReader),
        }
    }

    /// Configure a local desktop sync folder (Mode A) for OS FileProvider / xattr inspection
    /// when `provider.confirms_cloud_durability()` is `false`.
    pub fn with_local_sync_folder(mut self, sync_vault_dir: PathBuf) -> Self {
        self.local_sync_folder = Some(sync_vault_dir);
        self
    }

    /// Override the extended-attribute reader (primarily for deterministic testing).
    pub fn with_attr_reader(mut self, reader: Arc<dyn SyncAttributeReader>) -> Self {
        self.attr_reader = reader;
        self
    }

    fn verify_local_sync_folder_file(&self, path: &Path) -> Result<bool> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(false),
        };
        if !meta.is_file() || meta.len() == 0 {
            return Ok(false);
        }

        // Reject if any transient sibling upload lock/staging file exists.
        if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) {
            for suffix in [".tmp", ".part", ".uploading", ".lock"] {
                if parent.join(format!("{file_name}{suffix}")).exists() {
                    return Ok(false);
                }
            }
        }

        let attrs = self.attr_reader.read_xattrs(path)?;
        Ok(is_file_xattr_synced(&attrs))
    }

    fn verify_local_sync_folder_durability(&self, sync_vault_dir: &Path, layer_id: &str) -> Result<bool> {
        let layers_dir = sync_vault_dir.join("layers");
        let tar_path = layers_dir.join(format!("{layer_id}.tar"));
        let idx_path = layers_dir.join(format!("{layer_id}.idx.enc"));

        Ok(self.verify_local_sync_folder_file(&tar_path)?
            && self.verify_local_sync_folder_file(&idx_path)?)
    }

    /// Query the remote cloud provider (or OS FileProvider / sync-client xattrs for Mode A)
    /// to verify if a layer's archive and index are durably present in the cloud.
    pub fn verify_layer_durability(&self, layer_id: &str) -> Result<bool> {
        validate_id("layer id", layer_id)?;
        if self.provider.confirms_cloud_durability() {
            return self.provider.verify_remote_durability(layer_id);
        }
        if let Some(ref sync_dir) = self.local_sync_folder {
            return self.verify_local_sync_folder_durability(sync_dir, layer_id);
        }
        Ok(false)
    }

    /// If confirmed durably stored in the cloud, register with `LayerCache` as remotely durable
    /// to safely allow automatic local space reclamation under disk pressure.
    ///
    /// Fails closed: if network is unavailable, sync status is indeterminate/uploading, or
    /// verification fails, layer remains protected in local cache (`remotely_durable = false`)
    /// and cannot be evicted.
    pub fn confirm_and_mark_durable(
        &self,
        layer_cache: &LayerCache,
        layer_id: &str,
    ) -> Result<bool> {
        validate_id("layer id", layer_id)?;

        if !self.provider.confirms_cloud_durability() && self.local_sync_folder.is_none() {
            return Ok(false);
        }

        match self.verify_layer_durability(layer_id) {
            Ok(true) => {
                layer_cache.mark_remotely_durable(layer_id)?;
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(e) => {
                // Network unavailable or query error: fail-closed, keep layer protected
                tracing::warn!(
                    layer_id = layer_id,
                    error = %e,
                    "Cloud sync verification check failed; layer remains protected from eviction"
                );
                Ok(false)
            }
        }
    }

    /// Scan a collection of unconfirmed layer IDs, reconcile with cloud status, and mark verified ones durable.
    /// Returns the list of layer IDs newly confirmed remotely durable.
    pub fn reconcile_pending_layers(
        &self,
        layer_cache: &LayerCache,
        pending_layer_ids: &[String],
    ) -> Result<Vec<String>> {
        let mut confirmed = Vec::new();
        for id in pending_layer_ids {
            if self.confirm_and_mark_durable(layer_cache, id)? {
                confirmed.push(id.clone());
            }
        }
        Ok(confirmed)
    }
}
