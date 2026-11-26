//! macOS FSKit / FileProvider / FinderSync Custom Action Bridge (`MacOsExtensionBridge`).

use anyhow::{ anyhow, Result };
use serde::{ Deserialize, Serialize };
use std::path::PathBuf;
use std::sync::Arc;
use tarfs_vfs::{ ConflictResolution, FileSyncStatus, VaultManager };

/// Identifiers for macOS Finder / FileProvider / FSKit Custom Actions.
pub const ACTION_SNAPSHOT: &str = "com.tarfs.action.snapshot";
pub const ACTION_BACKUP: &str = "com.tarfs.action.backup";
pub const ACTION_CLONE: &str = "com.tarfs.action.clone";
pub const ACTION_MERGE: &str = "com.tarfs.action.merge";
pub const ACTION_RESOLVE_LOCAL: &str = "com.tarfs.action.resolve.local";
pub const ACTION_RESOLVE_INCOMING: &str = "com.tarfs.action.resolve.incoming";
pub const ACTION_RESOLVE_BOTH: &str = "com.tarfs.action.resolve.both";

/// Request payload sent by the macOS Custom File System / Finder Extension (`macos-fskit-ext`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionActionRequest {
    pub action_id: String,
    pub view_name: String,
    pub item_path: Option<String>,
    pub parameter: Option<String>,
}

/// Response returned to the macOS Custom File System / Finder Extension.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionActionResponse {
    pub ok: bool,
    pub message: String,
    pub badge_status: Option<String>,
    pub payload: serde_json::Value,
}

/// Handles macOS FSKit / FileProvider / FinderSync custom actions and badge queries against `VaultManager`.
pub struct MacOsExtensionBridge {
    vault: Arc<VaultManager>,
}

impl MacOsExtensionBridge {
    pub fn new(vault: Arc<VaultManager>) -> Self {
        Self { vault }
    }

    pub fn query_badge_for_path(&self, view_name: &str, item_path: &str) -> Result<FileSyncStatus> {
        let view = self.vault.open_view(view_name)?;
        let attr = view.getattr(item_path)?;
        Ok(attr.status)
    }

    /// Read directory contents on-the-fly for FSKit / FileProvider virtual enumeration.
    pub fn readdir(&self, view_name: &str, dir_path: &str) -> Result<Vec<tarfs_vfs::VfsAttr>> {
        let view = self.vault.open_view(view_name)?;
        view.readdir(dir_path)
    }

    /// Get item metadata and attributes for FSKit item lookup and Darwin vattr translation.
    pub fn getattr(&self, view_name: &str, item_path: &str) -> Result<tarfs_vfs::VfsAttr> {
        let view = self.vault.open_view(view_name)?;
        view.getattr(item_path)
    }

    /// Read on-demand decrypted chunks (e.g. 64 KiB blocks) directly from VFS without materializing files on disk.
    pub fn read_chunk(
        &self,
        view_name: &str,
        item_path: &str,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let view = self.vault.open_view(view_name)?;
        view.read(item_path, offset, size)
    }

    pub fn handle_action(&self, req: ExtensionActionRequest) -> Result<ExtensionActionResponse> {
        let view = self.vault.open_view(&req.view_name)?;

        match req.action_id.as_str() {
            ACTION_SNAPSHOT => {
                let msg = req
                    .parameter
                    .as_deref()
                    .unwrap_or("Snapshot from macOS Finder Extension");
                let report = view.snapshot(msg, false)?;
                Ok(ExtensionActionResponse {
                    ok: true,
                    message: format!(
                        "Created incremental tar snapshot {} ({} files)",
                        report.layer_id, report.files_committed
                    ),
                    badge_status: Some("clean".to_string()),
                    payload: serde_json::to_value(report)?,
                })
            }
            ACTION_BACKUP => {
                let dest = req.parameter.as_ref().map(PathBuf::from);
                let report = view.backup(dest.as_deref())?;
                Ok(ExtensionActionResponse {
                    ok: true,
                    message: format!(
                        "Verified {} DAG tar layers and saved backup checkpoint",
                        report.verified_layers
                    ),
                    badge_status: Some("clean".to_string()),
                    payload: serde_json::to_value(report)?,
                })
            }
            ACTION_CLONE => {
                let new_view = req
                    .parameter
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing new view name parameter for clone action"))?;
                let cloned = self.vault.clone_view(&req.view_name, new_view)?;
                Ok(ExtensionActionResponse {
                    ok: true,
                    message: format!(
                        "Cloned view '{}' -> '{}' at head {:?}",
                        req.view_name,
                        new_view,
                        cloned.head_layer_id()
                    ),
                    badge_status: Some("clean".to_string()),
                    payload: serde_json::json!({
                        "source_view": req.view_name,
                        "new_view": new_view,
                        "head_layer_id": cloned.head_layer_id(),
                    }),
                })
            }
            ACTION_MERGE => {
                let source_view = req
                    .parameter
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing source_view parameter for merge action"))?;
                let report = view.merge_from(source_view)?;
                let has_conflicts = !report.conflict_paths.is_empty();
                Ok(ExtensionActionResponse {
                    ok: true,
                    message: if has_conflicts {
                        format!(
                            "Merged '{}' into '{}': {} auto-merged, {} conflicts in .tarfs/merge/incoming/",
                            source_view,
                            req.view_name,
                            report.auto_merged_paths.len(),
                            report.conflict_paths.len()
                        )
                    } else {
                        format!(
                            "Cleanly merged '{}' into '{}' ({} files fast-forwarded)",
                            source_view,
                            req.view_name,
                            report.auto_merged_paths.len()
                        )
                    },
                    badge_status: Some(
                        if has_conflicts {
                            "conflict"
                        } else {
                            "dirty_modified"
                        }
                        .to_string(),
                    ),
                    payload: serde_json::to_value(report)?,
                })
            }
            ACTION_RESOLVE_LOCAL | ACTION_RESOLVE_INCOMING | ACTION_RESOLVE_BOTH => {
                let item_path = req
                    .item_path
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing item_path for conflict resolution action"))?;
                let strategy = match req.action_id.as_str() {
                    ACTION_RESOLVE_LOCAL => ConflictResolution::Local,
                    ACTION_RESOLVE_INCOMING => ConflictResolution::Incoming,
                    _ => ConflictResolution::Both,
                };
                view.resolve_conflict(item_path, strategy)?;
                Ok(ExtensionActionResponse {
                    ok: true,
                    message: format!("Resolved conflict on '{item_path}' using {:?}", strategy),
                    badge_status: Some("dirty_modified".to_string()),
                    payload: serde_json::json!({
                        "resolved_path": item_path,
                        "remaining_conflicts": view.conflicts().len(),
                    }),
                })
            }
            other => Err(anyhow!("Unsupported macOS extension action: {other}")),
        }
    }
}
