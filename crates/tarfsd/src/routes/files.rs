//! Read-only file browsing routes for a view.

use tarfs_crypto::sync::MutexExt;
use super::*;

pub(super) fn vfs_attr_to_json(attr: &tarfs_vfs::VfsAttr) -> serde_json::Value {
    let mut val = serde_json::to_value(attr).unwrap_or_default();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "is_dir".to_string(),
            serde_json::Value::Bool(attr.kind == tarfs_vfs::EntryKind::Directory),
        );
    }
    val
}

pub(super) async fn api_browse_files(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let raw_dir = q.path.unwrap_or_default();
    let safe_dir = match sanitize_rel_path(&raw_dir) {
        Ok(p) => p,
        Err(e) => return err_json(format!("Invalid path: {e}")),
    };
    match view.readdir(&safe_dir) {
        Ok(entries) => {
            let mapped: Vec<serde_json::Value> = entries.iter().map(vfs_attr_to_json).collect();
            ok_json(mapped)
        }
        Err(e) => err_json(e),
    }
}

pub(super) async fn api_read_file(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<ReadQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e).into_response(),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e).into_response(),
    };
    let safe_path = match sanitize_rel_path(&q.path) {
        Ok(p) => p,
        Err(e) => return err_json(format!("Invalid path: {e}")).into_response(),
    };
    let offset = q.offset.unwrap_or(0);
    let size = q.size.unwrap_or(64 * 1024).min(16 * 1024 * 1024);
    match view.read(&safe_path, offset, size) {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"chunk.bin\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => err_json(e).into_response(),
    }
}

pub(super) async fn api_get_attr(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<AttrQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e).into_response(),
    };
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e).into_response(),
    };
    let safe_path = match sanitize_rel_path(&q.path) {
        Ok(p) => p,
        Err(e) => return err_json(format!("Invalid path: {e}")).into_response(),
    };
    match view.getattr(&safe_path) {
        Ok(attr) => ok_json(vfs_attr_to_json(&attr)).into_response(),
        Err(e) => err_json(e).into_response(),
    }
}

pub(super) async fn api_view_dirty(
    State(state): State<Arc<DaemonState>>,
    AxumPath(view_name): AxumPath<String>,
    Query(q): Query<BrowseQuery>,
) -> impl IntoResponse {
    let mgr = match state.get_vault(q.vault_id.as_deref()) {
        Ok(m) => m,
        Err(e) => return err_json(e),
    };
    if let Ok(Some((_, m))) = state.get_mount_for_vault(Some(&mgr.header.vault_id), &view_name) {
        let dirty = m.lock_or_recover().view.dirty_entries();
        return ok_json(dirty);
    }
    let view = match mgr.open_view(&view_name) {
        Ok(v) => v,
        Err(e) => return err_json(e),
    };
    let dirty = view.dirty_entries();
    ok_json(dirty)
}
