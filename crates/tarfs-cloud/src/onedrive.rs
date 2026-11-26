//! Microsoft OneDrive / SharePoint remote storage provider using Microsoft Graph API v1.0.

use anyhow::{anyhow, Context, Result};
use std::io::{Read, Write};
use std::sync::Arc;
use tarfs_tar::validate::validate_id;
use tarfs_vfs::{
    MountRecord, RemoteStorageProvider, StagedLayerWriter, SubsumptionProof,
    MAX_STREAM_BUFFER_SIZE,
};

use crate::auth::OAuthTokenManager;
use crate::error::{wrap_remote_err, CloudError};
use crate::transport::{
    shared_cloud_transfer_budget, CloudTransport, HttpTransport, RequestBody, SlabLease,
    TransferBufferBudget, TransportRequest,
};

pub const ONEDRIVE_GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";

/// Microsoft Graph API upload sessions mandate that every chunk except the final fragment
/// must be an exact multiple of 320 KiB (327,680 bytes).
pub const ONEDRIVE_CHUNK_ALIGNMENT: usize = 320 * 1024;
pub const DEFAULT_ONEDRIVE_BUFFER_SIZE: usize = 6 * ONEDRIVE_CHUNK_ALIGNMENT; // 1,966,080 bytes (~1.875 MiB)

/// Align buffer size to an exact multiple of 320 KiB, bounded between min and max.
pub fn align_onedrive_buffer_size(size: usize) -> usize {
    let clamped = size.clamp(ONEDRIVE_CHUNK_ALIGNMENT, MAX_STREAM_BUFFER_SIZE);
    let chunks = clamped / ONEDRIVE_CHUNK_ALIGNMENT;
    chunks.max(1) * ONEDRIVE_CHUNK_ALIGNMENT
}

pub struct OneDriveProvider {
    auth: OAuthTokenManager,
    vault_root_path: String,
    buffer_size: usize,
    budget: Arc<TransferBufferBudget>,
    transport: Arc<dyn CloudTransport>,
    graph_base: String,
}

impl OneDriveProvider {
    pub fn new(auth: OAuthTokenManager, vault_root_path: &str) -> Self {
        Self::with_transport(auth, vault_root_path, Arc::new(HttpTransport::new()))
    }

    /// Create a OneDriveProvider scoped to a specific vault inside a configurable top-level namespace.
    pub fn for_vault(auth: OAuthTokenManager, namespace: Option<&str>, vault_name: &str) -> Self {
        Self::for_vault_with_transport(auth, namespace, vault_name, Arc::new(HttpTransport::new()))
    }

    /// Create a OneDriveProvider with custom transport scoped to a specific vault inside a namespace.
    pub fn for_vault_with_transport(
        auth: OAuthTokenManager,
        namespace: Option<&str>,
        vault_name: &str,
        transport: Arc<dyn CloudTransport>,
    ) -> Self {
        let ns = namespace
            .unwrap_or(crate::DEFAULT_GDRIVE_NAMESPACE)
            .trim()
            .trim_matches('/');
        let ns = if ns.is_empty() {
            crate::DEFAULT_GDRIVE_NAMESPACE
        } else {
            ns
        };
        let vault = vault_name.trim_matches('/');
        let path = format!("{ns}/{vault}");
        Self::with_transport(auth, &path, transport)
    }

    pub fn with_transport(
        auth: OAuthTokenManager,
        vault_root_path: &str,
        transport: Arc<dyn CloudTransport>,
    ) -> Self {
        let clean_path = vault_root_path.trim_matches('/').to_string();
        Self {
            auth,
            vault_root_path: clean_path,
            buffer_size: DEFAULT_ONEDRIVE_BUFFER_SIZE,
            budget: shared_cloud_transfer_budget(),
            transport,
            graph_base: ONEDRIVE_GRAPH_BASE.to_string(),
        }
    }

    pub fn with_transfer_budget(mut self, budget: Arc<TransferBufferBudget>) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_custom_endpoint(mut self, graph_base: &str) -> Self {
        self.graph_base = graph_base.trim_end_matches('/').to_string();
        self
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = align_onedrive_buffer_size(size);
        self
    }

    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    pub fn vault_root_path(&self) -> &str {
        &self.vault_root_path
    }

    /// Upload the vault header (`tarfs.vault`) directly to the root of the vault folder on OneDrive.
    pub fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        self.upload_simple("tarfs.vault", header_bytes)
            .map_err(Into::into)
    }

    /// Download the vault header (`tarfs.vault`) from the root of the vault folder on OneDrive.
    pub fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        self.download_bytes("tarfs.vault").map_err(Into::into)
    }

    /// Delete the entire vault folder (and all nested layers, heads, mounts, and headers) from OneDrive.
    pub fn delete_vault(&self) -> Result<(), CloudError> {
        if self.vault_root_path.is_empty() {
            return Err(CloudError::InvalidInput(
                "Cannot delete OneDrive root folder as a vault".to_string(),
            ));
        }
        let url = format!("{}/me/drive/root:/{}", self.graph_base, self.vault_root_path);
        let resp = self.execute_authed(|tok| {
            TransportRequest::new("DELETE", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 404 {
            return Ok(());
        }
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "OneDrive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "OneDrive server error: {}",
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "OneDrive vault delete failed: {}",
                resp.text()
            )));
        }
        Ok(())
    }

    /// Verify OneDrive connectivity and return `(owner_display_name, drive_type)`.
    pub fn test_connection(&self) -> Result<(Option<String>, Option<String>), CloudError> {
        let url = format!("{}/me/drive?select=driveType,owner,quota", self.graph_base);
        let resp = self.execute_authed(|tok| {
            TransportRequest::new("GET", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "OneDrive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "OneDrive server error: {}",
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "OneDrive connection test failed: {}",
                resp.text()
            )));
        }
        let json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CloudError::Integrity(e.to_string()))?;
        let owner = json
            .get("owner")
            .and_then(|o| o.get("user"))
            .and_then(|u| u.get("displayName"))
            .and_then(|d| d.as_str())
            .map(|s| s.to_string());
        let drive_type = json
            .get("driveType")
            .and_then(|d| d.as_str())
            .map(|s| s.to_string());
        Ok((owner, drive_type))
    }

    /// Discover vaults under `<namespace>/*/tarfs.vault` in OneDrive.
    pub fn discover_vaults_with_transport(
        auth: OAuthTokenManager,
        namespace: Option<&str>,
        graph_base: Option<&str>,
        transport: Arc<dyn CloudTransport>,
    ) -> Result<Vec<String>, CloudError> {
        let ns = namespace
            .unwrap_or(crate::DEFAULT_GDRIVE_NAMESPACE)
            .trim()
            .trim_matches('/');
        let ns = if ns.is_empty() {
            crate::DEFAULT_GDRIVE_NAMESPACE
        } else {
            ns
        };
        let mut ns_provider = Self::with_transport(auth, ns, transport.clone());
        if let Some(base) = graph_base {
            ns_provider = ns_provider.with_custom_endpoint(base);
        }
        let children = ns_provider.list_children_names("")?;
        let mut vaults = Vec::new();
        for child in children {
            let mut vault_provider =
                Self::for_vault_with_transport(ns_provider.auth.clone(), Some(ns), &child, transport.clone());
            if let Some(base) = graph_base {
                vault_provider = vault_provider.with_custom_endpoint(base);
            }
            let vault_children = vault_provider.list_children_names("")?;
            if vault_children.iter().any(|n| n == "tarfs.vault") {
                vaults.push(child);
            }
        }
        vaults.sort();
        Ok(vaults)
    }

    fn execute_authed_streaming_download<F>(
        &self,
        build_req: F,
        writer: &mut dyn Write,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<crate::transport::TransportResponse, CloudError>
    where
        F: Fn(&str) -> TransportRequest,
    {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let token = self.auth.get_access_token()?;
        let resp = self.transport.execute_streaming_download(
            build_req(&token),
            writer,
            progress,
            &self.budget,
        )?;
        if resp.status == 401 {
            let new_token = self.auth.refresh_after_unauthorized(&token)?;
            return self.transport.execute_streaming_download(
                build_req(&new_token),
                writer,
                progress,
                &self.budget,
            );
        }
        Ok(resp)
    }

    fn execute_authed<F>(&self, build_req: F) -> Result<crate::transport::TransportResponse, CloudError>
    where
        F: Fn(&str) -> TransportRequest,
    {
        self.execute_authed_with_progress(build_req, None)
    }

    fn execute_authed_with_progress<F>(
        &self,
        build_req: F,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<crate::transport::TransportResponse, CloudError>
    where
        F: Fn(&str) -> TransportRequest,
    {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let token = self.auth.get_access_token()?;
        let resp = self.transport.execute_with_progress(build_req(&token), progress)?;
        if resp.status == 401 {
            let new_token = self.auth.refresh_after_unauthorized(&token)?;
            return self
                .transport
                .execute_with_progress(build_req(&new_token), progress);
        }
        Ok(resp)
    }

    fn item_content_url(&self, relative_path: &str) -> String {
        let clean = relative_path.trim_start_matches('/');
        let full = if self.vault_root_path.is_empty() {
            clean.to_string()
        } else {
            format!("{}/{}", self.vault_root_path, clean)
        };
        format!("{}/me/drive/root:/{}:/content", self.graph_base, full)
    }

    fn item_session_url(&self, relative_path: &str) -> String {
        let clean = relative_path.trim_start_matches('/');
        let full = if self.vault_root_path.is_empty() {
            clean.to_string()
        } else {
            format!("{}/{}", self.vault_root_path, clean)
        };
        format!("{}/me/drive/root:/{}:/createUploadSession", self.graph_base, full)
    }

    fn item_children_url(&self, relative_path: &str) -> String {
        let clean = relative_path.trim_matches('/');
        let full = if self.vault_root_path.is_empty() {
            clean.to_string()
        } else if clean.is_empty() {
            self.vault_root_path.clone()
        } else {
            format!("{}/{}", self.vault_root_path, clean)
        };
        if full.is_empty() {
            format!("{}/me/drive/root/children", self.graph_base)
        } else {
            format!("{}/me/drive/root:/{}:/children", self.graph_base, full)
        }
    }

    fn item_url(&self, relative_path: &str) -> String {
        let clean = relative_path.trim_start_matches('/');
        let full = if self.vault_root_path.is_empty() {
            clean.to_string()
        } else {
            format!("{}/{}", self.vault_root_path, clean)
        };
        format!("{}/me/drive/root:/{}", self.graph_base, full)
    }

    fn upload_simple(&self, relative_path: &str, data: &[u8]) -> Result<(), CloudError> {
        let url = self.item_content_url(relative_path);

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("PUT", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
                .with_header("content-type", "application/octet-stream")
                .with_body(data.to_vec())
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "OneDrive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("OneDrive server error (HTTP {}): {}", resp.status, resp.text())));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("OneDrive upload failed (HTTP {}): {}", resp.status, resp.text())));
        }
        Ok(())
    }

    fn upload_resumable_with_progress(
        &self,
        relative_path: &str,
        reader: &mut dyn Read,
        total_len: u64,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<(), CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let session_api_url = self.item_session_url(relative_path);

        let init_resp = self.execute_authed(|tok| {
            TransportRequest::new("POST", &session_api_url)
                .with_header("authorization", &format!("Bearer {tok}"))
                .with_header("content-type", "application/json")
                .with_body(br#"{"item": {"@microsoft.graph.conflictBehavior": "replace"}}"#.to_vec())
        })?;
        if init_resp.status == 401 || init_resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "OneDrive authentication failed (HTTP {}): {}",
                init_resp.status,
                init_resp.text()
            )));
        }
        if init_resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("OneDrive server error: {}", init_resp.text())));
        }
        if !init_resp.is_success() {
            return Err(CloudError::Storage(format!("OneDrive session initiation failed: {}", init_resp.text())));
        }

        let json: serde_json::Value = serde_json::from_slice(&init_resp.body)
            .map_err(|e| CloudError::Integrity(e.to_string()))?;
        let upload_url = json
            .get("uploadUrl")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CloudError::Storage("Missing 'uploadUrl' in session response".to_string()))?
            .to_string();

        let mut offset = 0u64;
        let cancel_ref = progress.and_then(|p| p.cancel.as_deref());
        let chunk_cap = align_onedrive_buffer_size(self.buffer_size.min(self.budget.max_bytes()));
        let _pool_guard = self.budget.acquire_pool_guard();

        while offset < total_len {
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            let remaining = total_len - offset;
            let to_read = (remaining as usize).min(chunk_cap);
            let mut slabs = self.budget.acquire_slabs(to_read, cancel_ref)?;
            for s in &mut slabs {
                reader.read_exact(s.as_mut_slice())?;
            }
            let body = RequestBody::from_chunks(
                slabs.into_iter().map(SlabLease::into_bytes).collect(),
            );

            let start = offset;
            let end = offset + to_read as u64 - 1;
            let range_header = format!("bytes {start}-{end}/{total_len}");

            let chunk_req = TransportRequest::new("PUT", &upload_url)
                .with_header("content-range", &range_header)
                .with_header("content-length", &to_read.to_string())
                .with_body(body);

            let cancel_only = progress.map(|p| p.cancel_only());
            let chunk_resp = self
                .transport
                .execute_with_progress(chunk_req, cancel_only.as_ref())?;
            if !chunk_resp.is_success() && chunk_resp.status != 308 {
                if chunk_resp.status >= 500 {
                    return Err(CloudError::Unavailable(format!("OneDrive chunk upload server error: {}", chunk_resp.text())));
                }
                return Err(CloudError::Storage(format!("OneDrive chunk upload failed (HTTP {}): {}", chunk_resp.status, chunk_resp.text())));
            }

            offset += to_read as u64;
            if let Some(p) = progress {
                p.report(offset, Some(total_len));
            }
        }

        Ok(())
    }

    fn download_to_writer_with_progress(
        &self,
        relative_path: &str,
        writer: &mut dyn Write,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<bool, CloudError> {
        let url = self.item_content_url(relative_path);
        let resp = self.execute_authed_streaming_download(
            |tok| {
                TransportRequest::new("GET", &url)
                    .with_header("authorization", &format!("Bearer {tok}"))
            },
            writer,
            progress,
        )?;
        if resp.status == 404 {
            return Ok(false);
        }
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "OneDrive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "OneDrive server error: {}",
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "OneDrive download failed: {}",
                resp.text()
            )));
        }
        Ok(true)
    }

    fn download_bytes(&self, relative_path: &str) -> Result<Option<Vec<u8>>, CloudError> {
        let mut buf = Vec::new();
        if self.download_to_writer_with_progress(relative_path, &mut buf, None)? {
            Ok(Some(buf))
        } else {
            Ok(None)
        }
    }

    fn delete_item(&self, relative_path: &str) -> Result<bool, CloudError> {
        let url = self.item_url(relative_path);

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("DELETE", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 404 {
            return Ok(false);
        }
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "OneDrive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("OneDrive server error: {}", resp.text())));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("OneDrive delete failed: {}", resp.text())));
        }
        Ok(true)
    }

    fn list_children_names(&self, relative_path: &str) -> Result<Vec<String>, CloudError> {
        let mut next_url: Option<String> = Some(format!("{}?select=name", self.item_children_url(relative_path)));
        let mut list = Vec::new();

        while let Some(url) = next_url {
            let resp = self.execute_authed(|tok| {
                TransportRequest::new("GET", &url)
                    .with_header("authorization", &format!("Bearer {tok}"))
            })?;
            if resp.status == 404 {
                return Ok(Vec::new());
            }
            if resp.status == 401 || resp.status == 403 {
                return Err(CloudError::Auth(format!(
                    "OneDrive authentication failed (HTTP {}): {}",
                    resp.status,
                    resp.text()
                )));
            }
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!("OneDrive server error: {}", resp.text())));
            }
            if !resp.is_success() {
                return Err(CloudError::Storage(format!("OneDrive list failed: {}", resp.text())));
            }

            let json: serde_json::Value = serde_json::from_slice(&resp.body)
                .map_err(|e| CloudError::Integrity(e.to_string()))?;
            if let Some(arr) = json.get("value").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                        list.push(name.to_string());
                    }
                }
            }
            next_url = json
                .get("@odata.nextLink")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }
        list.sort();
        Ok(list)
    }
}

pub struct OneDriveStagedWriter {
    layer_id: String,
    provider: Arc<OneDriveProvider>,
    temp_tar: tempfile::NamedTempFile,
}

impl Write for OneDriveStagedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.temp_tar.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.temp_tar.flush()
    }
}

impl StagedLayerWriter for OneDriveStagedWriter {
    fn commit(mut self: Box<Self>, idx_bytes: &[u8]) -> Result<()> {
        self.temp_tar.flush()?;
        let mut file = std::fs::File::open(self.temp_tar.path())?;
        let tar_len = file.metadata()?.len();

        self.provider
            .upload_layer_stream(&self.layer_id, &mut file, tar_len, idx_bytes)?;
        Ok(())
    }

    fn abort(self: Box<Self>) -> Result<()> {
        Ok(())
    }
}

impl tarfs_tar::LayerRangeReader for OneDriveProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            if len == 0 {
                return Ok(Vec::new());
            }

            let end = offset
                .checked_add(len as u64)
                .and_then(|v| v.checked_sub(1))
                .ok_or_else(|| anyhow!("Arithmetic overflow computing byte range"))?;

            let url = self.item_content_url(&format!("layers/{layer_id}.tar"));
            let range_header = format!("bytes={offset}-{end}");

            let resp = self.execute_authed(|tok| {
                TransportRequest::new("GET", &url)
                    .with_header("authorization", &format!("Bearer {tok}"))
                    .with_header("range", &range_header)
            })?;
            if resp.status == 401 || resp.status == 403 {
                return Err(CloudError::Auth(format!(
                    "OneDrive authentication failed (HTTP {}): {}",
                    resp.status,
                    resp.text()
                ))
                .into());
            }
            if !resp.is_success() && resp.status != 206 {
                if resp.status >= 500 {
                    return Err(CloudError::Unavailable(format!("OneDrive server error (HTTP {}): {}", resp.status, resp.text())).into());
                }
                return Err(CloudError::Storage(format!("OneDrive Range GET failed (HTTP {}): {}", resp.status, resp.text())).into());
            }

            Ok(resp.body)
        })
    }
}

impl OneDriveProvider {
    /// Upload a layer `.tar` + `.idx.enc` with optional byte-progress and cooperative cancellation.
    pub fn upload_layer_stream_with_progress(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<()> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            self.upload_resumable_with_progress(
                &format!("layers/{layer_id}.tar"),
                tar_reader,
                tar_len,
                progress,
            )?;
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            self.upload_simple(&format!("layers/{layer_id}.idx.enc"), idx_bytes)?;
            Ok(())
        })
    }

    /// Download a layer `.tar` stream with optional byte-progress and cooperative cancellation.
    pub fn get_layer_tar_stream_with_progress(
        &self,
        layer_id: &str,
        writer: &mut dyn Write,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            Ok(self.download_to_writer_with_progress(&format!("layers/{layer_id}.tar"), writer, progress)?)
        })
    }
}

impl RemoteStorageProvider for OneDriveProvider {
    fn provider_name(&self) -> &str {
        "onedrive"
    }

    fn stage_layer_writer(&self, layer_id: &str) -> Result<Box<dyn StagedLayerWriter>> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let tmp = tempfile::NamedTempFile::new()
                .with_context(|| "Failed to create temporary file for OneDrive staged upload")?;
            Ok(Box::new(OneDriveStagedWriter {
                layer_id: layer_id.to_string(),
                provider: Arc::new(Self {
                    auth: self.auth.clone(),
                    vault_root_path: self.vault_root_path.clone(),
                    buffer_size: self.buffer_size,
                    budget: self.budget.clone(),
                    transport: self.transport.clone(),
                    graph_base: self.graph_base.clone(),
                }),
                temp_tar: tmp,
            }) as Box<dyn StagedLayerWriter>)
        })
    }

    fn upload_layer_stream(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
    ) -> Result<()> {
        Self::upload_layer_stream_with_progress(self, layer_id, tar_reader, tar_len, idx_bytes, None)
    }

    fn upload_layer_stream_with_progress(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        idx_bytes: &[u8],
        progress: Option<&tarfs_vfs::RemoteTransferProgress>,
    ) -> Result<()> {
        let tp = progress.map(crate::transport::TransferProgress::from);
        Self::upload_layer_stream_with_progress(
            self,
            layer_id,
            tar_reader,
            tar_len,
            idx_bytes,
            tp.as_ref(),
        )
    }

    fn verify_remote_durability(&self, layer_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let tar = self.download_bytes(&format!("layers/{layer_id}.tar"))?;
            let idx = self.download_bytes(&format!("layers/{layer_id}.idx.enc"))?;
            Ok(tar.is_some() && idx.is_some())
        })
    }

    fn confirms_cloud_durability(&self) -> bool {
        true
    }

    fn supports_stream_mode(&self) -> bool {
        true
    }

    fn get_view_head(&self, view_name: &str) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| {
            let heads = self.list_view_heads(view_name)?;
            if let Some(tip) = heads.last() {
                self.get_view_head_by_id(view_name, tip)
            } else {
                Ok(None)
            }
        })
    }

    fn list_remote_views(&self) -> Result<Vec<String>> {
        wrap_remote_err(|| {
            self.list_children_names("heads").map_err(|e| e.into())
        })
    }

    fn list_remote_layers(&self) -> Result<Option<Vec<String>>> {
        wrap_remote_err(|| {
            let children = self.list_children_names("layers")?;
            let mut ids = std::collections::BTreeSet::new();
            for name in children {
                let lid_opt = name
                    .strip_suffix(".tar")
                    .or_else(|| name.strip_suffix(".idx.enc"));
                if let Some(lid) = lid_opt {
                    if validate_id("layer id", lid).is_ok() {
                        ids.insert(lid.to_string());
                    }
                }
            }
            Ok(Some(ids.into_iter().collect()))
        })
    }

    fn delete_remote_view(&self, view_name: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let mut deleted = false;
            for rel in [format!("heads/{view_name}"), format!("mounts/{view_name}")] {
                if self.delete_item(&rel)? {
                    deleted = true;
                }
            }
            Ok(deleted)
        })
    }

    fn get_layer_tar_stream(&self, layer_id: &str, writer: &mut dyn Write) -> Result<bool> {
        Self::get_layer_tar_stream_with_progress(self, layer_id, writer, None)
    }

    fn get_layer_tar_stream_with_progress(
        &self,
        layer_id: &str,
        writer: &mut dyn Write,
        progress: Option<&tarfs_vfs::RemoteTransferProgress>,
    ) -> Result<bool> {
        let tp = progress.map(crate::transport::TransferProgress::from);
        Self::get_layer_tar_stream_with_progress(self, layer_id, writer, tp.as_ref())
    }

    fn get_layer_idx(&self, layer_id: &str) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            self.download_bytes(&format!("layers/{layer_id}.idx.enc")).map_err(|e| e.into())
        })
    }

    fn register_mount(&self, view_name: &str, record: &MountRecord) -> Result<()> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            record.validate()?;
            let json_bytes = serde_json::to_vec(record)?;
            self.upload_simple(&format!("mounts/{view_name}/{}.mount", record.mount_id), &json_bytes)?;
            Ok(())
        })
    }

    fn remove_mount(&self, view_name: &str, mount_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("mount id", mount_id)?;
            self.delete_item(&format!("mounts/{view_name}/{mount_id}.mount")).map_err(|e| e.into())
        })
    }

    fn delete_layer(&self, layer_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let tar_del = self.delete_item(&format!("layers/{layer_id}.tar"))?;
            let idx_del = self.delete_item(&format!("layers/{layer_id}.idx.enc"))?;
            Ok(tar_del || idx_del)
        })
    }

    fn list_mounts(&self, view_name: &str, include_expired: bool) -> Result<Vec<MountRecord>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let names = self.list_children_names(&format!("mounts/{view_name}"))?;
            let mut list = Vec::new();
            for name in names {
                if let Some(mount_id) = name.strip_suffix(".mount") {
                    if let Some(bytes) = self.download_bytes(&format!("mounts/{view_name}/{name}"))? {
                        if let Ok(rec) = serde_json::from_slice::<MountRecord>(&bytes) {
                            if rec.mount_id == mount_id && rec.validate().is_ok() {
                                if include_expired || !rec.is_expired() {
                                    list.push(rec);
                                }
                            }
                        }
                    }
                }
            }
            list.sort_by(|a, b| a.mount_id.cmp(&b.mount_id));
            Ok(list)
        })
    }

    fn trim_subsumed_head(
        &self,
        view_name: &str,
        head_id: &str,
        retained_tip_id: &str,
        proof: &SubsumptionProof,
    ) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("head id", head_id)?;
            validate_id("retained tip id", retained_tip_id)?;
            proof.verify_binding(view_name, head_id, retained_tip_id)?;

            if head_id == retained_tip_id {
                return Err(anyhow!("Cannot trim head '{head_id}': candidate is its own retained tip"));
            }

            let heads = self.list_view_heads(view_name)?;
            if !heads.contains(&retained_tip_id.to_string()) {
                return Err(anyhow!("Retained tip '{retained_tip_id}' does not exist on OneDrive"));
            }
            if !heads.contains(&head_id.to_string()) {
                return Ok(false);
            }
            if heads.len() <= 1 {
                return Ok(false);
            }

            let active_mounts = self.list_mounts(view_name, false)?;
            for m in active_mounts {
                if m.base_head_id == head_id {
                    return Ok(false);
                }
            }

            self.delete_item(&format!("heads/{view_name}/{head_id}.head")).map_err(|e| e.into())
        })
    }

    fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> Result<()> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("head id", head_id)?;
            self.upload_simple(&format!("heads/{view_name}/{head_id}.head"), head_bytes)?;
            Ok(())
        })
    }

    fn list_view_heads(&self, view_name: &str) -> Result<Vec<String>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let names = self.list_children_names(&format!("heads/{view_name}"))?;
            let mut heads = Vec::new();
            for name in names {
                if let Some(h) = name.strip_suffix(".head") {
                    heads.push(h.to_string());
                }
            }
            heads.sort();
            Ok(heads)
        })
    }

    fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("head id", head_id)?;
            self.download_bytes(&format!("heads/{view_name}/{head_id}.head")).map_err(|e| e.into())
        })
    }

    fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        wrap_remote_err(|| OneDriveProvider::upload_vault_header(self, header_bytes))
    }

    fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| OneDriveProvider::download_vault_header(self))
    }
}
