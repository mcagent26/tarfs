//! Google Drive remote storage provider using Google Drive REST API v3.

use tarfs_crypto::sync::MutexExt;
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use tarfs_tar::validate::validate_id;
use tarfs_vfs::{
    MountRecord, RemoteStorageProvider, StagedLayerWriter, SubsumptionProof,
    DEFAULT_STREAM_BUFFER_SIZE, MAX_STREAM_BUFFER_SIZE,
};

use crate::auth::OAuthTokenManager;
use crate::error::{wrap_remote_err, CloudError};
use crate::transport::{
    shared_cloud_transfer_budget, CloudTransport, HttpTransport, RequestBody, SlabLease,
    TransferBufferBudget, TransportRequest,
};

pub const GDRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
pub const GDRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";

pub const DEFAULT_GDRIVE_NAMESPACE: &str = "TarFS";

/// Google Drive resumable upload chunk size must be a multiple of 256 KiB (262,144 bytes).
pub const GDRIVE_CHUNK_ALIGNMENT: usize = 256 * 1024;
pub const DEFAULT_GDRIVE_BUFFER_SIZE: usize = 8 * GDRIVE_CHUNK_ALIGNMENT; // 2 MiB

/// Align buffer size to an exact multiple of 256 KiB, bounded between min and max.
pub fn align_gdrive_buffer_size(size: usize) -> usize {
    let clamped = size.clamp(GDRIVE_CHUNK_ALIGNMENT, MAX_STREAM_BUFFER_SIZE);
    let chunks = clamped / GDRIVE_CHUNK_ALIGNMENT;
    chunks.max(1) * GDRIVE_CHUNK_ALIGNMENT
}

/// Cached folder ID resolution for Drive directories (`layers/`, `heads/<view>/`, `mounts/<view>/`).
#[derive(Default)]
struct FolderCache {
    folders: HashMap<String, String>,
}

/// Google Drive remote storage provider.
pub struct GoogleDriveProvider {
    auth: OAuthTokenManager,
    vault_folder_id: String,
    buffer_size: usize,
    budget: Arc<TransferBufferBudget>,
    transport: Arc<dyn CloudTransport>,
    folder_cache: Mutex<FolderCache>,
    api_base: String,
    upload_base: String,
}

impl GoogleDriveProvider {
    pub fn new(auth: OAuthTokenManager, vault_folder_id: &str) -> Self {
        Self::with_transport(auth, vault_folder_id, Arc::new(HttpTransport::new()))
    }

    pub fn with_transport(
        auth: OAuthTokenManager,
        vault_folder_id: &str,
        transport: Arc<dyn CloudTransport>,
    ) -> Self {
        Self {
            auth,
            vault_folder_id: vault_folder_id.to_string(),
            buffer_size: DEFAULT_STREAM_BUFFER_SIZE,
            budget: shared_cloud_transfer_budget(),
            transport,
            folder_cache: Mutex::new(FolderCache::default()),
            api_base: GDRIVE_API_BASE.to_string(),
            upload_base: GDRIVE_UPLOAD_BASE.to_string(),
        }
    }

    pub fn with_transfer_budget(mut self, budget: Arc<TransferBufferBudget>) -> Self {
        self.budget = budget;
        self
    }

    /// Create a GoogleDriveProvider scoped to a specific vault inside a configurable top-level namespace.
    ///
    /// Resolves or creates:
    /// `<parent_root>` (e.g. "root") -> `<namespace>` (defaults to "TarFS") -> `<vault_name>`
    ///
    /// The resulting provider's `vault_folder_id` is set directly to the `<vault_name>` directory ID.
    pub fn for_vault(
        auth: OAuthTokenManager,
        namespace: Option<&str>,
        vault_name: &str,
    ) -> Result<Self, CloudError> {
        Self::for_vault_with_transport(auth, namespace, vault_name, Arc::new(HttpTransport::new()))
    }

    /// Create a GoogleDriveProvider with custom transport scoped to a specific vault inside a namespace.
    pub fn for_vault_with_transport(
        auth: OAuthTokenManager,
        namespace: Option<&str>,
        vault_name: &str,
        transport: Arc<dyn CloudTransport>,
    ) -> Result<Self, CloudError> {
        let ns = namespace.unwrap_or(DEFAULT_GDRIVE_NAMESPACE).trim();
        let ns = if ns.is_empty() { DEFAULT_GDRIVE_NAMESPACE } else { ns };

        let root_provider = Self::with_transport(auth, "root", transport);
        let ns_folder_id = root_provider.get_or_create_subfolder("root", ns)?;
        let vault_folder_id = root_provider.get_or_create_subfolder(&ns_folder_id, vault_name)?;

        Ok(Self::with_transport(root_provider.auth, &vault_folder_id, root_provider.transport))
    }

    pub fn with_custom_endpoints(
        mut self,
        api_base: &str,
        upload_base: &str,
    ) -> Self {
        self.api_base = api_base.trim_end_matches('/').to_string();
        self.upload_base = upload_base.trim_end_matches('/').to_string();
        self
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = align_gdrive_buffer_size(size);
        self
    }

    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    pub fn vault_folder_id(&self) -> &str {
        &self.vault_folder_id
    }

    /// Upload the vault header (`tarfs.vault`) directly to the root of the vault folder on Google Drive.
    /// Guarantees strict single-instance overwrite semantics by removing any existing instances first.
    pub fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        while let Some((existing_id, _)) = self.find_file_in_parent(&self.vault_folder_id, "tarfs.vault")? {
            self.delete_file_by_id(&existing_id)?;
        }
        self.upload_metadata_bytes(&self.vault_folder_id, "tarfs.vault", header_bytes)
            .map_err(Into::into)
    }

    /// Download the vault header (`tarfs.vault`) from the root of the vault folder on Google Drive.
    pub fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        if let Some((file_id, _)) = self.find_file_in_parent(&self.vault_folder_id, "tarfs.vault")? {
            let bytes = self.download_file_bytes(&file_id)?;
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }

    /// Delete the entire vault folder (and all nested layers, heads, mounts, and headers) from Google Drive.
    pub fn delete_vault(&self) -> Result<(), CloudError> {
        if self.vault_folder_id != "root" && !self.vault_folder_id.is_empty() {
            self.delete_file_by_id(&self.vault_folder_id)
        } else {
            Err(CloudError::InvalidInput("Cannot delete root folder as a vault".to_string()))
        }
    }

    /// Verify Google Drive connectivity and return `(account_email_or_name, quota_summary)`.
    pub fn test_connection(&self) -> Result<(Option<String>, Option<String>), CloudError> {
        let url = format!(
            "{}/about?fields=user(emailAddress,displayName),storageQuota(limit,usage)",
            self.api_base
        );
        let resp = self.execute_authed(|tok| {
            TransportRequest::new("GET", &url).with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Google Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "Google Drive server error: {}",
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "Google Drive connection test failed: {}",
                resp.text()
            )));
        }
        let json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CloudError::Integrity(e.to_string()))?;
        let account = json
            .get("user")
            .and_then(|u| {
                u.get("emailAddress")
                    .or_else(|| u.get("displayName"))
                    .and_then(|v| v.as_str())
            })
            .map(|s| s.to_string());
        let quota = json.get("storageQuota").and_then(|q| {
            let usage = q.get("usage").and_then(|v| v.as_str());
            let limit = q.get("limit").and_then(|v| v.as_str());
            match (usage, limit) {
                (Some(u), Some(l)) => Some(format!("{u}/{l} bytes")),
                (Some(u), None) => Some(format!("{u} bytes used")),
                _ => None,
            }
        });
        Ok((account, quota))
    }

    /// Discover vaults under `<namespace>/*/tarfs.vault` in Google Drive.
    pub fn discover_vaults_with_transport(
        auth: OAuthTokenManager,
        namespace: Option<&str>,
        api_base: Option<&str>,
        transport: Arc<dyn CloudTransport>,
    ) -> Result<Vec<String>, CloudError> {
        let ns = namespace.unwrap_or(DEFAULT_GDRIVE_NAMESPACE).trim();
        let ns = if ns.is_empty() {
            DEFAULT_GDRIVE_NAMESPACE
        } else {
            ns
        };
        let mut root_provider = Self::with_transport(auth, "root", transport);
        if let Some(base) = api_base {
            let upload_base = root_provider.upload_base.clone();
            root_provider = root_provider.with_custom_endpoints(base, &upload_base);
        }
        let Some((ns_folder_id, _)) = root_provider.find_file_in_parent("root", ns)? else {
            return Ok(Vec::new());
        };

        let query = format!(
            "'{ns_folder_id}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false"
        );
        let files = root_provider.list_files_paginated(&query, "files(id,name)")?;
        let mut vaults = Vec::new();
        for f in files {
            if let (Some(fid), Some(name)) = (
                f.get("id").and_then(|v| v.as_str()),
                f.get("name").and_then(|v| v.as_str()),
            ) {
                if root_provider.find_file_in_parent(fid, "tarfs.vault")?.is_some() {
                    vaults.push(name.to_string());
                }
            }
        }
        vaults.sort();
        Ok(vaults)
    }

    fn list_files_paginated(
        &self,
        query: &str,
        file_fields: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        let mut page_token: Option<String> = None;
        let mut all_files = Vec::new();
        loop {
            let mut url = format!(
                "{}/files?q={}&fields=nextPageToken,{}",
                self.api_base,
                urlencode(query),
                urlencode(file_fields)
            );
            if let Some(ref pt) = page_token {
                url.push_str("&pageToken=");
                url.push_str(&urlencode(pt));
            }
            let resp = self.execute_authed(|tok| {
                TransportRequest::new("GET", &url)
                    .with_header("authorization", &format!("Bearer {tok}"))
            })?;
            if resp.status == 401 || resp.status == 403 {
                return Err(CloudError::Auth(format!(
                    "Google Drive authentication failed (HTTP {}): {}",
                    resp.status,
                    resp.text()
                )));
            }
            if resp.status == 429 {
                return Err(CloudError::RateLimited(resp.text()));
            }
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!(
                    "Google Drive server error: {}",
                    resp.text()
                )));
            }
            if !resp.is_success() {
                return Err(CloudError::Storage(format!(
                    "Google Drive list failed (HTTP {}): {}",
                    resp.status,
                    resp.text()
                )));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)
                .map_err(|e| CloudError::Integrity(e.to_string()))?;
            if let Some(files) = json.get("files").and_then(|v| v.as_array()) {
                all_files.extend(files.iter().cloned());
            }
            page_token = json
                .get("nextPageToken")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            if page_token.is_none() {
                break;
            }
        }
        Ok(all_files)
    }

    /// Prune loose test artifacts from the Google Drive root folder ("root"):
    /// deletes all files named "tarfs.vault" in root, and deletes any "layers", "heads", "mounts" folders in root.
    pub fn prune_root_test_artifacts(&self) -> Result<usize, CloudError> {
        let query = "'root' in parents and trashed = false and (name = 'tarfs.vault' or name = 'layers' or name = 'heads' or name = 'mounts')";
        let url = format!("{}/files?q={}&fields=files(id,name,mimeType)", self.api_base, urlencode(query));

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("GET", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("Drive list query failed: {}", resp.text())));
        }

        let json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CloudError::Integrity(e.to_string()))?;

        let mut count = 0;
        if let Some(files) = json.get("files").and_then(|f| f.as_array()) {
            for file in files {
                if let Some(fid) = file.get("id").and_then(|v| v.as_str()) {
                    let name = file.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    println!("Pruning root test artifact: {} ({})", name, fid);
                    let _ = self.delete_file_by_id(fid);
                    count += 1;
                }
            }
        }
        Ok(count)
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

    fn find_file_in_parent(
        &self,
        parent_id: &str,
        name: &str,
    ) -> Result<Option<(String, u64)>, CloudError> {
        let query = format!("'{}' in parents and name = '{}' and trashed = false", parent_id, name.replace('\'', "\\'"));
        let url = format!("{}/files?q={}&fields=files(id,name,size)&pageSize=10", self.api_base, urlencode(&query));

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("GET", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 404 {
            return Ok(None);
        }
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status == 429 {
            return Err(CloudError::RateLimited(resp.text()));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("Drive server error (HTTP {}): {}", resp.status, resp.text())));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("Drive list query failed (HTTP {}): {}", resp.status, resp.text())));
        }

        let json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CloudError::Integrity(e.to_string()))?;

        if let Some(files) = json.get("files").and_then(|f| f.as_array()) {
            if let Some(first) = files.first() {
                let id = first.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                let size = first.get("size").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                return Ok(Some((id, size)));
            }
        }
        Ok(None)
    }

    pub fn get_or_create_subfolder(&self, parent_id: &str, folder_name: &str) -> Result<String, CloudError> {
        let cache_key = format!("{parent_id}/{folder_name}");
        {
            let cache = self.folder_cache.lock_or_recover();
            if let Some(id) = cache.folders.get(&cache_key) {
                return Ok(id.clone());
            }
        }

        if let Some((id, _)) = self.find_file_in_parent(parent_id, folder_name)? {
            let mut cache = self.folder_cache.lock_or_recover();
            cache.folders.insert(cache_key, id.clone());
            return Ok(id);
        }

        let url = format!("{}/files", self.api_base);
        let metadata = serde_json::json!({
            "name": folder_name,
            "mimeType": "application/vnd.google-apps.folder",
            "parents": [parent_id],
        });
        let body = serde_json::to_vec(&metadata)?;

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("POST", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
                .with_header("content-type", "application/json; charset=UTF-8")
                .with_body(body.clone())
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("Drive server error (HTTP {}): {}", resp.status, resp.text())));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("Drive folder create failed (HTTP {}): {}", resp.status, resp.text())));
        }

        let json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| CloudError::Integrity(e.to_string()))?;
        let id = json.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
            CloudError::Integrity("Missing 'id' in folder create response".to_string())
        })?;

        let created_id = id.to_string();
        let mut cache = self.folder_cache.lock_or_recover();
        cache.folders.insert(cache_key, created_id.clone());
        Ok(created_id)
    }

    pub fn layers_folder_id(&self) -> Result<String, CloudError> {
        self.get_or_create_subfolder(&self.vault_folder_id, "layers")
    }

    pub fn heads_view_folder_id(&self, view_name: &str) -> Result<String, CloudError> {
        validate_id("view name", view_name).map_err(|e| CloudError::InvalidInput(e.to_string()))?;
        let heads_root = self.get_or_create_subfolder(&self.vault_folder_id, "heads")?;
        self.get_or_create_subfolder(&heads_root, view_name)
    }

    pub fn mounts_view_folder_id(&self, view_name: &str) -> Result<String, CloudError> {
        validate_id("view name", view_name).map_err(|e| CloudError::InvalidInput(e.to_string()))?;
        let mounts_root = self.get_or_create_subfolder(&self.vault_folder_id, "mounts")?;
        self.get_or_create_subfolder(&mounts_root, view_name)
    }

    fn upload_resumable_with_progress(
        &self,
        parent_id: &str,
        file_name: &str,
        reader: &mut dyn Read,
        total_len: u64,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<(), CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let init_url = format!("{}/files?uploadType=resumable", self.upload_base);
        let metadata = serde_json::json!({
            "name": file_name,
            "parents": [parent_id],
        });
        let body = serde_json::to_vec(&metadata)?;

        let init_resp = self.execute_authed(|tok| {
            TransportRequest::new("POST", &init_url)
                .with_header("authorization", &format!("Bearer {tok}"))
                .with_header("content-type", "application/json; charset=UTF-8")
                .with_header("x-upload-content-length", &total_len.to_string())
                .with_header("x-upload-content-type", "application/octet-stream")
                .with_body(body.clone())
        })?;
        if init_resp.status == 401 || init_resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                init_resp.status,
                init_resp.text()
            )));
        }
        if init_resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("Drive server error (HTTP {}): {}", init_resp.status, init_resp.text())));
        }
        if !init_resp.is_success() {
            return Err(CloudError::Storage(format!("Drive resumable init failed (HTTP {}): {}", init_resp.status, init_resp.text())));
        }

        let session_url = init_resp
            .headers
            .get("location")
            .cloned()
            .ok_or_else(|| CloudError::Storage("Missing Location header in resumable upload response".to_string()))?;

        let mut offset = 0u64;
        let cancel_ref = progress.and_then(|p| p.cancel.as_deref());
        let chunk_cap = align_gdrive_buffer_size(self.buffer_size.min(self.budget.max_bytes()));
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

            let chunk_req = TransportRequest::new("PUT", &session_url)
                .with_header("content-range", &range_header)
                .with_header("content-length", &to_read.to_string())
                .with_body(body);

            let cancel_only = progress.map(|p| p.cancel_only());
            let chunk_resp = self
                .transport
                .execute_with_progress(chunk_req, cancel_only.as_ref())?;
            if chunk_resp.status != 308 && !chunk_resp.is_success() {
                if chunk_resp.status >= 500 {
                    return Err(CloudError::Unavailable(format!("Drive chunk upload server error: {}", chunk_resp.text())));
                }
                return Err(CloudError::Storage(format!("Drive chunk upload failed (HTTP {}): {}", chunk_resp.status, chunk_resp.text())));
            }

            offset += to_read as u64;
            if let Some(p) = progress {
                p.report(offset, Some(total_len));
            }
        }

        Ok(())
    }

    fn upload_metadata_bytes(
        &self,
        parent_id: &str,
        file_name: &str,
        data: &[u8],
    ) -> Result<(), CloudError> {
        let url = format!("{}/files?uploadType=multipart", self.upload_base);
        let boundary = format!("tarfs_boundary_{}", uuid::Uuid::new_v4().simple());
        let metadata = serde_json::json!({
            "name": file_name,
            "parents": [parent_id],
        });

        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n").as_bytes());
        body.extend_from_slice(serde_json::to_string(&metadata)?.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("POST", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
                .with_header("content-type", &format!("multipart/related; boundary={boundary}"))
                .with_body(body.clone())
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("Drive server error (HTTP {}): {}", resp.status, resp.text())));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("Drive metadata upload failed (HTTP {}): {}", resp.status, resp.text())));
        }
        Ok(())
    }

    fn download_file_to_writer_with_progress(
        &self,
        file_id: &str,
        writer: &mut dyn Write,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<(), CloudError> {
        let url = format!("{}/files/{}?alt=media", self.api_base, file_id);
        let resp = self.execute_authed_streaming_download(
            |tok| {
                TransportRequest::new("GET", &url)
                    .with_header("authorization", &format!("Bearer {tok}"))
            },
            writer,
            progress,
        )?;
        if resp.status == 404 {
            return Err(CloudError::NotFound(file_id.to_string()));
        }
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "Drive server error: {}",
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "Drive download failed: {}",
                resp.text()
            )));
        }
        Ok(())
    }

    fn download_file_bytes(&self, file_id: &str) -> Result<Vec<u8>, CloudError> {
        let mut buf = Vec::new();
        self.download_file_to_writer_with_progress(file_id, &mut buf, None)?;
        Ok(buf)
    }

    fn delete_file_by_id(&self, file_id: &str) -> Result<(), CloudError> {
        let url = format!("{}/files/{}", self.api_base, file_id);

        let resp = self.execute_authed(|tok| {
            TransportRequest::new("DELETE", &url)
                .with_header("authorization", &format!("Bearer {tok}"))
        })?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "Drive authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if !resp.is_success() && resp.status != 404 {
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!("Drive server error: {}", resp.text())));
            }
            return Err(CloudError::Storage(format!("Drive delete failed: {}", resp.text())));
        }
        Ok(())
    }
}

pub struct GoogleDriveStagedWriter {
    layer_id: String,
    provider: Arc<GoogleDriveProvider>,
    temp_tar: tempfile::NamedTempFile,
}

impl Write for GoogleDriveStagedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.temp_tar.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.temp_tar.flush()
    }
}

impl StagedLayerWriter for GoogleDriveStagedWriter {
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

impl tarfs_tar::LayerRangeReader for GoogleDriveProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            if len == 0 {
                return Ok(Vec::new());
            }

            let layers_dir = self.layers_folder_id()?;
            let tar_name = format!("{layer_id}.tar");
            let (file_id, _) = self
                .find_file_in_parent(&layers_dir, &tar_name)?
                .ok_or_else(|| anyhow!("Layer archive '{tar_name}' not found on Google Drive"))?;

            let end = offset
                .checked_add(len as u64)
                .and_then(|v| v.checked_sub(1))
                .ok_or_else(|| anyhow!("Arithmetic overflow computing byte range"))?;

            let url = format!("{}/files/{}?alt=media", self.api_base, file_id);
            let range_header = format!("bytes={offset}-{end}");

            let resp = self.execute_authed(|tok| {
                TransportRequest::new("GET", &url)
                    .with_header("authorization", &format!("Bearer {tok}"))
                    .with_header("range", &range_header)
            })?;
            if resp.status == 401 || resp.status == 403 {
                return Err(CloudError::Auth(format!(
                    "Drive authentication failed (HTTP {}): {}",
                    resp.status,
                    resp.text()
                ))
                .into());
            }
            if !resp.is_success() && resp.status != 206 {
                if resp.status >= 500 {
                    return Err(CloudError::Unavailable(format!("Drive server error (HTTP {}): {}", resp.status, resp.text())).into());
                }
                return Err(CloudError::Storage(format!("Drive Range GET failed (HTTP {}): {}", resp.status, resp.text())).into());
            }

            Ok(resp.body)
        })
    }
}

impl GoogleDriveProvider {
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
            let layers_dir = self.layers_folder_id()?;

            let tar_name = format!("{layer_id}.tar");
            self.upload_resumable_with_progress(&layers_dir, &tar_name, tar_reader, tar_len, progress)?;

            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            let idx_name = format!("{layer_id}.idx.enc");
            self.upload_metadata_bytes(&layers_dir, &idx_name, idx_bytes)?;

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
            let layers_dir = self.layers_folder_id()?;
            let (file_id, _) = match self.find_file_in_parent(&layers_dir, &format!("{layer_id}.tar"))? {
                Some(f) => f,
                None => return Ok(false),
            };

            self.download_file_to_writer_with_progress(&file_id, writer, progress)?;
            Ok(true)
        })
    }
}

impl RemoteStorageProvider for GoogleDriveProvider {
    fn provider_name(&self) -> &str {
        "google-drive"
    }

    fn stage_layer_writer(&self, layer_id: &str) -> Result<Box<dyn StagedLayerWriter>> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let tmp = tempfile::NamedTempFile::new()
                .with_context(|| "Failed to create temporary file for Google Drive staged upload")?;
            Ok(Box::new(GoogleDriveStagedWriter {
                layer_id: layer_id.to_string(),
                provider: Arc::new(Self {
                    auth: self.auth.clone(),
                    vault_folder_id: self.vault_folder_id.clone(),
                    buffer_size: self.buffer_size,
                    budget: self.budget.clone(),
                    transport: self.transport.clone(),
                    folder_cache: Mutex::new(FolderCache::default()),
                    api_base: self.api_base.clone(),
                    upload_base: self.upload_base.clone(),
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
            let layers_dir = self.layers_folder_id()?;
            let tar = self.find_file_in_parent(&layers_dir, &format!("{layer_id}.tar"))?;
            let idx = self.find_file_in_parent(&layers_dir, &format!("{layer_id}.idx.enc"))?;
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
            let heads_root = self.get_or_create_subfolder(&self.vault_folder_id, "heads")?;
            let query = format!("'{}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false", heads_root);
            let files = self.list_files_paginated(&query, "files(name)")?;
            let mut list = Vec::new();
            for f in files {
                if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                    list.push(name.to_string());
                }
            }
            list.sort();
            Ok(list)
        })
    }

    fn list_remote_layers(&self) -> Result<Option<Vec<String>>> {
        wrap_remote_err(|| {
            let layers_dir = self.layers_folder_id()?;
            let query = format!("'{}' in parents and trashed = false", layers_dir);
            let files = self.list_files_paginated(&query, "files(name)")?;
            let mut ids = std::collections::BTreeSet::new();
            for f in files {
                if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                    let lid_opt = name
                        .strip_suffix(".tar")
                        .or_else(|| name.strip_suffix(".idx.enc"));
                    if let Some(lid) = lid_opt {
                        if validate_id("layer id", lid).is_ok() {
                            ids.insert(lid.to_string());
                        }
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
            for root_name in ["heads", "mounts"] {
                if let Some((root_id, _)) = self.find_file_in_parent(&self.vault_folder_id, root_name)? {
                    while let Some((view_dir_id, _)) = self.find_file_in_parent(&root_id, view_name)? {
                        self.delete_file_by_id(&view_dir_id)?;
                        deleted = true;
                    }
                }
            }
            *self.folder_cache.lock_or_recover() = FolderCache::default();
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
            let layers_dir = self.layers_folder_id()?;
            let (file_id, _) = match self.find_file_in_parent(&layers_dir, &format!("{layer_id}.idx.enc"))? {
                Some(f) => f,
                None => return Ok(None),
            };

            let bytes = self.download_file_bytes(&file_id)?;
            Ok(Some(bytes))
        })
    }

    fn register_mount(&self, view_name: &str, record: &MountRecord) -> Result<()> {
        wrap_remote_err(|| {
            record.validate()?;
            let mounts_dir = self.mounts_view_folder_id(view_name)?;
            let json_bytes = serde_json::to_vec(record)?;
            let mount_file = format!("{}.mount", record.mount_id);
            while let Some((existing_id, _)) = self.find_file_in_parent(&mounts_dir, &mount_file)? {
                self.delete_file_by_id(&existing_id)?;
            }
            self.upload_metadata_bytes(&mounts_dir, &mount_file, &json_bytes)?;
            Ok(())
        })
    }

    fn remove_mount(&self, view_name: &str, mount_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("mount id", mount_id)?;
            let mounts_dir = self.mounts_view_folder_id(view_name)?;
            let file_name = format!("{mount_id}.mount");
            if let Some((file_id, _)) = self.find_file_in_parent(&mounts_dir, &file_name)? {
                self.delete_file_by_id(&file_id)?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn delete_layer(&self, layer_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let layers_dir = self.layers_folder_id()?;
            let mut deleted = false;
            for ext in ["tar", "idx.enc"] {
                let file_name = format!("{layer_id}.{ext}");
                if let Some((file_id, _)) = self.find_file_in_parent(&layers_dir, &file_name)? {
                    self.delete_file_by_id(&file_id)?;
                    deleted = true;
                }
            }
            Ok(deleted)
        })
    }

    fn list_mounts(&self, view_name: &str, include_expired: bool) -> Result<Vec<MountRecord>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let mounts_dir = self.mounts_view_folder_id(view_name)?;
            let query = format!("'{}' in parents and name contains '.mount' and trashed = false", mounts_dir);
            let arr = self.list_files_paginated(&query, "files(id,name)")?;
            let mut file_ids = Vec::new();
            for f in arr {
                if let Some(id) = f.get("id").and_then(|v| v.as_str()) {
                    file_ids.push(id.to_string());
                }
            }

            let mut records = Vec::new();
            for fid in file_ids {
                let bytes = match self.download_file_bytes(&fid) {
                    Ok(b) => b,
                    Err(CloudError::NotFound(_)) => continue,
                    Err(e) => return Err(e.into()),
                };
                if let Ok(rec) = serde_json::from_slice::<MountRecord>(&bytes) {
                    if rec.validate().is_ok() {
                        if include_expired || !rec.is_expired() {
                            records.push(rec);
                        }
                    }
                }
            }
            records.sort_by(|a, b| a.mount_id.cmp(&b.mount_id));
            Ok(records)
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
                return Err(anyhow!("Retained tip '{retained_tip_id}' does not exist on Google Drive"));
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

            let heads_dir = self.heads_view_folder_id(view_name)?;
            let file_name = format!("{head_id}.head");
            if let Some((fid, _)) = self.find_file_in_parent(&heads_dir, &file_name)? {
                self.delete_file_by_id(&fid)?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> Result<()> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("head id", head_id)?;
            let heads_dir = self.heads_view_folder_id(view_name)?;
            let file_name = format!("{head_id}.head");
            self.upload_metadata_bytes(&heads_dir, &file_name, head_bytes)?;
            Ok(())
        })
    }

    fn list_view_heads(&self, view_name: &str) -> Result<Vec<String>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let heads_dir = self.heads_view_folder_id(view_name)?;
            let query = format!("'{}' in parents and name contains '.head' and trashed = false", heads_dir);
            let files = self.list_files_paginated(&query, "files(name)")?;
            let mut list = Vec::new();
            for f in files {
                if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                    if let Some(head_id) = name.strip_suffix(".head") {
                        list.push(head_id.to_string());
                    }
                }
            }
            list.sort();
            Ok(list)
        })
    }

    fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("head id", head_id)?;
            let heads_dir = self.heads_view_folder_id(view_name)?;
            let file_name = format!("{head_id}.head");
            let (file_id, _) = match self.find_file_in_parent(&heads_dir, &file_name)? {
                Some(f) => f,
                None => return Ok(None),
            };

            let bytes = self.download_file_bytes(&file_id)?;
            Ok(Some(bytes))
        })
    }

    fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        wrap_remote_err(|| GoogleDriveProvider::upload_vault_header(self, header_bytes))
    }

    fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| GoogleDriveProvider::download_vault_header(self))
    }
}

fn urlencode(input: &str) -> String {
    let mut encoded = String::new();
    for b in input.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(b as char);
            }
            _ => {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
    }
    encoded
}

