//! Amazon S3 and S3-compatible (Cloudflare R2, MinIO, Backblaze B2) storage provider.

use anyhow::{anyhow, Context, Result};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::sync::Arc;
use tarfs_tar::validate::validate_id;
use tarfs_vfs::{
    MountRecord, RemoteStorageProvider, StagedLayerWriter, SubsumptionProof,
    DEFAULT_STREAM_BUFFER_SIZE, MAX_STREAM_BUFFER_SIZE, MIN_STREAM_BUFFER_SIZE,
};

use crate::auth::S3Credentials;
use crate::error::{wrap_remote_err, CloudError};
use crate::transport::{
    shared_cloud_transfer_budget, CloudTransport, HttpTransport, RequestBody, SlabLease,
    TransferBufferBudget, TransportRequest,
};

type HmacSha256 = Hmac<Sha256>;

/// Amazon S3 requires non-final multipart upload parts to be at least 5 MiB.
pub const S3_MIN_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024;

pub struct S3StorageProvider {
    credentials: S3Credentials,
    bucket: String,
    prefix: String,
    buffer_size: usize,
    budget: Arc<TransferBufferBudget>,
    transport: Arc<dyn CloudTransport>,
}

impl S3StorageProvider {
    pub fn new(credentials: S3Credentials, bucket: &str, prefix: &str) -> Self {
        Self::with_transport(credentials, bucket, prefix, Arc::new(HttpTransport::new()))
    }

    /// Create an S3StorageProvider scoped to a specific vault inside a configurable top-level namespace.
    pub fn for_vault(
        credentials: S3Credentials,
        bucket: &str,
        namespace: Option<&str>,
        vault_name: &str,
    ) -> Self {
        Self::for_vault_with_transport(
            credentials,
            bucket,
            namespace,
            vault_name,
            Arc::new(HttpTransport::new()),
        )
    }

    /// Create an S3StorageProvider with custom transport scoped to a specific vault inside a namespace.
    pub fn for_vault_with_transport(
        credentials: S3Credentials,
        bucket: &str,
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
        let prefix = format!("{ns}/{vault}");
        Self::with_transport(credentials, bucket, &prefix, transport)
    }

    pub fn with_transport(
        credentials: S3Credentials,
        bucket: &str,
        prefix: &str,
        transport: Arc<dyn CloudTransport>,
    ) -> Self {
        Self {
            credentials,
            bucket: bucket.to_string(),
            prefix: prefix.trim_matches('/').to_string(),
            buffer_size: DEFAULT_STREAM_BUFFER_SIZE,
            budget: shared_cloud_transfer_budget(),
            transport,
        }
    }

    pub fn with_transfer_budget(mut self, budget: Arc<TransferBufferBudget>) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_buffer_size(mut self, size: usize) -> Self {
        self.buffer_size = size.clamp(MIN_STREAM_BUFFER_SIZE, MAX_STREAM_BUFFER_SIZE);
        self
    }

    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Upload the vault header (`tarfs.vault`) directly under the vault prefix in S3.
    pub fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        self.put_object("tarfs.vault", header_bytes.to_vec())
            .map_err(Into::into)
    }

    /// Download the vault header (`tarfs.vault`) from the vault prefix in S3.
    pub fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        self.get_object("tarfs.vault", None).map_err(Into::into)
    }

    /// Delete all objects under this vault's S3 prefix.
    pub fn delete_vault(&self) -> Result<(), CloudError> {
        if self.prefix.is_empty() {
            return Err(CloudError::InvalidInput(
                "Cannot delete entire S3 bucket when vault prefix is empty".to_string(),
            ));
        }
        let keys = self.list_objects_with_prefix("")?;
        for key in keys {
            self.delete_object(&key)?;
        }
        Ok(())
    }

    /// Verify S3 bucket connectivity and credentials via a bounded `ListObjectsV2` call.
    pub fn test_connection(&self) -> Result<(), CloudError> {
        let base_url = if let Some(endpoint) = &self.credentials.endpoint {
            let ep = endpoint.trim_end_matches('/');
            format!("{}/{}?list-type=2&max-keys=1", ep, self.bucket)
        } else {
            format!(
                "https://{}.s3.{}.amazonaws.com/?list-type=2&max-keys=1",
                self.bucket, self.credentials.region
            )
        };
        let payload_hash = hex::encode(Sha256::digest(b""));
        let mut req = TransportRequest::new("GET", &base_url);
        self.sign_request("GET", &base_url, &payload_hash, &mut req)?;
        let resp = self.transport.execute(req)?;
        if resp.status == 401 || resp.status == 403 {
            return Err(CloudError::Auth(format!(
                "S3 authentication failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "S3 server error (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "S3 connection test failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        Ok(())
    }

    /// Discover vaults under `<namespace>/*/tarfs.vault` in S3.
    pub fn discover_vaults_with_transport(
        credentials: S3Credentials,
        bucket: &str,
        namespace: Option<&str>,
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
        let ns_provider = Self::with_transport(credentials, bucket, ns, transport);
        let keys = ns_provider.list_objects_with_prefix("")?;
        let mut vaults = Vec::new();
        for key in keys {
            if let Some(vault_name) = key.strip_suffix("/tarfs.vault") {
                if !vault_name.is_empty() && !vault_name.contains('/') {
                    vaults.push(vault_name.to_string());
                }
            }
        }
        vaults.sort();
        vaults.dedup();
        Ok(vaults)
    }

    fn object_key(&self, relative_path: &str) -> String {
        let clean = relative_path.trim_start_matches('/');
        if self.prefix.is_empty() {
            clean.to_string()
        } else {
            format!("{}/{}", self.prefix, clean)
        }
    }

    fn endpoint_url(&self, object_key: &str) -> String {
        let encoded_key = object_key
            .split('/')
            .map(|seg| urlencoding_segment(seg))
            .collect::<Vec<_>>()
            .join("/");

        if let Some(endpoint) = &self.credentials.endpoint {
            let ep = endpoint.trim_end_matches('/');
            format!("{}/{}/{}", ep, self.bucket, encoded_key)
        } else {
            format!("https://{}.s3.{}.amazonaws.com/{}", self.bucket, self.credentials.region, encoded_key)
        }
    }

    fn sign_request(
        &self,
        method: &str,
        url_str: &str,
        payload_hash: &str,
        req: &mut TransportRequest,
    ) -> Result<(), CloudError> {
        let now = chrono::Utc::now();
        let date_time = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date = now.format("%Y%m%d").to_string();

        let parsed_url = reqwest::Url::parse(url_str)
            .map_err(|e| CloudError::InvalidInput(format!("Invalid URL: {e}")))?;

        let host = parsed_url
            .host_str()
            .ok_or_else(|| CloudError::InvalidInput("Missing host in S3 URL".to_string()))?;

        req.headers.insert("host".to_string(), host.to_string());
        req.headers.insert("x-amz-date".to_string(), date_time.clone());
        req.headers.insert("x-amz-content-sha256".to_string(), payload_hash.to_string());

        if let Some(token) = &self.credentials.session_token {
            req.headers.insert("x-amz-security-token".to_string(), token.as_str().to_string());
        }

        let mut header_keys = vec!["host", "x-amz-content-sha256", "x-amz-date"];
        if self.credentials.session_token.is_some() {
            header_keys.push("x-amz-security-token");
        }
        header_keys.sort();

        let signed_headers = header_keys.join(";");
        let mut canonical_headers = String::new();
        for k in &header_keys {
            let v = req.headers.get(*k).unwrap().trim();
            canonical_headers.push_str(&format!("{k}:{v}\n"));
        }

        let canonical_uri = parsed_url.path();
        let canonical_query = parsed_url.query().unwrap_or("");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );

        let mut hasher = Sha256::new();
        hasher.update(canonical_request.as_bytes());
        let canonical_req_hash = hex::encode(hasher.finalize());

        let credential_scope = format!("{date}/{}/s3/aws4_request", self.credentials.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{date_time}\n{credential_scope}\n{canonical_req_hash}"
        );

        let signing_key = get_signature_key(
            self.credentials.secret_access_key.as_str(),
            &date,
            &self.credentials.region,
            "s3",
        )?;

        let mut mac = HmacSha256::new_from_slice(&signing_key)
            .map_err(|e| CloudError::Auth(format!("HMAC init error: {e}")))?;
        mac.update(string_to_sign.as_bytes());
        let signature = hex::encode(mac.finalize().into_bytes());

        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.credentials.access_key_id
        );

        req.headers.insert("authorization".to_string(), auth_header);
        Ok(())
    }

    fn put_object(&self, relative_path: &str, body: impl Into<RequestBody>) -> Result<(), CloudError> {
        self.put_object_with_progress(relative_path, body, None)
    }

    fn put_object_with_progress(
        &self,
        relative_path: &str,
        body: impl Into<RequestBody>,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<(), CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let body: RequestBody = body.into();
        let key = self.object_key(relative_path);
        let url = self.endpoint_url(&key);

        let payload_hash = body.sha256_hex();

        let mut req = TransportRequest::new("PUT", &url).with_body(body);
        self.sign_request("PUT", &url, &payload_hash, &mut req)?;

        let cancel_only = progress.map(|p| p.cancel_only());
        let resp = self
            .transport
            .execute_with_progress(req, cancel_only.as_ref())?;
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!("S3 server error (HTTP {}): {}", resp.status, resp.text())));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!("S3 PutObject failed (HTTP {}): {}", resp.status, resp.text())));
        }
        Ok(())
    }

    fn initiate_multipart_upload(
        &self,
        relative_path: &str,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<String, CloudError> {
        let key = self.object_key(relative_path);
        let url = format!("{}?uploads=", self.endpoint_url(&key));
        let payload_hash = hex::encode(Sha256::digest(b""));
        let mut req = TransportRequest::new("POST", &url);
        self.sign_request("POST", &url, &payload_hash, &mut req)?;

        let cancel_only = progress.map(|p| p.cancel_only());
        let resp = self
            .transport
            .execute_with_progress(req, cancel_only.as_ref())?;
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "S3 InitiateMultipartUpload server error (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "S3 InitiateMultipartUpload failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        let xml = resp.text();
        extract_xml_tag(&xml, "UploadId").ok_or_else(|| {
            CloudError::Integrity("Missing <UploadId> in S3 InitiateMultipartUpload response".to_string())
        })
    }

    fn upload_part(
        &self,
        relative_path: &str,
        upload_id: &str,
        part_number: usize,
        body: RequestBody,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<String, CloudError> {
        let key = self.object_key(relative_path);
        let url = format!(
            "{}?partNumber={part_number}&uploadId={}",
            self.endpoint_url(&key),
            urlencoding_segment(upload_id)
        );
        let payload_hash = body.sha256_hex();
        let mut req = TransportRequest::new("PUT", &url).with_body(body);
        self.sign_request("PUT", &url, &payload_hash, &mut req)?;

        let cancel_only = progress.map(|p| p.cancel_only());
        let resp = self
            .transport
            .execute_with_progress(req, cancel_only.as_ref())?;
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "S3 UploadPart server error (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "S3 UploadPart failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        let etag = resp
            .headers
            .get("etag")
            .cloned()
            .unwrap_or_else(|| format!("\"{payload_hash}\""));
        Ok(etag)
    }

    fn complete_multipart_upload(
        &self,
        relative_path: &str,
        upload_id: &str,
        parts: &[(usize, String)],
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<(), CloudError> {
        let key = self.object_key(relative_path);
        let url = format!(
            "{}?uploadId={}",
            self.endpoint_url(&key),
            urlencoding_segment(upload_id)
        );
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in parts {
            xml.push_str(&format!(
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let body = xml.into_bytes();
        let payload_hash = hex::encode(Sha256::digest(&body));
        let mut req = TransportRequest::new("POST", &url)
            .with_header("content-type", "application/xml")
            .with_body(body);
        self.sign_request("POST", &url, &payload_hash, &mut req)?;

        let cancel_only = progress.map(|p| p.cancel_only());
        let resp = self
            .transport
            .execute_with_progress(req, cancel_only.as_ref())?;
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "S3 CompleteMultipartUpload server error (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        if !resp.is_success() {
            return Err(CloudError::Storage(format!(
                "S3 CompleteMultipartUpload failed (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        let resp_xml = resp.text();
        if resp_xml.contains("<Error>") || extract_xml_tag(&resp_xml, "Error").is_some() {
            let code = extract_xml_tag(&resp_xml, "Code").unwrap_or_else(|| "Unknown".to_string());
            let msg = extract_xml_tag(&resp_xml, "Message").unwrap_or(resp_xml);
            return Err(CloudError::Storage(format!(
                "S3 CompleteMultipartUpload returned embedded error ({code}): {msg}"
            )));
        }
        Ok(())
    }

    fn abort_multipart_upload(&self, relative_path: &str, upload_id: &str) -> Result<(), CloudError> {
        let key = self.object_key(relative_path);
        let url = format!(
            "{}?uploadId={}",
            self.endpoint_url(&key),
            urlencoding_segment(upload_id)
        );
        let payload_hash = hex::encode(Sha256::digest(b""));
        let mut req = TransportRequest::new("DELETE", &url);
        self.sign_request("DELETE", &url, &payload_hash, &mut req)?;
        let resp = self.transport.execute(req)?;
        if resp.status == 404 || resp.is_success() {
            return Ok(());
        }
        if resp.status >= 500 {
            return Err(CloudError::Unavailable(format!(
                "S3 AbortMultipartUpload server error (HTTP {}): {}",
                resp.status,
                resp.text()
            )));
        }
        Err(CloudError::Storage(format!(
            "S3 AbortMultipartUpload failed (HTTP {}): {}",
            resp.status,
            resp.text()
        )))
    }

    fn upload_tar_stream_bounded(
        &self,
        relative_path: &str,
        tar_reader: &mut dyn Read,
        tar_len: u64,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<(), CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let cancel_ref = progress.and_then(|p| p.cancel.as_deref());
        let budget_max = self.budget.max_bytes();
        // Non-final S3 multipart parts must be >= 5 MiB (clamped to budget_max for small test budgets).
        let min_part = S3_MIN_MULTIPART_PART_SIZE.min(budget_max);
        let part_cap = self.buffer_size.clamp(min_part, budget_max).max(1);
        let _pool_guard = self.budget.acquire_pool_guard();

        if tar_len <= part_cap as u64 {
            let mut slabs = self.budget.acquire_slabs(tar_len as usize, cancel_ref)?;
            for s in &mut slabs {
                tar_reader.read_exact(s.as_mut_slice())?;
            }
            let body = RequestBody::from_chunks(
                slabs.into_iter().map(SlabLease::into_bytes).collect(),
            );
            self.put_object_with_progress(relative_path, body, progress)?;
            if let Some(p) = progress {
                p.report(tar_len, Some(tar_len));
            }
            return Ok(());
        }

        let upload_id = self.initiate_multipart_upload(relative_path, progress)?;
        let mut parts = Vec::new();
        let mut offset = 0u64;
        let mut part_number = 1usize;

        let upload_res = (|| -> Result<(), CloudError> {
            while offset < tar_len {
                if let Some(p) = progress {
                    p.check_cancelled()?;
                }
                let to_read = (tar_len - offset).min(part_cap as u64) as usize;
                let mut slabs = self.budget.acquire_slabs(to_read, cancel_ref)?;
                for s in &mut slabs {
                    tar_reader.read_exact(s.as_mut_slice())?;
                }
                let body = RequestBody::from_chunks(
                    slabs.into_iter().map(SlabLease::into_bytes).collect(),
                );
                let etag = self.upload_part(
                    relative_path,
                    &upload_id,
                    part_number,
                    body,
                    progress,
                )?;
                parts.push((part_number, etag));
                part_number += 1;
                offset += to_read as u64;
                if let Some(p) = progress {
                    p.report(offset, Some(tar_len));
                }
            }
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            self.complete_multipart_upload(relative_path, &upload_id, &parts, progress)?;
            Ok(())
        })();

        if let Err(upload_err) = upload_res {
            if let Err(abort_err) = self.abort_multipart_upload(relative_path, &upload_id) {
                return Err(CloudError::Storage(format!(
                    "{upload_err}; additionally, S3 AbortMultipartUpload cleanup failed: {abort_err}"
                )));
            }
            return Err(upload_err);
        }
        Ok(())
    }

    fn get_object(&self, relative_path: &str, range: Option<&str>) -> Result<Option<Vec<u8>>, CloudError> {
        self.get_object_with_progress(relative_path, range, None)
    }

    fn get_object_streaming_with_progress(
        &self,
        relative_path: &str,
        writer: &mut dyn Write,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<bool, CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let key = self.object_key(relative_path);
        let url = self.endpoint_url(&key);
        let payload_hash = hex::encode(Sha256::digest(b""));

        let mut req = TransportRequest::new("GET", &url);
        self.sign_request("GET", &url, &payload_hash, &mut req)?;

        let resp = self.transport.execute_streaming_download(
            req,
            writer,
            progress,
            &self.budget,
        )?;
        if resp.status == 404 {
            return Ok(false);
        }
        if !resp.is_success() {
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!("S3 server error: {}", resp.text())));
            }
            return Err(CloudError::Storage(format!("S3 GetObject failed: {}", resp.text())));
        }
        Ok(true)
    }

    fn get_object_with_progress(
        &self,
        relative_path: &str,
        range: Option<&str>,
        progress: Option<&crate::transport::TransferProgress>,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let key = self.object_key(relative_path);
        let url = self.endpoint_url(&key);
        let payload_hash = hex::encode(Sha256::digest(b""));

        let mut req = TransportRequest::new("GET", &url);
        if let Some(r) = range {
            req = req.with_header("range", r);
        }
        self.sign_request("GET", &url, &payload_hash, &mut req)?;

        let resp = self.transport.execute_with_progress(req, progress)?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !resp.is_success() && resp.status != 206 {
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!("S3 server error: {}", resp.text())));
            }
            return Err(CloudError::Storage(format!("S3 GetObject failed: {}", resp.text())));
        }
        Ok(Some(resp.body))
    }

    fn head_object(&self, relative_path: &str) -> Result<bool, CloudError> {
        let key = self.object_key(relative_path);
        let url = self.endpoint_url(&key);
        let payload_hash = hex::encode(Sha256::digest(b""));

        let mut req = TransportRequest::new("HEAD", &url);
        self.sign_request("HEAD", &url, &payload_hash, &mut req)?;

        let resp = self.transport.execute(req)?;
        if resp.status == 404 {
            return Ok(false);
        }
        if !resp.is_success() {
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!("S3 server error (HTTP {})", resp.status)));
            }
            return Err(CloudError::Storage(format!("S3 HeadObject failed (HTTP {})", resp.status)));
        }
        Ok(true)
    }

    fn delete_object(&self, relative_path: &str) -> Result<bool, CloudError> {
        let key = self.object_key(relative_path);
        let url = self.endpoint_url(&key);
        let payload_hash = hex::encode(Sha256::digest(b""));

        let mut req = TransportRequest::new("DELETE", &url);
        self.sign_request("DELETE", &url, &payload_hash, &mut req)?;

        let resp = self.transport.execute(req)?;
        if resp.status == 404 {
            return Ok(false);
        }
        if !resp.is_success() {
            if resp.status >= 500 {
                return Err(CloudError::Unavailable(format!("S3 server error (HTTP {})", resp.status)));
            }
            return Err(CloudError::Storage(format!("S3 DeleteObject failed (HTTP {})", resp.status)));
        }
        Ok(true)
    }

    fn list_objects_with_prefix(&self, relative_prefix: &str) -> Result<Vec<String>, CloudError> {
        let key_prefix = self.object_key(relative_prefix);
        let mut keys = Vec::new();
        let mut continuation_token: Option<String> = None;

        loop {
            let mut query = format!("list-type=2&prefix={}", urlencoding_segment(&key_prefix));
            if let Some(token) = &continuation_token {
                query.push_str("&continuation-token=");
                query.push_str(&urlencoding_segment(token));
            }

            let base_url = if let Some(endpoint) = &self.credentials.endpoint {
                let ep = endpoint.trim_end_matches('/');
                format!("{}/{}?{query}", ep, self.bucket)
            } else {
                format!("https://{}.s3.{}.amazonaws.com/?{query}", self.bucket, self.credentials.region)
            };

            let payload_hash = hex::encode(Sha256::digest(b""));
            let mut req = TransportRequest::new("GET", &base_url);
            self.sign_request("GET", &base_url, &payload_hash, &mut req)?;

            let resp = self.transport.execute(req)?;
            if !resp.is_success() {
                if resp.status >= 500 {
                    return Err(CloudError::Unavailable(format!("S3 server error: {}", resp.text())));
                }
                return Err(CloudError::Storage(format!("S3 ListObjectsV2 failed (HTTP {}): {}", resp.status, resp.text())));
            }

            let xml_text = resp.text();
            let mut rest = xml_text.as_str();
            while let Some(start) = rest.find("<Key>") {
                let after_start = &rest[start + 5..];
                if let Some(end) = after_start.find("</Key>") {
                    let key = &after_start[..end];
                    let stripped = if self.prefix.is_empty() {
                        key.to_string()
                    } else if let Some(s) = key.strip_prefix(&format!("{}/", self.prefix)) {
                        s.to_string()
                    } else {
                        key.to_string()
                    };
                    keys.push(stripped);
                    rest = &after_start[end + 6..];
                } else {
                    break;
                }
            }

            let is_truncated = xml_text.contains("<IsTruncated>true</IsTruncated>");
            if is_truncated {
                if let Some(start) = xml_text.find("<NextContinuationToken>") {
                    let after = &xml_text[start + 23..];
                    if let Some(end) = after.find("</NextContinuationToken>") {
                        continuation_token = Some(after[..end].to_string());
                        continue;
                    }
                }
            }
            break;
        }

        keys.sort();
        Ok(keys)
    }
}

pub struct S3StagedWriter {
    layer_id: String,
    provider: Arc<S3StorageProvider>,
    temp_tar: tempfile::NamedTempFile,
}

impl Write for S3StagedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.temp_tar.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.temp_tar.flush()
    }
}

impl StagedLayerWriter for S3StagedWriter {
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

impl tarfs_tar::LayerRangeReader for S3StorageProvider {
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

            let range_header = format!("bytes={offset}-{end}");
            let bytes = self
                .get_object(&format!("layers/{layer_id}.tar"), Some(&range_header))?
                .ok_or_else(|| anyhow!("Layer archive '{layer_id}.tar' not found in S3 bucket"))?;
            Ok(bytes)
        })
    }
}

impl S3StorageProvider {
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
            self.upload_tar_stream_bounded(
                &format!("layers/{layer_id}.tar"),
                tar_reader,
                tar_len,
                progress,
            )?;
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            self.put_object_with_progress(
                &format!("layers/{layer_id}.idx.enc"),
                idx_bytes.to_vec(),
                progress,
            )?;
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
            self.get_object_streaming_with_progress(
                &format!("layers/{layer_id}.tar"),
                writer,
                progress,
            )
            .map_err(Into::into)
        })
    }
}

impl RemoteStorageProvider for S3StorageProvider {
    fn provider_name(&self) -> &str {
        "s3"
    }

    fn stage_layer_writer(&self, layer_id: &str) -> Result<Box<dyn StagedLayerWriter>> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let tmp = tempfile::NamedTempFile::new()
                .with_context(|| "Failed to create temporary file for S3 staged upload")?;
            Ok(Box::new(S3StagedWriter {
                layer_id: layer_id.to_string(),
                provider: Arc::new(Self {
                    credentials: self.credentials.clone(),
                    bucket: self.bucket.clone(),
                    prefix: self.prefix.clone(),
                    buffer_size: self.buffer_size,
                    budget: self.budget.clone(),
                    transport: self.transport.clone(),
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
            let tar = self.head_object(&format!("layers/{layer_id}.tar"))?;
            let idx = self.head_object(&format!("layers/{layer_id}.idx.enc"))?;
            Ok(tar && idx)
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
            let keys = self.list_objects_with_prefix("heads/")?;
            let mut views = std::collections::BTreeSet::new();
            for k in keys {
                if let Some(after_heads) = k.strip_prefix("heads/") {
                    if let Some((view, _)) = after_heads.split_once('/') {
                        views.insert(view.to_string());
                    }
                }
            }
            Ok(views.into_iter().collect())
        })
    }

    fn list_remote_layers(&self) -> Result<Option<Vec<String>>> {
        wrap_remote_err(|| {
            let keys = self.list_objects_with_prefix("layers/")?;
            let mut ids = std::collections::BTreeSet::new();
            for k in keys {
                if let Some(fname) = k.strip_prefix("layers/") {
                    let lid_opt = fname
                        .strip_suffix(".tar")
                        .or_else(|| fname.strip_suffix(".idx.enc"));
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
            for prefix in [format!("heads/{view_name}/"), format!("mounts/{view_name}/")] {
                for key in self.list_objects_with_prefix(&prefix)? {
                    if self.delete_object(&key)? {
                        deleted = true;
                    }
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
            self.get_object(&format!("layers/{layer_id}.idx.enc"), None).map_err(|e| e.into())
        })
    }

    fn register_mount(&self, view_name: &str, record: &MountRecord) -> Result<()> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            record.validate()?;
            let json_bytes = serde_json::to_vec(record)?;
            self.put_object(&format!("mounts/{view_name}/{}.mount", record.mount_id), json_bytes)?;
            Ok(())
        })
    }

    fn remove_mount(&self, view_name: &str, mount_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("mount id", mount_id)?;
            self.delete_object(&format!("mounts/{view_name}/{mount_id}.mount")).map_err(|e| e.into())
        })
    }

    fn delete_layer(&self, layer_id: &str) -> Result<bool> {
        wrap_remote_err(|| {
            validate_id("layer id", layer_id)?;
            let _pool_guard = self.budget.acquire_pool_guard();
            let tar_del = self.delete_object(&format!("layers/{layer_id}.tar"))?;
            let idx_del = self.delete_object(&format!("layers/{layer_id}.idx.enc"))?;
            Ok(tar_del || idx_del)
        })
    }

    fn list_mounts(&self, view_name: &str, include_expired: bool) -> Result<Vec<MountRecord>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let prefix = format!("mounts/{view_name}/");
            let keys = self.list_objects_with_prefix(&prefix)?;
            let mut list = Vec::new();
            for k in keys {
                if k.ends_with(".mount") {
                    if let Some(bytes) = self.get_object(&k, None)? {
                        if let Ok(rec) = serde_json::from_slice::<MountRecord>(&bytes) {
                            if rec.validate().is_ok() {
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
                return Err(anyhow!("Retained tip '{retained_tip_id}' does not exist on S3"));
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

            self.delete_object(&format!("heads/{view_name}/{head_id}.head")).map_err(|e| e.into())
        })
    }

    fn publish_view_head(&self, view_name: &str, head_id: &str, head_bytes: &[u8]) -> Result<()> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            validate_id("head id", head_id)?;
            self.put_object(&format!("heads/{view_name}/{head_id}.head"), head_bytes.to_vec())?;
            Ok(())
        })
    }

    fn list_view_heads(&self, view_name: &str) -> Result<Vec<String>> {
        wrap_remote_err(|| {
            validate_id("view name", view_name)?;
            let prefix = format!("heads/{view_name}/");
            let keys = self.list_objects_with_prefix(&prefix)?;
            let mut heads = Vec::new();
            for k in keys {
                if let Some(file_name) = k.strip_prefix(&prefix) {
                    if let Some(h) = file_name.strip_suffix(".head") {
                        heads.push(h.to_string());
                    }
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
            self.get_object(&format!("heads/{view_name}/{head_id}.head"), None).map_err(|e| e.into())
        })
    }

    fn upload_vault_header(&self, header_bytes: &[u8]) -> Result<()> {
        wrap_remote_err(|| S3StorageProvider::upload_vault_header(self, header_bytes))
    }

    fn download_vault_header(&self) -> Result<Option<Vec<u8>>> {
        wrap_remote_err(|| S3StorageProvider::download_vault_header(self))
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn urlencoding_segment(input: &str) -> String {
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

fn get_signature_key(key: &str, date: &str, region: &str, service: &str) -> Result<Vec<u8>, CloudError> {
    let k_secret = format!("AWS4{key}");
    let mut mac = HmacSha256::new_from_slice(k_secret.as_bytes())
        .map_err(|e| CloudError::Auth(format!("HMAC error: {e}")))?;
    mac.update(date.as_bytes());
    let k_date = mac.finalize().into_bytes();

    let mut mac = HmacSha256::new_from_slice(&k_date)
        .map_err(|e| CloudError::Auth(format!("HMAC error: {e}")))?;
    mac.update(region.as_bytes());
    let k_region = mac.finalize().into_bytes();

    let mut mac = HmacSha256::new_from_slice(&k_region)
        .map_err(|e| CloudError::Auth(format!("HMAC error: {e}")))?;
    mac.update(service.as_bytes());
    let k_service = mac.finalize().into_bytes();

    let mut mac = HmacSha256::new_from_slice(&k_service)
        .map_err(|e| CloudError::Auth(format!("HMAC error: {e}")))?;
    mac.update(b"aws4_request");
    Ok(mac.finalize().into_bytes().to_vec())
}
