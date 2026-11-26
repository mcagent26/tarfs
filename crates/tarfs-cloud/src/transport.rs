//! HTTP and in-memory transport abstraction for cloud storage providers.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::async_bridge::AsyncBridge;
use crate::error::CloudError;

/// Non-contiguous request payload backed by zero-copy `bytes::Bytes` chunks
/// (e.g., buddy-allocated `SlabLease`s). Cloning is O(chunks) via atomic refcounts.
#[derive(Debug, Clone, Default)]
pub struct RequestBody {
    chunks: Vec<bytes::Bytes>,
    total_len: usize,
}

impl RequestBody {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_chunks(chunks: Vec<bytes::Bytes>) -> Self {
        let mut filtered = Vec::with_capacity(chunks.len());
        let mut total_len = 0usize;
        for c in chunks {
            if !c.is_empty() {
                total_len += c.len();
                filtered.push(c);
            }
        }
        Self {
            chunks: filtered,
            total_len,
        }
    }

    pub fn len(&self) -> usize {
        self.total_len
    }

    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    pub fn chunks(&self) -> &[bytes::Bytes] {
        &self.chunks
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Materialize into a single contiguous `Vec<u8>` (intended for test mocks).
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len);
        for c in &self.chunks {
            out.extend_from_slice(c);
        }
        out
    }

    /// Compute hex-encoded SHA-256 over all chunks without concatenating them.
    pub fn sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        for c in &self.chunks {
            hasher.update(c);
        }
        hex::encode(hasher.finalize())
    }
}

impl From<bytes::Bytes> for RequestBody {
    fn from(b: bytes::Bytes) -> Self {
        Self::from_chunks(vec![b])
    }
}

impl From<Vec<u8>> for RequestBody {
    fn from(v: Vec<u8>) -> Self {
        Self::from_chunks(vec![bytes::Bytes::from(v)])
    }
}

impl From<&[u8]> for RequestBody {
    fn from(s: &[u8]) -> Self {
        Self::from_chunks(vec![bytes::Bytes::copy_from_slice(s)])
    }
}

impl From<Vec<bytes::Bytes>> for RequestBody {
    fn from(chunks: Vec<bytes::Bytes>) -> Self {
        Self::from_chunks(chunks)
    }
}

/// An outbound request sent by a cloud provider adapter.
#[derive(Debug, Clone)]
pub struct TransportRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: RequestBody,
}

impl TransportRequest {
    pub fn new(method: &str, url: &str) -> Self {
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: HashMap::new(),
            body: RequestBody::new(),
        }
    }

    pub fn with_header(mut self, key: &str, value: &str) -> Self {
        self.headers.insert(key.to_lowercase(), value.to_string());
        self
    }

    pub fn with_body(mut self, body: impl Into<RequestBody>) -> Self {
        self.body = body.into();
        self
    }
}

/// An incoming response received by a cloud provider adapter.
#[derive(Debug, Clone)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl TransportResponse {
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: HashMap::new(),
            body,
        }
    }

    pub fn with_header(mut self, key: &str, value: &str) -> Self {
        self.headers.insert(key.to_lowercase(), value.to_string());
        self
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

/// Default aggregate cloud transfer buffer budget (12 MiB across concurrent transfers,
/// allowing two concurrent 5 MiB S3 multipart uploads plus streaming download headroom).
pub const DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES: usize = 12 * 1024 * 1024;

pub use tarfs_tar::{
    BufferReservation, PoolGuard as TransferPoolGuard, SlabLease,
    SlabPool as TransferBufferBudget,
};

/// Process-wide shared 12 MiB aggregate transfer buffer budget and on-demand slab pool.
pub fn shared_cloud_transfer_budget() -> Arc<TransferBufferBudget> {
    static SHARED: OnceLock<Arc<TransferBufferBudget>> = OnceLock::new();
    SHARED
        .get_or_init(|| Arc::new(TransferBufferBudget::new(DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES)))
        .clone()
}

/// Cooperative cancellation and byte-progress reporting for large cloud transfers.
#[derive(Clone, Default)]
pub struct TransferProgress {
    pub cancel: Option<Arc<AtomicBool>>,
    pub on_progress: Option<Arc<dyn Fn(u64, Option<u64>) + Send + Sync>>,
}

impl TransferProgress {
    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::SeqCst))
    }

    pub fn check_cancelled(&self) -> Result<(), CloudError> {
        if self.is_cancelled() {
            return Err(CloudError::Cancelled(
                "Cloud transfer cancelled by caller".to_string(),
            ));
        }
        Ok(())
    }

    pub fn report(&self, bytes_done: u64, bytes_total: Option<u64>) {
        if let Some(ref cb) = self.on_progress {
            cb(bytes_done, bytes_total);
        }
    }

    /// Return a copy that preserves the cancellation token while suppressing byte-progress callbacks.
    pub fn cancel_only(&self) -> Self {
        Self {
            cancel: self.cancel.clone(),
            on_progress: None,
        }
    }
}

impl From<&tarfs_vfs::RemoteTransferProgress> for TransferProgress {
    fn from(p: &tarfs_vfs::RemoteTransferProgress) -> Self {
        Self {
            cancel: p.cancel.clone(),
            on_progress: p.on_progress.clone(),
        }
    }
}

/// Pluggable transport trait powering cloud provider network I/O.
pub trait CloudTransport: Send + Sync {
    fn execute(&self, req: TransportRequest) -> Result<TransportResponse, CloudError>;

    fn execute_with_progress(
        &self,
        req: TransportRequest,
        progress: Option<&TransferProgress>,
    ) -> Result<TransportResponse, CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let resp = self.execute(req)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
            if resp.is_success() {
                p.report(resp.body.len() as u64, Some(resp.body.len() as u64));
            }
        }
        Ok(resp)
    }

    /// Stream a successful response body directly to `writer` under `budget` using bounded
    /// slab-backed chunks without accumulating the entire object in memory. Non-2xx responses
    /// return their body in `TransportResponse` without writing to `writer`.
    fn execute_streaming_download(
        &self,
        req: TransportRequest,
        writer: &mut dyn Write,
        progress: Option<&TransferProgress>,
        budget: &Arc<TransferBufferBudget>,
    ) -> Result<TransportResponse, CloudError>;
}

/// Configuration for automatic HTTP retry with exponential backoff and jitter.
#[derive(Clone, Debug)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub backoff_factor: f64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_delay: Duration::from_millis(150),
            max_delay: Duration::from_secs(5),
            backoff_factor: 2.0,
        }
    }
}

/// Check if an HTTP status code is transient/retryable (429 Too Many Requests, 5xx server errors).
pub fn is_retryable_http_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

/// Execute an operation with exponential backoff and jitter according to `RetryConfig`.
pub fn execute_with_retry<F>(
    retry_config: &RetryConfig,
    mut attempt_fn: F,
) -> Result<TransportResponse, CloudError>
where
    F: FnMut(u32) -> Result<TransportResponse, CloudError>,
{
    let mut last_error = None;
    for attempt in 0..=retry_config.max_retries {
        match attempt_fn(attempt) {
            Ok(resp) => {
                if is_retryable_http_status(resp.status) && attempt < retry_config.max_retries {
                    let backoff_secs = (retry_config.initial_delay.as_secs_f64()
                        * retry_config.backoff_factor.powi(attempt as i32))
                        .min(retry_config.max_delay.as_secs_f64());
                    let jitter_ms = (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .subsec_nanos() % 50) as u64;
                    let delay = Duration::from_secs_f64(backoff_secs) + Duration::from_millis(jitter_ms);
                    std::thread::sleep(delay);
                    continue;
                }
                return Ok(resp);
            }
            Err(e) => {
                let is_transient = matches!(e, CloudError::Unavailable(_));
                if is_transient && attempt < retry_config.max_retries {
                    let backoff_secs = (retry_config.initial_delay.as_secs_f64()
                        * retry_config.backoff_factor.powi(attempt as i32))
                        .min(retry_config.max_delay.as_secs_f64());
                    let jitter_ms = (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .subsec_nanos() % 50) as u64;
                    let delay = Duration::from_secs_f64(backoff_secs) + Duration::from_millis(jitter_ms);
                    std::thread::sleep(delay);
                    last_error = Some(e);
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| CloudError::Unavailable("Retries exhausted".to_string())))
}

/// Live HTTP/HTTPS transport using Reqwest and AsyncBridge.
pub struct HttpTransport {
    client: reqwest::Client,
    bridge: AsyncBridge,
    retry_config: RetryConfig,
}

impl HttpTransport {
    pub fn new() -> Self {
        Self::with_retry_config(RetryConfig::default())
    }

    pub fn with_retry_config(retry_config: RetryConfig) -> Self {
        Self::with_timeouts(
            retry_config,
            Duration::from_secs(10),
            Duration::from_secs(120),
        )
    }

    pub fn with_timeouts(
        retry_config: RetryConfig,
        connect_timeout: Duration,
        read_timeout: Duration,
    ) -> Self {
        let bridge = AsyncBridge::default();
        Self {
            client: reqwest::Client::builder()
                .connect_timeout(connect_timeout)
                .read_timeout(read_timeout)
                .build()
                .unwrap_or_default(),
            bridge,
            retry_config,
        }
    }

    pub fn retry_config(&self) -> &RetryConfig {
        &self.retry_config
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

async fn wait_for_cancel(cancel: Option<&Arc<AtomicBool>>) {
    match cancel {
        Some(flag) => {
            while !flag.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

struct BytesChunkStream {
    chunks: Vec<bytes::Bytes>,
    idx: usize,
}

impl futures_core::Stream for BytesChunkStream {
    type Item = Result<bytes::Bytes, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if self.idx < self.chunks.len() {
            let chunk = self.chunks[self.idx].clone();
            self.idx += 1;
            std::task::Poll::Ready(Some(Ok(chunk)))
        } else {
            std::task::Poll::Ready(None)
        }
    }
}

fn attach_request_body(
    mut builder: reqwest::RequestBuilder,
    body: &RequestBody,
) -> reqwest::RequestBuilder {
    if body.is_empty() {
        return builder;
    }
    if body.chunk_count() == 1 {
        builder.body(body.chunks()[0].clone())
    } else {
        builder = builder.header(reqwest::header::CONTENT_LENGTH, body.len());
        builder.body(reqwest::Body::wrap_stream(BytesChunkStream {
            chunks: body.chunks().to_vec(),
            idx: 0,
        }))
    }
}

impl CloudTransport for HttpTransport {
    fn execute(&self, req: TransportRequest) -> Result<TransportResponse, CloudError> {
        self.execute_with_progress(req, None)
    }

    fn execute_with_progress(
        &self,
        req: TransportRequest,
        progress: Option<&TransferProgress>,
    ) -> Result<TransportResponse, CloudError> {
        let client = self.client.clone();
        let retry_config = self.retry_config.clone();
        let progress = progress.cloned();
        let cancel_flag = progress.as_ref().and_then(|p| p.cancel.clone());

        self.bridge.block_on(async move {
            let mut last_error: Option<CloudError> = None;

            for attempt in 0..=retry_config.max_retries {
                if let Some(ref p) = progress {
                    p.check_cancelled()?;
                }
                let method = req.method.parse::<reqwest::Method>()
                    .map_err(|e| CloudError::InvalidInput(format!("Invalid HTTP method: {e}")))?;

                let mut builder = client.request(method, &req.url);
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                builder = attach_request_body(builder, &req.body);

                let send_res = tokio::select! {
                    biased;
                    _ = wait_for_cancel(cancel_flag.as_ref()) => {
                        return Err(CloudError::Cancelled(
                            "Cloud request cancelled while waiting for server response".to_string(),
                        ));
                    }
                    res = builder.send() => res,
                };
                match send_res {
                    Err(e) => {
                        let is_transient = e.is_connect() || e.is_timeout();
                        let cloud_err = if is_transient {
                            CloudError::Unavailable(format!("Connection error: {e}"))
                        } else {
                            CloudError::Http(e.to_string())
                        };

                        if is_transient && attempt < retry_config.max_retries {
                            let backoff_secs = (retry_config.initial_delay.as_secs_f64()
                                * retry_config.backoff_factor.powi(attempt as i32))
                                .min(retry_config.max_delay.as_secs_f64());
                            let jitter_ms = (std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .subsec_nanos() % 50) as u64;
                            let delay = Duration::from_secs_f64(backoff_secs) + Duration::from_millis(jitter_ms);
                            tokio::select! {
                                biased;
                                _ = wait_for_cancel(cancel_flag.as_ref()) => {
                                    return Err(CloudError::Cancelled(
                                        "Cloud transfer cancelled during retry backoff".to_string(),
                                    ));
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                            last_error = Some(cloud_err);
                            continue;
                        } else {
                            return Err(cloud_err);
                        }
                    }
                    Ok(mut resp) => {
                        let status = resp.status().as_u16();
                        if is_retryable_http_status(status) && attempt < retry_config.max_retries {
                            let retry_after_delay = resp
                                .headers()
                                .get("retry-after")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .map(|secs| Duration::from_secs(secs).min(retry_config.max_delay));
                            let backoff_secs = (retry_config.initial_delay.as_secs_f64()
                                * retry_config.backoff_factor.powi(attempt as i32))
                                .min(retry_config.max_delay.as_secs_f64());
                            let jitter_ms = (std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .subsec_nanos() % 50) as u64;
                            let delay = retry_after_delay.unwrap_or_else(|| {
                                Duration::from_secs_f64(backoff_secs) + Duration::from_millis(jitter_ms)
                            });
                            tokio::select! {
                                biased;
                                _ = wait_for_cancel(cancel_flag.as_ref()) => {
                                    return Err(CloudError::Cancelled(
                                        "Cloud transfer cancelled during retry backoff".to_string(),
                                    ));
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                            continue;
                        }

                        let mut headers = HashMap::new();
                        for (k, v) in resp.headers() {
                            if let Ok(val) = v.to_str() {
                                headers.insert(k.as_str().to_lowercase(), val.to_string());
                            }
                        }

                        let content_len = resp.content_length();
                        let is_success = (200..300).contains(&status);
                        let mut body_bytes = Vec::new();
                        loop {
                            let chunk_opt = tokio::select! {
                                biased;
                                _ = wait_for_cancel(cancel_flag.as_ref()) => {
                                    return Err(CloudError::Cancelled(
                                        "Cloud download cancelled while waiting for response data".to_string(),
                                    ));
                                }
                                res = resp.chunk() => res.map_err(|e| {
                                    if e.is_timeout() || e.is_connect() {
                                        CloudError::Unavailable(format!("Response stream timeout: {e}"))
                                    } else {
                                        CloudError::Io(std::io::Error::new(std::io::ErrorKind::Other, e))
                                    }
                                })?,
                            };
                            let Some(chunk) = chunk_opt else {
                                break;
                            };
                            if let Some(ref p) = progress {
                                p.check_cancelled()?;
                            }
                            body_bytes.extend_from_slice(&chunk);
                            if is_success {
                                if let Some(ref p) = progress {
                                    p.report(body_bytes.len() as u64, content_len);
                                }
                            }
                        }

                        return Ok(TransportResponse {
                            status,
                            headers,
                            body: body_bytes,
                        });
                    }
                }
            }

            Err(last_error.unwrap_or_else(|| CloudError::Unavailable("Retries exhausted".to_string())))
        })
    }

    fn execute_streaming_download(
        &self,
        req: TransportRequest,
        writer: &mut dyn Write,
        progress: Option<&TransferProgress>,
        budget: &Arc<TransferBufferBudget>,
    ) -> Result<TransportResponse, CloudError> {
        enum StreamEvent {
            Chunk(SlabLease, Option<u64>),
            Done(TransportResponse),
            Err(CloudError),
        }

        if let Some(p) = progress {
            p.check_cancelled()?;
        }

        let client = self.client.clone();
        let retry_config = self.retry_config.clone();
        let progress_clone = progress.cloned();
        let cancel_flag = progress_clone.as_ref().and_then(|p| p.cancel.clone());
        let budget_clone = budget.clone();
        let slot_cap = budget.min_block_bytes().min(budget.max_bytes()).max(1);
        let _pool_guard = budget.acquire_pool_guard();

        let (tx, rx) = std::sync::mpsc::sync_channel::<StreamEvent>(1);
        self.bridge.handle().spawn(async move {
            let mut last_error: Option<CloudError> = None;

            for attempt in 0..=retry_config.max_retries {
                if let Some(ref p) = progress_clone {
                    if let Err(e) = p.check_cancelled() {
                        let _ = tx.send(StreamEvent::Err(e));
                        return;
                    }
                }
                let method = match req.method.parse::<reqwest::Method>() {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = tx.send(StreamEvent::Err(CloudError::InvalidInput(format!(
                            "Invalid HTTP method: {e}"
                        ))));
                        return;
                    }
                };

                let mut builder = client.request(method, &req.url);
                for (k, v) in &req.headers {
                    builder = builder.header(k, v);
                }
                builder = attach_request_body(builder, &req.body);

                let send_res = tokio::select! {
                    biased;
                    _ = wait_for_cancel(cancel_flag.as_ref()) => {
                        let _ = tx.send(StreamEvent::Err(CloudError::Cancelled(
                            "Cloud request cancelled while waiting for server response".to_string(),
                        )));
                        return;
                    }
                    res = builder.send() => res,
                };
                match send_res {
                    Err(e) => {
                        let is_transient = e.is_connect() || e.is_timeout();
                        let cloud_err = if is_transient {
                            CloudError::Unavailable(format!("Connection error: {e}"))
                        } else {
                            CloudError::Http(e.to_string())
                        };
                        if is_transient && attempt < retry_config.max_retries {
                            let backoff_secs = (retry_config.initial_delay.as_secs_f64()
                                * retry_config.backoff_factor.powi(attempt as i32))
                            .min(retry_config.max_delay.as_secs_f64());
                            let delay = Duration::from_secs_f64(backoff_secs);
                            tokio::select! {
                                biased;
                                _ = wait_for_cancel(cancel_flag.as_ref()) => {
                                    let _ = tx.send(StreamEvent::Err(CloudError::Cancelled(
                                        "Cloud transfer cancelled during retry backoff".to_string(),
                                    )));
                                    return;
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                            last_error = Some(cloud_err);
                            continue;
                        } else {
                            let _ = tx.send(StreamEvent::Err(cloud_err));
                            return;
                        }
                    }
                    Ok(mut resp) => {
                        let status = resp.status().as_u16();
                        if is_retryable_http_status(status) && attempt < retry_config.max_retries {
                            let retry_after_delay = resp
                                .headers()
                                .get("retry-after")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .map(|secs| Duration::from_secs(secs).min(retry_config.max_delay));
                            let backoff_secs = (retry_config.initial_delay.as_secs_f64()
                                * retry_config.backoff_factor.powi(attempt as i32))
                            .min(retry_config.max_delay.as_secs_f64());
                            let delay = retry_after_delay
                                .unwrap_or_else(|| Duration::from_secs_f64(backoff_secs));
                            tokio::select! {
                                biased;
                                _ = wait_for_cancel(cancel_flag.as_ref()) => {
                                    let _ = tx.send(StreamEvent::Err(CloudError::Cancelled(
                                        "Cloud transfer cancelled during retry backoff".to_string(),
                                    )));
                                    return;
                                }
                                _ = tokio::time::sleep(delay) => {}
                            }
                            continue;
                        }

                        let mut headers = HashMap::new();
                        for (k, v) in resp.headers() {
                            if let Ok(val) = v.to_str() {
                                headers.insert(k.as_str().to_lowercase(), val.to_string());
                            }
                        }

                        const MAX_ERR_BODY_BYTES: usize = 256 * 1024;
                        let content_len = resp.content_length();
                        let is_success = (200..300).contains(&status);
                        let mut err_body = Vec::new();
                        let mut active_slab: Option<SlabLease> = None;
                        let mut filled = 0usize;

                        loop {
                            if is_success && active_slab.is_none() {
                                let budget_c = budget_clone.clone();
                                let cancel_c = cancel_flag.clone();
                                active_slab = Some(
                                    match tokio::task::spawn_blocking(move || {
                                        budget_c.acquire_slab(slot_cap, cancel_c.as_deref())
                                    })
                                    .await
                                    {
                                        Ok(Ok(s)) => s,
                                        Ok(Err(e)) => {
                                            let _ = tx.send(StreamEvent::Err(e.into()));
                                            return;
                                        }
                                        Err(e) => {
                                            let _ = tx.send(StreamEvent::Err(CloudError::Storage(
                                                format!("Download slab task failed: {e}"),
                                            )));
                                            return;
                                        }
                                    },
                                );
                                filled = 0;
                            }

                            let chunk_res = tokio::select! {
                                biased;
                                _ = wait_for_cancel(cancel_flag.as_ref()) => {
                                    let _ = tx.send(StreamEvent::Err(CloudError::Cancelled(
                                        "Cloud download cancelled while waiting for response data".to_string(),
                                    )));
                                    return;
                                }
                                res = resp.chunk() => res,
                            };
                            let chunk_opt = match chunk_res {
                                Ok(c) => c,
                                Err(e) => {
                                    let err = if e.is_timeout() || e.is_connect() {
                                        CloudError::Unavailable(format!("Response stream timeout: {e}"))
                                    } else {
                                        CloudError::Io(std::io::Error::new(std::io::ErrorKind::Other, e))
                                    };
                                    let _ = tx.send(StreamEvent::Err(err));
                                    return;
                                }
                            };
                            let Some(chunk) = chunk_opt else {
                                if let Some(mut slab) = active_slab.take() {
                                    if filled > 0 {
                                        slab.truncate(filled);
                                        if tx.send(StreamEvent::Chunk(slab, content_len)).is_err() {
                                            return;
                                        }
                                    }
                                }
                                break;
                            };
                            if chunk.len() > 1024 * 1024 {
                                tracing::error!(
                                    chunk_bytes = chunk.len(),
                                    "HTTP streaming download received oversized chunk (> 1 MiB) from transport"
                                );
                            }
                            if let Some(ref p) = progress_clone {
                                if let Err(e) = p.check_cancelled() {
                                    let _ = tx.send(StreamEvent::Err(e));
                                    return;
                                }
                            }
                            if is_success {
                                let mut src = &chunk[..];
                                while !src.is_empty() {
                                    if active_slab.is_none() {
                                        let budget_c = budget_clone.clone();
                                        let cancel_c = cancel_flag.clone();
                                        active_slab = Some(
                                            match tokio::task::spawn_blocking(move || {
                                                budget_c.acquire_slab(slot_cap, cancel_c.as_deref())
                                            })
                                            .await
                                            {
                                                Ok(Ok(s)) => s,
                                                Ok(Err(e)) => {
                                                    let _ = tx.send(StreamEvent::Err(e.into()));
                                                    return;
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(StreamEvent::Err(CloudError::Storage(
                                                        format!("Download slab task failed: {e}"),
                                                    )));
                                                    return;
                                                }
                                            },
                                        );
                                        filled = 0;
                                    }
                                    let slab = active_slab.as_mut().expect("slab present");
                                    let avail = slot_cap - filled;
                                    let take = avail.min(src.len());
                                    slab.as_mut_slice()[filled..filled + take]
                                        .copy_from_slice(&src[..take]);
                                    filled += take;
                                    src = &src[take..];
                                    if filled == slot_cap {
                                        let full_slab = active_slab.take().expect("slab present");
                                        filled = 0;
                                        if tx.send(StreamEvent::Chunk(full_slab, content_len)).is_err() {
                                            return;
                                        }
                                    }
                                }
                            } else if err_body.len() < MAX_ERR_BODY_BYTES {
                                let take = (MAX_ERR_BODY_BYTES - err_body.len()).min(chunk.len());
                                err_body.extend_from_slice(&chunk[..take]);
                            }
                        }

                        let _ = tx.send(StreamEvent::Done(TransportResponse {
                            status,
                            headers,
                            body: err_body,
                        }));
                        return;
                    }
                }
            }

            let _ = tx.send(StreamEvent::Err(last_error.unwrap_or_else(|| {
                CloudError::Unavailable("Retries exhausted".to_string())
            })));
        });

        let mut bytes_written = 0u64;
        while let Ok(ev) = rx.recv() {
            match ev {
                StreamEvent::Chunk(slab, total) => {
                    writer.write_all(slab.as_ref())?;
                    bytes_written += slab.len() as u64;
                    drop(slab);
                    if let Some(p) = progress {
                        p.report(bytes_written, total);
                    }
                }
                StreamEvent::Done(resp) => return Ok(resp),
                StreamEvent::Err(e) => return Err(e),
            }
        }
        Err(CloudError::Unavailable(
            "Streaming download worker terminated unexpectedly".to_string(),
        ))
    }
}

/// In-memory mock transport for testing cloud adapters with zero TCP sockets or network syscalls.
pub struct MockTransport {
    handler: Arc<dyn Fn(TransportRequest) -> Result<TransportResponse, CloudError> + Send + Sync>,
}

impl MockTransport {
    pub fn new<F>(handler: F) -> Self
    where
        F: Fn(TransportRequest) -> Result<TransportResponse, CloudError> + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
        }
    }
}

impl CloudTransport for MockTransport {
    fn execute(&self, req: TransportRequest) -> Result<TransportResponse, CloudError> {
        (self.handler)(req)
    }

    fn execute_streaming_download(
        &self,
        req: TransportRequest,
        writer: &mut dyn Write,
        progress: Option<&TransferProgress>,
        budget: &Arc<TransferBufferBudget>,
    ) -> Result<TransportResponse, CloudError> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let cancel_ref = progress.and_then(|p| p.cancel.as_deref());
        let slot_cap = budget.min_block_bytes().min(budget.max_bytes()).max(1);
        let _pool_guard = budget.acquire_pool_guard();

        let mut resp = self.execute(req)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        if !resp.is_success() {
            const MAX_ERR_BODY_BYTES: usize = 256 * 1024;
            resp.body.truncate(MAX_ERR_BODY_BYTES);
            return Ok(resp);
        }
        let total = resp.body.len() as u64;
        let mut written = 0u64;
        for slice in resp.body.chunks(slot_cap) {
            if let Some(p) = progress {
                p.check_cancelled()?;
            }
            let mut slab = budget.acquire_slab(slice.len(), cancel_ref)?;
            slab.as_mut_slice().copy_from_slice(slice);
            writer.write_all(slab.as_ref())?;
            written += slab.len() as u64;
            drop(slab);
            if let Some(p) = progress {
                p.report(written, Some(total));
            }
        }
        Ok(TransportResponse {
            status: resp.status,
            headers: resp.headers,
            body: Vec::new(),
        })
    }
}
