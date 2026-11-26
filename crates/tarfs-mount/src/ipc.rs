//! Unix Domain Socket IPC Bridge (`IpcServer` & `IpcClient`).
//!
//! Provides JSON-RPC communication over Unix domain sockets (e.g. `~/.local/run/tarfsd.sock`)
//! for the macOS Swift extension (`macos-fskit-ext`) and local control clients.

use anyhow::{ anyhow, Context, Result };
use serde::{ Deserialize, Serialize };
use std::os::unix::fs::PermissionsExt;
use std::path::{ Path, PathBuf };
use std::sync::Arc;
use tarfs_vfs::ProcessLock;
use tokio::io::{ AsyncBufReadExt, AsyncWriteExt, BufReader };
use tokio::net::{ UnixListener, UnixStream };
use tokio::sync::broadcast;
use tokio::time::{ timeout, Duration };

use crate::extension::{ ExtensionActionRequest, ExtensionActionResponse, MacOsExtensionBridge };

/// Maximum frame size in bytes for an incoming IPC request line (1 MiB DoS bound).
pub const MAX_IPC_FRAME_SIZE: usize = 1024 * 1024;

/// Default timeout for client IPC operations.
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(5);

/// JSON-RPC 2.0 Request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<serde_json::Value>,
    pub method: String,
    pub params: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 Response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<serde_json::Value>, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<serde_json::Value>, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Handle to a running background `IpcServer`.
pub struct IpcServerHandle {
    pub socket_path: PathBuf,
    pub shutdown_tx: broadcast::Sender<()>,
    pub join_handle: Option<tokio::task::JoinHandle<()>>,
    pub(crate) _lock: Option<ProcessLock>,
}

impl std::fmt::Debug for IpcServerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcServerHandle")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

impl IpcServerHandle {
    /// Request server shutdown, wait for listener to stop, and clean up socket file.
    pub async fn shutdown(&mut self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        if let Some(h) = self.join_handle.take() {
            let _ = h.await;
        }
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        self._lock = None;
        Ok(())
    }
}

impl Drop for IpcServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(());
        if let Some(h) = self.join_handle.take() {
            h.abort();
        }
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        self._lock = None;
    }
}

/// Unix Domain Socket IPC Server dispatching requests to `MacOsExtensionBridge`.
pub struct IpcServer {
    socket_path: PathBuf,
    bridge: Arc<MacOsExtensionBridge>,
    #[doc(hidden)]
    simulate_permission_failure: bool,
}

impl IpcServer {
    pub fn new(socket_path: PathBuf, bridge: Arc<MacOsExtensionBridge>) -> Self {
        Self {
            socket_path,
            bridge,
            simulate_permission_failure: false,
        }
    }

    /// Fault-injection hook for tests to simulate a socket permission enforcement failure.
    #[doc(hidden)]
    pub fn simulate_permission_failure_for_test(&mut self, fail: bool) {
        self.simulate_permission_failure = fail;
    }

    /// Start the Unix domain socket server in the background and return a shutdown handle.
    pub async fn start(self) -> Result<IpcServerHandle> {
        let parent = self.socket_path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;

        // Acquire companion process lock to prevent concurrent server takeovers
        let socket_fname = self
            .socket_path
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| "ipc".to_string());
        let lock_name = format!("{}.ipc", socket_fname);
        let lock = ProcessLock::try_acquire(parent, &lock_name)
            .with_context(|| format!("Failed checking IPC lock for {:?}", self.socket_path))?
            .ok_or_else(|| {
                anyhow!(
                    "Cannot start IPC server: another server holds active lock on {:?}",
                    parent.join(format!("{}.lock", lock_name))
                )
            })?;

        // Check existing path before unlinking: must be a socket, not a regular file or dir
        if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return Err(anyhow!(
                        "Cannot bind Unix socket at {:?}: path exists and is not a socket (is_dir: {}, is_file: {}, is_symlink: {})",
                        self.socket_path,
                        meta.is_dir(),
                        meta.is_file(),
                        meta.file_type().is_symlink()
                    ));
                }
            }

            // Check if existing socket is active or stale
            match tokio::net::UnixStream::connect(&self.socket_path).await {
                Ok(_) => {
                    return Err(anyhow!(
                        "Cannot bind Unix socket: an active server is already reachable at {:?}",
                        self.socket_path
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    // Confirmed stale socket file with no server listening
                    std::fs::remove_file(&self.socket_path)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Already removed
                }
                Err(e) => {
                    return Err(anyhow!(
                        "Failed testing existing Unix socket at {:?}: {}",
                        self.socket_path,
                        e
                    ));
                }
            }
        }

        let listener = UnixListener::bind(&self.socket_path)
            .with_context(|| format!("Failed to bind Unix socket at {:?}", self.socket_path))?;

        // Enforce owner-only permissions (0o600) on the socket and fail closed if permissions cannot be secured
        let perm_res = (|| -> Result<()> {
            if self.simulate_permission_failure {
                return Err(anyhow!("Injected socket permission failure for testing"));
            }
            let metadata = std::fs::metadata(&self.socket_path)
                .with_context(|| format!("Failed to inspect metadata of socket at {:?}", self.socket_path))?;
            let mut permissions = metadata.permissions();
            #[cfg(unix)]
            {
                permissions.set_mode(0o600);
            }
            std::fs::set_permissions(&self.socket_path, permissions)
                .with_context(|| format!("Failed to set 0o600 permissions on socket at {:?}", self.socket_path))?;

            #[cfg(unix)]
            {
                let updated = std::fs::metadata(&self.socket_path)
                    .with_context(|| format!("Failed to verify permissions of socket at {:?}", self.socket_path))?;
                let mode = updated.permissions().mode() & 0o777;
                if mode != 0o600 {
                    return Err(anyhow!(
                        "Socket permissions mode {:#o} at {:?} does not match required owner-only mode 0o600",
                        mode,
                        self.socket_path
                    ));
                }
            }
            Ok(())
        })();

        if let Err(err) = perm_res {
            drop(listener);
            let _ = std::fs::remove_file(&self.socket_path);
            drop(lock);
            return Err(anyhow!("Failed to secure socket permissions: {err:#}"));
        }

        let (shutdown_tx, mut shutdown_rx) = broadcast::channel(1);
        let shutdown_tx_clone = shutdown_tx.clone();
        let socket_path_clone = self.socket_path.clone();
        let bridge = self.bridge;

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _)) => {
                                let bridge_clone = bridge.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = Self::handle_connection(stream, bridge_clone).await {
                                        tracing::debug!("IPC client connection ended: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::error!("IPC accept error: {e}");
                                break;
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        break;
                    }
                }
            }
        });

        Ok(IpcServerHandle {
            socket_path: socket_path_clone,
            shutdown_tx: shutdown_tx_clone,
            join_handle: Some(join_handle),
            _lock: Some(lock),
        })
    }

    /// Read incoming frames in bounded buffer, enforcing MAX_IPC_FRAME_SIZE while streaming
    /// even if the client never sends a trailing newline.
    pub async fn handle_connection<S>(stream: S, bridge: Arc<MacOsExtensionBridge>) -> Result<()>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader);
        let mut frame_buf = Vec::new();

        loop {
            frame_buf.clear();
            let mut frame_exceeded = false;
            let mut found_newline = false;

            while frame_buf.len() <= MAX_IPC_FRAME_SIZE {
                let available = reader.fill_buf().await?;
                if available.is_empty() {
                    break;
                }
                if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                    if frame_buf.len() + pos > MAX_IPC_FRAME_SIZE {
                        frame_exceeded = true;
                        reader.consume(pos + 1);
                        break;
                    }
                    frame_buf.extend_from_slice(&available[..pos]);
                    reader.consume(pos + 1);
                    found_newline = true;
                    break;
                } else {
                    let n = available.len();
                    if frame_buf.len() + n > MAX_IPC_FRAME_SIZE {
                        frame_exceeded = true;
                        reader.consume(n);
                        break;
                    }
                    frame_buf.extend_from_slice(available);
                    reader.consume(n);
                }
            }

            if frame_exceeded || frame_buf.len() > MAX_IPC_FRAME_SIZE {
                let err_resp = JsonRpcResponse::err(
                    None,
                    -32600,
                    format!("Frame exceeds maximum bound of {} bytes", MAX_IPC_FRAME_SIZE),
                );
                let mut out = serde_json::to_vec(&err_resp)?;
                out.push(b'\n');
                let _ = writer.write_all(&out).await;
                let _ = writer.flush().await;
                break;
            }

            if frame_buf.is_empty() && !found_newline {
                // EOF reached with no remaining data
                break;
            }

            let trimmed = match std::str::from_utf8(&frame_buf) {
                Ok(s) => s.trim(),
                Err(e) => {
                    let err_resp = JsonRpcResponse::err(None, -32700, format!("Invalid UTF-8: {e}"));
                    let mut out = serde_json::to_vec(&err_resp)?;
                    out.push(b'\n');
                    writer.write_all(&out).await?;
                    writer.flush().await?;
                    continue;
                }
            };

            if trimmed.is_empty() {
                continue;
            }

            let resp = Self::dispatch_raw(trimmed, &bridge);
            let mut out = serde_json::to_vec(&resp)?;
            out.push(b'\n');
            writer.write_all(&out).await?;
            writer.flush().await?;
        }

        Ok(())
    }

    pub fn dispatch_raw(payload: &str, bridge: &MacOsExtensionBridge) -> JsonRpcResponse {
        let req: JsonRpcRequest = match serde_json::from_str(payload) {
            Ok(r) => r,
            Err(e) => {
                return JsonRpcResponse::err(None, -32700, format!("Parse error: {e}"));
            }
        };

        let req_id = req.id.clone();
        match req.method.as_str() {
            "ping" => JsonRpcResponse::ok(req_id, serde_json::json!({ "pong": true })),
            "action" => {
                let params = match req.params {
                    Some(p) => p,
                    None => {
                        return JsonRpcResponse::err(req_id, -32602, "Missing params object for 'action'");
                    }
                };
                let action_req: ExtensionActionRequest = match serde_json::from_value(params) {
                    Ok(a) => a,
                    Err(e) => {
                        return JsonRpcResponse::err(req_id, -32602, format!("Invalid action params: {e}"));
                    }
                };
                match bridge.handle_action(action_req) {
                    Ok(resp) => match serde_json::to_value(resp) {
                        Ok(v) => JsonRpcResponse::ok(req_id, v),
                        Err(e) => JsonRpcResponse::err(req_id, -32603, format!("Serialization error: {e}")),
                    },
                    Err(e) => JsonRpcResponse::err(req_id, -32000, e.to_string()),
                }
            }
            "badge" => {
                let params = match req.params {
                    Some(p) => p,
                    None => {
                        return JsonRpcResponse::err(req_id, -32602, "Missing params object for 'badge'");
                    }
                };
                #[derive(Deserialize)]
                struct BadgeParams {
                    view_name: String,
                    item_path: String,
                }
                let bp: BadgeParams = match serde_json::from_value(params) {
                    Ok(b) => b,
                    Err(e) => {
                        return JsonRpcResponse::err(req_id, -32602, format!("Invalid badge params: {e}"));
                    }
                };
                match bridge.query_badge_for_path(&bp.view_name, &bp.item_path) {
                    Ok(status) => JsonRpcResponse::ok(req_id, serde_json::json!({ "badge": status.as_str() })),
                    Err(e) => JsonRpcResponse::err(req_id, -32000, e.to_string()),
                }
            }
            "readdir" => {
                let params = match req.params {
                    Some(p) => p,
                    None => {
                        return JsonRpcResponse::err(req_id, -32602, "Missing params object for 'readdir'");
                    }
                };
                #[derive(Deserialize)]
                struct ReaddirParams {
                    view_name: String,
                    #[serde(default)]
                    dir_path: String,
                }
                let rp: ReaddirParams = match serde_json::from_value(params) {
                    Ok(p) => p,
                    Err(e) => {
                        return JsonRpcResponse::err(req_id, -32602, format!("Invalid readdir params: {e}"));
                    }
                };
                match bridge.readdir(&rp.view_name, &rp.dir_path) {
                    Ok(entries) => {
                        let mapped: Vec<serde_json::Value> = entries
                            .into_iter()
                            .map(|e| {
                                serde_json::json!({
                                    "name": e.name,
                                    "path": e.path,
                                    "kind": format!("{:?}", e.kind).to_lowercase(),
                                    "is_dir": e.kind == tarfs_vfs::EntryKind::Directory,
                                    "size": e.size,
                                    "mode": e.mode,
                                    "mtime": e.mtime_sec,
                                })
                            })
                            .collect();
                        JsonRpcResponse::ok(req_id, serde_json::json!({ "entries": mapped }))
                    }
                    Err(e) => JsonRpcResponse::err(req_id, -32000, e.to_string()),
                }
            }
            "getattr" => {
                let params = match req.params {
                    Some(p) => p,
                    None => {
                        return JsonRpcResponse::err(req_id, -32602, "Missing params object for 'getattr'");
                    }
                };
                #[derive(Deserialize)]
                struct GetattrParams {
                    view_name: String,
                    item_path: String,
                }
                let gp: GetattrParams = match serde_json::from_value(params) {
                    Ok(p) => p,
                    Err(e) => {
                        return JsonRpcResponse::err(req_id, -32602, format!("Invalid getattr params: {e}"));
                    }
                };
                match bridge.getattr(&gp.view_name, &gp.item_path) {
                    Ok(attr) => JsonRpcResponse::ok(
                        req_id,
                        serde_json::json!({
                            "name": attr.name,
                            "path": attr.path,
                            "kind": format!("{:?}", attr.kind).to_lowercase(),
                            "is_dir": attr.kind == tarfs_vfs::EntryKind::Directory,
                            "size": attr.size,
                            "mode": attr.mode,
                            "mtime": attr.mtime_sec,
                            "status": attr.status.as_str(),
                        }),
                    ),
                    Err(e) => JsonRpcResponse::err(req_id, -32000, e.to_string()),
                }
            }
            "read" => {
                let params = match req.params {
                    Some(p) => p,
                    None => {
                        return JsonRpcResponse::err(req_id, -32602, "Missing params object for 'read'");
                    }
                };
                #[derive(Deserialize)]
                struct ReadParams {
                    view_name: String,
                    item_path: String,
                    #[serde(default)]
                    offset: u64,
                    #[serde(default = "default_read_size")]
                    size: usize,
                }
                fn default_read_size() -> usize {
                    64 * 1024
                }
                let rp: ReadParams = match serde_json::from_value(params) {
                    Ok(p) => p,
                    Err(e) => {
                        return JsonRpcResponse::err(req_id, -32602, format!("Invalid read params: {e}"));
                    }
                };
                let bounded_size = rp.size.min(1024 * 1024);
                match bridge.read_chunk(&rp.view_name, &rp.item_path, rp.offset, bounded_size) {
                    Ok(bytes) => {
                        use std::fmt::Write;
                        let hex_data: String = bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
                            let _ = write!(acc, "{:02x}", b);
                            acc
                        });
                        JsonRpcResponse::ok(
                            req_id,
                            serde_json::json!({
                                "offset": rp.offset,
                                "bytes_read": bytes.len(),
                                "hex": hex_data,
                            }),
                        )
                    }
                    Err(e) => JsonRpcResponse::err(req_id, -32000, e.to_string()),
                }
            }
            unknown => JsonRpcResponse::err(req_id, -32601, format!("Method not found: '{unknown}'")),
        }
    }
}

/// Client to invoke actions and queries over Unix Domain Socket IPC.
pub struct IpcClient {
    socket_path: PathBuf,
    timeout_duration: Duration,
}

impl IpcClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            timeout_duration: DEFAULT_IPC_TIMEOUT,
        }
    }

    pub fn with_timeout(socket_path: PathBuf, timeout_duration: Duration) -> Self {
        Self {
            socket_path,
            timeout_duration,
        }
    }

    /// Send a raw string (with trailing newline) and read the single response line.
    pub async fn send_raw(&self, line: &str) -> Result<String> {
        let stream = timeout(self.timeout_duration, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| anyhow!("Connection timeout to {:?}", self.socket_path))?
            .with_context(|| format!("Failed to connect to Unix socket at {:?}", self.socket_path))?;

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        let mut payload = line.trim().to_string();
        payload.push('\n');

        writer.write_all(payload.as_bytes()).await?;
        writer.flush().await?;

        let mut resp_line = String::new();
        let n = timeout(self.timeout_duration, reader.read_line(&mut resp_line))
            .await
            .map_err(|_| anyhow!("Read timeout waiting for IPC response"))??;

        if n == 0 {
            return Err(anyhow!("Server closed connection without responding"));
        }
        Ok(resp_line.trim().to_string())
    }

    /// Ping the IPC server.
    pub async fn ping(&self) -> Result<bool> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ping"
        });
        let raw = self.send_raw(&req.to_string()).await?;
        let resp: JsonRpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(anyhow!("IPC error: {}", err.message));
        }
        Ok(resp.result.and_then(|r| r.get("pong")?.as_bool()).unwrap_or(false))
    }

    /// Invoke an `ExtensionActionRequest` via Unix socket IPC.
    pub async fn invoke_action(&self, request: ExtensionActionRequest) -> Result<ExtensionActionResponse> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "action",
            "params": request
        });
        let raw = self.send_raw(&req.to_string()).await?;
        let resp: JsonRpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(anyhow!("IPC error: {}", err.message));
        }
        let val = resp.result.ok_or_else(|| anyhow!("Empty result in IPC response"))?;
        let action_resp: ExtensionActionResponse = serde_json::from_value(val)?;
        Ok(action_resp)
    }

    /// Query badge status for a given path via Unix socket IPC.
    pub async fn query_badge(&self, view_name: &str, item_path: &str) -> Result<String> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "badge",
            "params": {
                "view_name": view_name,
                "item_path": item_path
            }
        });
        let raw = self.send_raw(&req.to_string()).await?;
        let resp: JsonRpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(anyhow!("IPC error: {}", err.message));
        }
        let val = resp.result.ok_or_else(|| anyhow!("Empty result in IPC response"))?;
        let badge = val
            .get("badge")
            .and_then(|b| b.as_str())
            .ok_or_else(|| anyhow!("Missing badge string in result"))?;
        Ok(badge.to_string())
    }

    /// Read directory contents via Unix socket IPC for virtual FSKit / FileProvider item listing.
    pub async fn readdir(&self, view_name: &str, dir_path: &str) -> Result<Vec<serde_json::Value>> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "readdir",
            "params": {
                "view_name": view_name,
                "dir_path": dir_path
            }
        });
        let raw = self.send_raw(&req.to_string()).await?;
        let resp: JsonRpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(anyhow!("IPC error: {}", err.message));
        }
        let val = resp.result.ok_or_else(|| anyhow!("Empty result in IPC response"))?;
        let entries = val
            .get("entries")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(entries)
    }

    /// Query item attributes via Unix socket IPC.
    pub async fn getattr(&self, view_name: &str, item_path: &str) -> Result<serde_json::Value> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getattr",
            "params": {
                "view_name": view_name,
                "item_path": item_path
            }
        });
        let raw = self.send_raw(&req.to_string()).await?;
        let resp: JsonRpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(anyhow!("IPC error: {}", err.message));
        }
        resp.result.ok_or_else(|| anyhow!("Empty result in IPC response"))
    }

    /// Read on-demand decrypted chunk bytes via Unix socket IPC.
    pub async fn read_chunk(
        &self,
        view_name: &str,
        item_path: &str,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "read",
            "params": {
                "view_name": view_name,
                "item_path": item_path,
                "offset": offset,
                "size": size
            }
        });
        let raw = self.send_raw(&req.to_string()).await?;
        let resp: JsonRpcResponse = serde_json::from_str(&raw)?;
        if let Some(err) = resp.error {
            return Err(anyhow!("IPC error: {}", err.message));
        }
        let val = resp.result.ok_or_else(|| anyhow!("Empty result in IPC response"))?;
        let hex_str = val.get("hex").and_then(|h| h.as_str()).unwrap_or("");
        let mut bytes = Vec::with_capacity(hex_str.len() / 2);
        for chunk in hex_str.as_bytes().chunks(2) {
            if chunk.len() == 2 {
                if let Ok(b) = u8::from_str_radix(std::str::from_utf8(chunk)?, 16) {
                    bytes.push(b);
                }
            }
        }
        Ok(bytes)
    }
}
