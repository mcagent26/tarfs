//! API authentication for the `tarfsd` REST API.
//!
//! * A fresh random bearer token is generated on every daemon start and persisted to
//!   `<runtime_dir>/daemon.token` (owner-only `0o600`, crash-safe atomic rename).
//! * Requests that arrive over TCP/HTTPS must present `Authorization: Bearer <token>`.
//! * Requests that arrive over the owner-only (`0o600`) Unix domain socket are exempt: the
//!   filesystem permission on the socket is the credential.
//! * TCP/HTTPS requests must also carry an allowed `Host` (blocks DNS rebinding) and, when an
//!   `Origin` header is present, an `Origin` that matches the daemon's own origin (same-origin
//!   only; no CORS headers are ever emitted).

use anyhow::{anyhow, Context, Result};
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use rand::RngCore;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::state::{ApiResponse, DaemonState};
use crate::unix_socket::TransportKind;

/// File name of the per-session token inside the runtime directory.
pub const TOKEN_FILE_NAME: &str = "daemon.token";

/// Number of random bytes in a freshly generated token (hex-encoded to twice this length).
const TOKEN_BYTES: usize = 32;

/// Per-session authentication state shared by the router middleware.
pub struct ApiAuth {
    token: Zeroizing<String>,
    allowed_hosts: Vec<String>,
}

impl std::fmt::Debug for ApiAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiAuth")
            .field("token", &"<redacted>")
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

impl ApiAuth {
    /// Build auth state from an explicit token and the allowed `Host` header values.
    pub fn new(token: Zeroizing<String>, allowed_hosts: Vec<String>) -> Self {
        Self {
            token,
            allowed_hosts: allowed_hosts
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Generate a fresh token, persist it to `<runtime_dir>/daemon.token`, and derive the allowed
    /// `Host` values from the TCP bind address.
    pub fn generate_and_persist(runtime_dir: &Path, bind: SocketAddr) -> Result<Self> {
        let mut raw = [0u8; TOKEN_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = Zeroizing::new(hex_encode(&raw));
        raw.iter_mut().for_each(|b| *b = 0);
        write_token_file(runtime_dir, &token)?;
        Ok(Self::new(token, allowed_hosts_for_bind(bind)))
    }

    /// Path of the token file for a runtime directory.
    pub fn token_path(runtime_dir: &Path) -> PathBuf {
        runtime_dir.join(TOKEN_FILE_NAME)
    }

    /// The token value, for in-process callers such as tests. Never log this.
    pub fn token(&self) -> &str {
        &self.token
    }

    fn token_matches(&self, presented: &str) -> bool {
        constant_time_eq(self.token.as_bytes(), presented.as_bytes())
    }

    fn host_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.allowed_hosts.iter().any(|h| *h == host)
    }

    /// Validate `Host` (or HTTP/2 `:authority`) and `Origin` headers for a TCP/HTTPS request.
    fn check_host_and_origin(&self, headers: &HeaderMap, uri: &Uri) -> Result<(), &'static str> {
        let header_host = match headers.get(header::HOST) {
            Some(v) => Some(v.to_str().map_err(|_| "Missing or invalid Host header")?),
            None => None,
        };
        let uri_authority = uri.authority().map(|a| a.as_str());
        let host = match (header_host, uri_authority) {
            (Some(h), Some(a)) => {
                if !h.eq_ignore_ascii_case(a) {
                    return Err("Host header does not match request authority");
                }
                h
            }
            (Some(h), None) => h,
            (None, Some(a)) => a,
            (None, None) => return Err("Missing or invalid Host header"),
        };
        if !self.host_allowed(host) {
            return Err("Host header not allowed");
        }
        if let Some(origin) = headers.get(header::ORIGIN) {
            let origin = origin.to_str().map_err(|_| "Invalid Origin header")?;
            let authority = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"))
                .ok_or("Origin not allowed")?;
            // Same-origin only: the Origin authority must be one of the daemon's own hosts.
            if !self.host_allowed(authority) {
                return Err("Origin not allowed");
            }
        }
        Ok(())
    }
}

/// `Host` values accepted for a daemon bound to `bind`.
pub fn allowed_hosts_for_bind(bind: SocketAddr) -> Vec<String> {
    let port = bind.port();
    let mut hosts = vec![
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    let bound = bind.to_string();
    if !hosts.contains(&bound) && !bind.ip().is_unspecified() {
        hosts.push(bound);
    }
    hosts
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time byte comparison (length is not secret: all tokens have a fixed length).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Write the token atomically (temp file `0o600`, fsync, rename, fsync dir).
fn write_token_file(runtime_dir: &Path, token: &str) -> Result<()> {
    std::fs::create_dir_all(runtime_dir)
        .with_context(|| format!("Failed to create runtime dir {:?}", runtime_dir))?;
    let final_path = ApiAuth::token_path(runtime_dir);
    let tmp_path = runtime_dir.join(format!("{TOKEN_FILE_NAME}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .with_context(|| format!("Failed to create token temp file {:?}", tmp_path))?;
    let res: Result<()> = (|| {
        f.write_all(token.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow!("Failed to write daemon token: {e}"));
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow!("Failed to install daemon token at {:?}: {e}", final_path));
    }
    #[cfg(unix)]
    {
        std::fs::File::open(runtime_dir)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("Failed to sync runtime dir {:?}", runtime_dir))?;
    }
    Ok(())
}

/// Remove the token file on clean shutdown (best effort).
pub fn remove_token_file(runtime_dir: &Path) {
    let _ = std::fs::remove_file(ApiAuth::token_path(runtime_dir));
}

fn deny(status: StatusCode, msg: &'static str) -> Response {
    let body = Json(ApiResponse::<serde_json::Value> {
        ok: false,
        data: None,
        error: Some(msg.to_string()),
    });
    let mut resp = (status, body).into_response();
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    resp
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest.trim())
    } else {
        None
    }
}

/// Router middleware enforcing Host/Origin checks and bearer-token auth on TCP/HTTPS requests.
///
/// When the daemon state has no [`ApiAuth`] configured (in-process tests only; `tarfsd` always
/// configures it) the middleware is a no-op.
pub async fn api_auth_middleware(
    State(state): State<Arc<DaemonState>>,
    req: Request,
    next: Next,
) -> Response {
    let Some(auth) = state.api_auth.as_ref() else {
        return next.run(req).await;
    };
    // Unix socket peers are authenticated by the socket's owner-only file permissions.
    if matches!(req.extensions().get::<TransportKind>(), Some(TransportKind::Unix)) {
        return next.run(req).await;
    }
    if let Err(msg) = auth.check_host_and_origin(req.headers(), req.uri()) {
        return deny(StatusCode::FORBIDDEN, msg);
    }
    // The dashboard shell is static HTML with no data; every API route needs the token.
    let path = req.uri().path();
    if path == "/" {
        return next.run(req).await;
    }
    match bearer_token(req.headers()) {
        Some(t) if auth.token_matches(t) => next.run(req).await,
        _ => deny(StatusCode::UNAUTHORIZED, "Missing or invalid bearer token"),
    }
}
