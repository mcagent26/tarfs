//! HTTP/HTTPS client builder for communicating with `tarfsd` over loopback TLS.

use anyhow::{Context, Result};
use reqwest::Certificate;
use std::path::{Path, PathBuf};

/// Build a `reqwest::Client` configured to trust `tarfsd`'s loopback TLS certificate.
///
/// If `tls_cert` is explicitly supplied, that PEM certificate is loaded (failing closed if invalid).
/// Otherwise, standard local `tarfsd` runtime TLS certificate paths are probed automatically.
pub fn build_daemon_client(tls_cert: Option<&Path>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder();

    if let Some(mut value) = load_daemon_token(tls_cert) {
        value.set_sensitive(true);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::AUTHORIZATION, value);
        builder = builder.default_headers(headers);
    }

    if let Some(cert_path) = tls_cert {
        let pem = std::fs::read(cert_path)
            .with_context(|| format!("Failed to read TLS certificate at {:?}", cert_path))?;
        let cert = Certificate::from_pem(&pem)
            .with_context(|| format!("Invalid PEM certificate at {:?}", cert_path))?;
        builder = builder.add_root_certificate(cert);
    } else {
        for candidate in default_tls_cert_candidates() {
            if candidate.exists() {
                if let Ok(pem) = std::fs::read(&candidate) {
                    if let Ok(cert) = Certificate::from_pem(&pem) {
                        builder = builder.add_root_certificate(cert);
                    }
                }
            }
        }
    }

    builder
        .build()
        .context("Failed to construct HTTP/HTTPS daemon client")
}

/// Load the per-session `tarfsd` bearer token (`<runtime_dir>/daemon.token`) as an
/// `Authorization` header value. The runtime directory is the parent of the `tls/` directory that
/// holds the daemon certificate. Returns `None` if no token file is found (e.g. daemon not running).
fn load_daemon_token(tls_cert: Option<&Path>) -> Option<reqwest::header::HeaderValue> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    match tls_cert {
        Some(cert) => {
            // Cert normally lives at `<runtime_dir>/tls/cert.pem`; also accept `<runtime_dir>/<cert>`.
            candidates.extend(runtime_dir_of_cert(cert));
            candidates.extend(cert.parent().map(Path::to_path_buf));
        }
        None => candidates.extend(default_tls_cert_candidates().iter().filter_map(|c| runtime_dir_of_cert(c))),
    }
    for dir in candidates {
        let Ok(raw) = std::fs::read_to_string(dir.join("daemon.token")) else { continue };
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(v) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
            return Some(v);
        }
    }
    None
}

fn runtime_dir_of_cert(cert: &Path) -> Option<PathBuf> {
    cert.parent()?.parent().map(Path::to_path_buf)
}

fn default_tls_cert_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            candidates.push(PathBuf::from(xdg).join("tarfs/tls/cert.pem"));
        }
        let uid = unsafe { libc::getuid() };
        candidates.push(PathBuf::from(format!("/run/user/{uid}/tarfs/tls/cert.pem")));
        candidates.push(std::env::temp_dir().join(format!("tarfs-{uid}/tls/cert.pem")));
    }

    #[cfg(not(target_os = "linux"))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(home);
            candidates.push(home_path.join(".local/run/tarfs/tls/cert.pem"));
            #[cfg(target_os = "macos")]
            {
                candidates.push(
                    home_path.join("Library/Application Support/tarfsd/tls/cert.pem"),
                );
            }
        }
        #[cfg(unix)]
        {
            let uid = unsafe { libc::getuid() };
            candidates.push(std::env::temp_dir().join(format!("tarfs-{uid}/tls/cert.pem")));
        }
    }

    candidates
}
