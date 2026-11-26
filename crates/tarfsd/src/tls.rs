//! Native TLS / HTTPS server support for `tarfsd` using `rustls` and `tokio-rustls`.
//!
//! Supports user-supplied PEM certificate/key pairs (`--tls-cert` / `--tls-key`) as well
//! as automatic self-signed loopback certificate generation persisted in `<runtime_dir>/tls/`
//! with owner-only (`0o600`) private key permissions.

use anyhow::{anyhow, Context, Result};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use zeroize::Zeroizing;

use crate::unix_socket::TransportKind;

/// Metadata describing the active TLS certificate configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsMaterialInfo {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub self_signed: bool,
}

/// Load a `rustls::ServerConfig` from custom PEM paths, or generate/reuse a self-signed
/// loopback certificate under `<runtime_dir>/tls/`.
pub fn load_or_generate_tls_config(
    runtime_dir: &Path,
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
) -> Result<(Arc<rustls::ServerConfig>, TlsMaterialInfo)> {
    let info = match (cert_path, key_path) {
        (Some(c), Some(k)) => TlsMaterialInfo {
            cert_path: c.to_path_buf(),
            key_path: k.to_path_buf(),
            self_signed: false,
        },
        (Some(_), None) | (None, Some(_)) => {
            return Err(anyhow!(
                "Both --tls-cert and --tls-key must be provided together"
            ));
        }
        (None, None) => {
            let tls_dir = runtime_dir.join("tls");
            ensure_owner_dir(&tls_dir, 0o700)?;
            let c_path = tls_dir.join("cert.pem");
            let k_path = tls_dir.join("key.pem");
            if !c_path.exists() || !k_path.exists() {
                generate_self_signed_cert(&tls_dir, &c_path, &k_path)?;
            } else {
                verify_owner_private_key(&k_path)?;
            }
            TlsMaterialInfo {
                cert_path: c_path,
                key_path: k_path,
                self_signed: true,
            }
        }
    };

    let certs = load_certs(&info.cert_path)?;
    let key = load_private_key(&info.key_path)?;

    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .with_context(|| {
            format!(
                "Failed to build TLS ServerConfig from {:?} and {:?}",
                info.cert_path, info.key_path
            )
        })?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok((Arc::new(config), info))
}

fn generate_self_signed_cert(tls_dir: &Path, cert_path: &Path, key_path: &Path) -> Result<()> {
    std::fs::create_dir_all(tls_dir)
        .with_context(|| format!("Failed to create TLS directory {:?}", tls_dir))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tls_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let subject_alt_names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let certified_key = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|e| anyhow!("Failed to generate self-signed TLS certificate: {e}"))?;

    let cert_pem = certified_key.cert.pem();
    let key_pem = Zeroizing::new(certified_key.key_pair.serialize_pem());

    write_file_atomic(cert_path, cert_pem.as_bytes(), 0o644)?;
    write_file_atomic(key_path, key_pem.as_bytes(), 0o600)?;

    Ok(())
}

fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("Failed to create temp file in {:?}", parent))?;
    {
        use std::io::Write;
        tmp.write_all(data)?;
        tmp.as_file().sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;

    tmp.persist(path)
        .map_err(|e| anyhow!("Failed to persist {:?}: {}", path, e.error))?;

    let parent_dir = std::fs::File::open(parent)
        .with_context(|| format!("Failed to open parent directory {:?} for sync", parent))?;
    parent_dir
        .sync_all()
        .with_context(|| format!("Failed to sync parent directory {:?}", parent))?;
    Ok(())
}

fn ensure_owner_dir(dir: &Path, mode: u32) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("Failed to create TLS directory {:?}", dir))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(dir)
            .with_context(|| format!("Failed to read metadata of TLS directory {:?}", dir))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(anyhow!(
                "TLS directory {:?} is not a regular directory",
                dir
            ));
        }
        let current_uid = unsafe { libc::getuid() };
        if meta.uid() != current_uid {
            return Err(anyhow!(
                "TLS directory {:?} is owned by UID {} but current process UID is {}",
                dir,
                meta.uid(),
                current_uid
            ));
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("Failed to set {:#o} permissions on {:?}", mode, dir))?;
        let updated = std::fs::symlink_metadata(dir)
            .with_context(|| format!("Failed to verify permissions of TLS directory {:?}", dir))?;
        let actual_mode = updated.permissions().mode() & 0o777;
        if actual_mode != mode {
            return Err(anyhow!(
                "TLS directory {:?} mode {:#o} does not match required mode {:#o}",
                dir,
                actual_mode,
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = mode;

    Ok(())
}

fn verify_owner_private_key(key_path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(key_path)
            .with_context(|| format!("Failed to read metadata of TLS private key {:?}", key_path))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(anyhow!(
                "TLS private key {:?} is not a regular file",
                key_path
            ));
        }
        let current_uid = unsafe { libc::getuid() };
        if meta.uid() != current_uid {
            return Err(anyhow!(
                "TLS private key {:?} is owned by UID {} but current process UID is {}",
                key_path,
                meta.uid(),
                current_uid
            ));
        }
        let actual_mode = meta.permissions().mode() & 0o777;
        if actual_mode != 0o600 {
            return Err(anyhow!(
                "TLS private key {:?} has insecure mode {:#o}; expected owner-only 0o600",
                key_path,
                actual_mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = key_path;

    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let raw = std::fs::read(path)
        .with_context(|| format!("Failed to read TLS certificate file {:?}", path))?;
    let mut reader = BufReader::new(raw.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("Failed to parse PEM certificates from {:?}", path))?;
    if certs.is_empty() {
        return Err(anyhow!("No PEM certificates found in {:?}", path));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    let raw = Zeroizing::new(
        std::fs::read(path)
            .with_context(|| format!("Failed to read TLS private key file {:?}", path))?,
    );
    let mut reader = BufReader::new(raw.as_slice());
    let key = rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("Failed to parse PEM private key from {:?}", path))?
        .ok_or_else(|| anyhow!("No PEM private key found in {:?}", path))?;
    Ok(key)
}

/// Serve an Axum `Router` over a single accepted TLS stream, tagging requests with `TransportKind::Https`.
pub async fn serve_tls_stream<S>(stream: S, acceptor: TlsAcceptor, app: Router)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_stream = match acceptor.accept(stream).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("TLS handshake failed: {e}");
            return;
        }
    };

    let io = TokioIo::new(tls_stream);
    let hyper_service =
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(TransportKind::Https);
            let mut svc = app.clone();
            async move { svc.call(req).await }
        });

    if let Err(e) = auto::Builder::new(TokioExecutor::new())
        .serve_connection(io, hyper_service)
        .await
    {
        tracing::debug!("HTTPS connection error: {e}");
    }
}

/// Accept loop serving HTTPS on a bound `TcpListener`.
pub async fn serve_https(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    app: Router,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(tls_config);
    loop {
        let (stream, _remote_addr) = listener.accept().await?;
        let acceptor_clone = acceptor.clone();
        let app_clone = app.clone();
        tokio::spawn(async move {
            serve_tls_stream(stream, acceptor_clone, app_clone).await;
        });
    }
}
