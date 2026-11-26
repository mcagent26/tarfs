//! Unix domain socket listener for `tarfsd` Axum REST API.
//!
//! Provides local, high-performance, owner-only (0o600) IPC communication
//! with automatic stale-socket lifecycle management and credential isolation.

use anyhow::{anyhow, Context, Result};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::path::{Path, PathBuf};
use tokio::net::UnixListener;
use tokio::sync::broadcast;
use tower::Service;

/// Identifies the underlying transport for an incoming request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportKind {
    Tcp,
    Https,
    Unix,
}

pub struct UnixServerHandle {
    pub socket_path: PathBuf,
    pub shutdown_tx: broadcast::Sender<()>,
    pub join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl UnixServerHandle {
    pub async fn shutdown(&mut self) -> Result<()> {
        let _ = self.shutdown_tx.send(());
        if let Some(h) = self.join_handle.take() {
            let _ = h.await;
        }
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        Ok(())
    }
}

impl Drop for UnixServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(());
        if let Some(h) = self.join_handle.take() {
            h.abort();
        }
        if self.socket_path.exists() {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

pub async fn start_unix_socket_server(socket_path: PathBuf, app: Router) -> Result<UnixServerHandle> {
    let parent = socket_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create parent directory for Unix socket at {:?}", socket_path))?;

    // Stale socket detection and cleanup ()
    if socket_path.exists() {
        match tokio::time::timeout(
            std::time::Duration::from_millis(150),
            tokio::net::UnixStream::connect(&socket_path),
        )
        .await
        {
            Ok(Ok(_stream)) => {
                return Err(anyhow!(
                    "Another active daemon is already listening on Unix socket at {:?}",
                    socket_path
                ));
            }
            _ => {
                // Connection failed or timed out; safe to remove stale socket file
                let _ = std::fs::remove_file(&socket_path);
            }
        }
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("Failed to bind Unix socket at {:?}", socket_path))?;

    // Enforce owner-only permissions (0o600) on the socket
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&socket_path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&socket_path, perms)?;
        let mode = std::fs::metadata(&socket_path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            let _ = std::fs::remove_file(&socket_path);
            return Err(anyhow!(
                "Socket permissions mode {:#o} at {:?} does not match required owner-only mode 0o600",
                mode,
                socket_path
            ));
        }
    }

    let (shutdown_tx, mut shutdown_rx) = broadcast::channel(1);
    let socket_path_clone = socket_path.clone();

    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _remote_addr)) => {
                            let tower_service = app.clone();
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let hyper_service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                                    // Tag request extension with TransportKind::Unix (tamper-proof in memory)
                                    req.extensions_mut().insert(TransportKind::Unix);
                                    let mut svc = tower_service.clone();
                                    async move {
                                        svc.call(req).await
                                    }
                                });
                                let _ = auto::Builder::new(TokioExecutor::new())
                                    .serve_connection_with_upgrades(io, hyper_service)
                                    .await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!("Unix socket accept error: {e}");
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    break;
                }
            }
        }
        let _ = std::fs::remove_file(&socket_path_clone);
    });

    Ok(UnixServerHandle {
        socket_path,
        shutdown_tx,
        join_handle: Some(join_handle),
    })
}
