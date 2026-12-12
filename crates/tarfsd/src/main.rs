//! `tarfsd`: TarFS REST API Daemon & Embedded Web Dashboard binary entrypoint.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

#[cfg(test)]
mod tests;

use tarfs_crypto::sync::MutexExt;
use anyhow::Result;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tarfs_crypto::keychain::SystemKeychain;
use tarfs_vfs::VaultManager;
use tarfsd::{build_router, DaemonSingletonLock, DaemonState};

#[derive(Parser, Debug)]
#[command(name = "tarfsd", about = "TarFS Encrypted Incremental Tar UnionFS Daemon")]
pub struct DaemonArgs {
    /// Bind address for the REST API & Web Dashboard
    #[arg(long, default_value = "127.0.0.1:7860")]
    pub bind: String,

    /// Optional runtime directory for namespace-scoped lock and IPC socket
    #[arg(long)]
    pub runtime_dir: Option<PathBuf>,

    /// Optional Unix domain socket path for local IPC
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Optional vault directory to auto-unlock at startup
    #[arg(long)]
    pub vault_dir: Option<PathBuf>,

    /// Optional local CoW cache directory
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Optional passphrase to unlock vault at startup
    #[arg(long)]
    pub passphrase: Option<String>,

    /// Use local OS Keychain to auto-unlock vault at startup
    #[arg(long)]
    pub use_keychain: bool,

    /// Optional remote directory for streaming cloud backups / sync
    #[arg(long)]
    pub remote_dir: Option<PathBuf>,

    /// Allow credential submission over unencrypted HTTP (testing only; disables default TLS)
    #[arg(long)]
    pub allow_insecure_http: bool,

    /// Trust X-Forwarded-Proto headers from upstream reverse proxy (e.g. Nginx/Caddy)
    #[arg(long)]
    pub trust_forwarded_headers: bool,

    /// Optional path to PEM TLS certificate chain for native HTTPS
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,

    /// Optional path to PEM TLS private key for native HTTPS
    #[arg(long)]
    pub tls_key: Option<PathBuf>,

    /// Disable native HTTPS and serve plain HTTP (e.g. behind a TLS-terminating reverse proxy)
    #[arg(long)]
    pub no_tls: bool,

    /// Exit cleanly when stdin reaches EOF (watchdog for parent GUI app)
    #[arg(long)]
    pub exit_on_stdin_eof: bool,
}

async fn shutdown_signal(exit_on_stdin_eof: bool) -> &'static str {
    #[cfg(unix)]
    let sigterm_fut = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!("Failed to install SIGTERM handler: {e}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let sigterm_fut = std::future::pending::<()>();

    let stdin_eof_fut = async {
        if exit_on_stdin_eof {
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            if std::thread::Builder::new()
                .name("tarfsd-stdin-watchdog".to_string())
                .spawn(move || {
                    use std::io::Read;
                    let mut stdin = std::io::stdin().lock();
                    let mut buf = [0u8; 64];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) => break,
                            Ok(_) => continue,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                tracing::debug!("stdin watchdog read error (treating as EOF): {e}");
                                break;
                            }
                        }
                    }
                    let _ = tx.send(());
                })
                .is_ok()
            {
                let _ = rx.await;
            } else {
                std::future::pending::<()>().await;
            }
        } else {
            std::future::pending::<()>().await;
        }
    };

    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            if let Err(e) = res {
                tracing::warn!("ctrl_c signal listener error: {e}");
            }
            "SIGINT/ctrl_c"
        }
        _ = sigterm_fut => "SIGTERM",
        _ = stdin_eof_fut => "stdin EOF",
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(debug_assertions)]
    {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    #[cfg(not(debug_assertions))]
    {
        tracing_subscriber::fmt::init();
    }
    let args = DaemonArgs::parse();

    // 1. Acquire OS namespace singleton lock before binding any endpoints or mounts
    let _singleton = DaemonSingletonLock::acquire(args.runtime_dir.as_deref())?;
    tracing::info!(
        "Acquired TarFS daemon singleton lock at {:?}",
        _singleton.lock_path
    );

    let runtime_dir = args
        .runtime_dir
        .clone()
        .unwrap_or_else(|| _singleton.lock_path.parent().unwrap().to_path_buf());

    // Per-session bearer token (`<runtime_dir>/daemon.token`, 0o600) plus Host/Origin allowlist.
    let bind_addr: SocketAddr = args.bind.parse()?;
    let api_auth = tarfsd::ApiAuth::generate_and_persist(&runtime_dir, bind_addr)?;
    tracing::info!(
        "API bearer token written to {:?} (required for TCP/HTTPS requests)",
        tarfsd::ApiAuth::token_path(&runtime_dir)
    );
    let state = Arc::new(
        DaemonState::new_with_forwarding(
            runtime_dir.clone(),
            args.allow_insecure_http,
            args.trust_forwarded_headers,
        )
        .with_api_auth(api_auth),
    );

    // 2. Auto-unlock initial vault if provided
    if let (Some(vault_dir), Some(cache_dir)) = (args.vault_dir, args.cache_dir) {
        if vault_dir.join("tarfs.vault").exists() {
            let mgr = if args.use_keychain {
                let kc = SystemKeychain::platform_default();
                Some(VaultManager::open_with_keychain(
                    vault_dir, cache_dir, None, &kc,
                )?)
            } else if let Some(pass) = args.passphrase {
                Some(VaultManager::open_with_passphrase(
                    vault_dir, cache_dir, &pass,
                )?)
            } else {
                None
            };

            if let Some(mgr) = mgr {
                if let Some(ref rdir) = args.remote_dir {
                    mgr.set_remote_provider(Arc::new(
                        tarfs_vfs::FilesystemRemoteStorageProvider::new(rdir.clone()),
                    ));
                }
                let vid = state.add_vault(mgr);
                tracing::info!("Auto-unlocked vault '{}'", vid);
            }
        }
    }

    // 3. Build Axum Router
    let app = build_router(state.clone());

    // 4. Bind Unix domain socket listener
    let socket_path = args.socket.unwrap_or_else(|| runtime_dir.join("tarfsd.sock"));
    let mut unix_server = tarfsd::start_unix_socket_server(socket_path.clone(), app.clone()).await?;
    tracing::info!("TarFS Daemon listening on unix://{:?}", socket_path);

    // 5. Bind TCP listener (native HTTPS by default unless --no-tls or --allow-insecure-http)
    if args.no_tls && (args.tls_cert.is_some() || args.tls_key.is_some()) {
        anyhow::bail!("--no-tls cannot be combined with --tls-cert or --tls-key");
    }
    let use_tls =
        args.tls_cert.is_some() || args.tls_key.is_some() || (!args.no_tls && !args.allow_insecure_http);

    let addr: SocketAddr = args.bind.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    if use_tls {
        let (tls_config, tls_info) = tarfsd::load_or_generate_tls_config(
            &runtime_dir,
            args.tls_cert.as_deref(),
            args.tls_key.as_deref(),
        )?;
        let kind = if tls_info.self_signed { "self-signed" } else { "custom" };
        tracing::info!(
            "TarFS Daemon listening on https://{} ({} TLS cert: {:?})",
            addr,
            kind,
            tls_info.cert_path
        );
        tokio::select! {
            res = tarfsd::serve_https(listener, tls_config, app) => {
                if let Err(e) = res {
                    tracing::error!("Daemon HTTPS server error: {e}");
                }
            }
            reason = shutdown_signal(args.exit_on_stdin_eof) => {
                tracing::info!("Shutdown trigger ({reason}) received; shutting down Unix server and unmounting projections...");
            }
        }
    } else {
        tracing::info!("TarFS Daemon listening on http://{}", addr);
        tokio::select! {
            res = axum::serve(listener, app) => {
                if let Err(e) = res {
                    tracing::error!("Daemon server error: {e}");
                }
            }
            reason = shutdown_signal(args.exit_on_stdin_eof) => {
                tracing::info!("Shutdown trigger ({reason}) received; shutting down Unix server and unmounting projections...");
            }
        }
    }

    // Clean up Unix domain socket and per-session token
    let _ = unix_server.shutdown().await;
    tarfsd::auth::remove_token_file(&runtime_dir);

    // Graceful unmount on shutdown
    let mounts_to_unmount: Vec<(String, Arc<std::sync::Mutex<tarfs_mount::LocalMountHandle>>)> = {
        let mut m = state.mounts.lock_or_recover();
        m.drain().collect()
    };
    for (vname, handle_arc) in mounts_to_unmount {
        let mut h = handle_arc.lock_or_recover();
        if let Err(e) = h.release_mount() {
            tracing::warn!("Failed to unmount view '{vname}' on shutdown: {e:#}");
        }
    }

    tracing::info!("TarFS Daemon terminated cleanly.");
    Ok(())
}
