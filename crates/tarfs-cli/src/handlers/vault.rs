//! Vault initialization and opening handlers.

use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;
use tarfs_crypto::keychain::{KeychainProvider, SystemKeychain};
use tarfs_vfs::{RemoteStorageProvider, VaultManager};
use zeroize::Zeroizing;

use crate::prompt::prompt_passphrase;

/// Bundled remote / cloud configuration options extracted from `Cli` global flags.
#[derive(Clone, Default)]
pub struct CliRemoteOptions {
    pub remote_dir: Option<PathBuf>,
    pub cloud_cfg: Option<tarfs_cloud::CloudProviderConfig>,
    pub cloud_secret: Option<Zeroizing<String>>,
    pub stream_buffer_mb: usize,
    pub stream_mode: bool,
}

/// Read a secret line from stdin into a `Zeroizing<String>` buffer.
pub fn read_cloud_secret_stdin() -> Result<Zeroizing<String>> {
    let mut buf = String::new();
    std::io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
    Ok(Zeroizing::new(trimmed))
}

/// Resolve either `--cloud-provider` or `--remote-dir` into a `RemoteStorageProvider`.
pub fn resolve_remote_provider(
    remote: &CliRemoteOptions,
) -> Result<Option<Arc<dyn RemoteStorageProvider>>> {
    if let Some(ref cfg) = remote.cloud_cfg {
        let mut cfg = cfg.clone();
        cfg.stream_buffer_mb = Some(remote.stream_buffer_mb);
        let secret_ref = remote.cloud_secret.as_ref().map(|z| z.as_str());
        let provider = tarfs_cloud::build_remote_provider(&cfg, secret_ref, None)?;
        return Ok(Some(provider));
    }
    if let Some(ref rdir) = remote.remote_dir {
        let buffer_size = remote.stream_buffer_mb.saturating_mul(1024 * 1024);
        let provider: Arc<dyn RemoteStorageProvider> = Arc::new(
            tarfs_vfs::FilesystemRemoteStorageProvider::new(rdir.clone())
                .with_buffer_size(buffer_size),
        );
        return Ok(Some(provider));
    }
    Ok(None)
}

/// Open vault using explicitly supplied passphrase, or OS Keychain, or environment variable,
/// or prompt user on interactive terminal. Secret passphrases are kept in `Zeroizing` buffers.
pub fn open_vault(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase_arg: Option<String>,
    remote_dir: Option<PathBuf>,
    stream_buffer_mb: usize,
    stream_mode: bool,
) -> Result<Arc<VaultManager>> {
    let remote = CliRemoteOptions {
        remote_dir,
        cloud_cfg: None,
        cloud_secret: None,
        stream_buffer_mb,
        stream_mode,
    };
    open_vault_with_remote(vault_dir, cache_dir, passphrase_arg, &remote)
}

pub fn open_vault_with_remote(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase_arg: Option<String>,
    remote: &CliRemoteOptions,
) -> Result<Arc<VaultManager>> {
    let provider_opt = resolve_remote_provider(remote)?;
    if let Some(ref provider) = provider_opt {
        tarfs_cloud::bootstrap_vault_header_from_provider(&vault_dir, provider.as_ref())?;
    }

    let mgr = if let Some(pass) = passphrase_arg {
        let zero_pass = Zeroizing::new(pass);
        VaultManager::open_with_passphrase(vault_dir, cache_dir, &zero_pass)?
    } else {
        // Try OS Keychain first
        let kc = SystemKeychain::platform_default();
        match VaultManager::open_with_keychain(vault_dir.clone(), cache_dir.clone(), None, &kc) {
            Ok(m) => m,
            Err(_) => {
                // If Keychain unlock fails, check env var or prompt
                let zero_pass = if let Ok(env_pass) = std::env::var("TARFS_PASSPHRASE") {
                    Zeroizing::new(env_pass)
                } else {
                    prompt_passphrase("Enter TarFS vault passphrase: ")?
                };
                VaultManager::open_with_passphrase(vault_dir, cache_dir, &zero_pass)?
            }
        }
    };

    if let Some(provider) = provider_opt {
        mgr.set_remote_provider(provider);
    }
    if remote.stream_mode {
        mgr.validate_stream_mode()?;
        mgr.set_stream_mode(true);
        println!("Note: zero-local-tar stream-mode enabled. Persistent offline tar ranges are unavailable in this mode.");
    }
    Ok(mgr)
}

pub fn handle_init(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    save_to_keychain: bool,
    remote_dir: Option<PathBuf>,
    stream_buffer_mb: usize,
    stream_mode: bool,
) -> Result<()> {
    let remote = CliRemoteOptions {
        remote_dir,
        cloud_cfg: None,
        cloud_secret: None,
        stream_buffer_mb,
        stream_mode,
    };
    handle_init_with_remote(vault_dir, cache_dir, passphrase, save_to_keychain, &remote)
}

pub fn handle_init_with_remote(
    vault_dir: PathBuf,
    cache_dir: PathBuf,
    passphrase: Option<String>,
    save_to_keychain: bool,
    remote: &CliRemoteOptions,
) -> Result<()> {
    let pass = match passphrase {
        Some(p) => Zeroizing::new(p),
        None => {
            if let Ok(env_p) = std::env::var("TARFS_PASSPHRASE") {
                Zeroizing::new(env_p)
            } else {
                prompt_passphrase("Enter new TarFS vault passphrase: ")?
            }
        }
    };

    let sys_kc = SystemKeychain::platform_default();
    let kc_opt = if save_to_keychain {
        Some((
            "apple-passwords",
            "apple_passwords",
            &sys_kc as &dyn KeychainProvider,
        ))
    } else {
        None
    };

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, &pass, kc_opt)?;

    if let Some(provider) = resolve_remote_provider(remote)? {
        mgr.set_remote_provider(provider.clone());
        tarfs_cloud::sync_vault_header_to_provider(&mgr.vault_dir, provider.as_ref())?;
        let _ = mgr.sync_view_head_to_provider("main", provider.as_ref());
    }
    if remote.stream_mode {
        mgr.validate_stream_mode()?;
        mgr.set_stream_mode(true);
        println!("Note: zero-local-tar stream-mode enabled. Persistent offline tar ranges are unavailable in this mode.");
    }
    println!(
        "Initialized TarFS vault {} with default view 'main'",
        mgr.header.vault_id
    );
    Ok(())
}
