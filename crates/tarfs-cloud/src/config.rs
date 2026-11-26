//! Shared cloud provider configuration, secret loading (Keychain/stdin),
//! provider instantiation, connection testing, and remote vault discovery.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tarfs_crypto::keychain::{KeychainProvider, SystemKeychain};
use tarfs_tar::fsutil::{atomic_write, create_dir_all_private};
use tarfs_vfs::{FilesystemRemoteStorageProvider, RemoteStorageProvider};
use zeroize::Zeroizing;

use crate::async_bridge::AsyncBridge;
use crate::auth::{OAuthTokenManager, S3Credentials};
use crate::google_drive::{GoogleDriveProvider, DEFAULT_GDRIVE_NAMESPACE};
use crate::onedrive::OneDriveProvider;
use crate::s3::S3StorageProvider;
use crate::transport::{CloudTransport, HttpTransport};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudProviderKind {
    #[serde(alias = "local_sync", alias = "sync_folder")]
    LocalSync,
    #[serde(alias = "google_drive")]
    Gdrive,
    #[serde(alias = "one_drive")]
    Onedrive,
    S3,
}

impl CloudProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CloudProviderKind::LocalSync => "local_sync",
            CloudProviderKind::Gdrive => "gdrive",
            CloudProviderKind::Onedrive => "onedrive",
            CloudProviderKind::S3 => "s3",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudProviderConfig {
    pub provider: Option<CloudProviderKind>,
    pub namespace: Option<String>,
    pub vault_name: Option<String>,
    pub local_sync_folder: Option<String>,
    /// Keychain account label (under `com.tarfs.cloud` / `tarfs-cloud`) for OAuth token or S3 secret key.
    pub keychain_account: Option<String>,
    /// OAuth 2.0 client ID (when refreshing tokens via `OAuthTokenManager`).
    pub client_id: Option<String>,
    /// Optional OAuth token endpoint override.
    pub token_url: Option<String>,
    /// S3 bucket name.
    pub s3_bucket: Option<String>,
    /// S3 region (defaults to `us-east-1` if omitted).
    pub s3_region: Option<String>,
    /// Optional S3-compatible endpoint (e.g. Cloudflare R2, MinIO).
    pub s3_endpoint: Option<String>,
    /// S3 Access Key ID.
    pub s3_access_key: Option<String>,
    /// Stream buffer size in MiB.
    pub stream_buffer_mb: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudConnectionStatus {
    pub ok: bool,
    pub provider: String,
    pub account: Option<String>,
    pub quota: Option<String>,
    pub latency_ms: u64,
    pub detail: Option<String>,
}

fn load_secret_from_keychain(account: &str) -> Option<Zeroizing<String>> {
    let kc = SystemKeychain::platform_default();
    for service in ["com.tarfs.cloud", "tarfs-cloud"] {
        if let Ok(bytes) = kc.load_secret(service, account) {
            if let Ok(s) = String::from_utf8(bytes) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(Zeroizing::new(trimmed.to_string()));
                }
            }
        }
    }
    None
}

pub(crate) fn resolve_oauth_manager(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    client_secret_override: Option<&str>,
    default_token_url: &str,
    env_var: &str,
) -> Result<OAuthTokenManager> {
    let token_val = if let Some(s) = secret_override.filter(|s| !s.trim().is_empty()) {
        Zeroizing::new(s.trim().to_string())
    } else if let Some(ref acct) = cfg.keychain_account {
        load_secret_from_keychain(acct).ok_or_else(|| {
            anyhow!("No OAuth token found in OS Keychain for account '{acct}'")
        })?
    } else if let Ok(env_tok) = std::env::var(env_var) {
        if env_tok.trim().is_empty() {
            return Err(anyhow!("OAuth token environment variable '{env_var}' is empty"));
        }
        Zeroizing::new(env_tok.trim().to_string())
    } else {
        return Err(anyhow!(
            "OAuth credentials missing: configure OS Keychain account or provide token via secure input"
        ));
    };

    if token_val.starts_with("ya29.") {
        return Ok(OAuthTokenManager::with_static_token(&token_val));
    }

    let has_explicit_override = secret_override.is_some_and(|s| !s.trim().is_empty());
    let client_secret_env = if env_var.contains("GDRIVE") {
        "TARFS_GDRIVE_CLIENT_SECRET"
    } else {
        "TARFS_ONEDRIVE_CLIENT_SECRET"
    };
    let client_secret = client_secret_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()))
        .or_else(|| {
            std::env::var(client_secret_env)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new)
        })
        .unwrap_or_else(|| Zeroizing::new(String::new()));

    if let Some(ref cid) = cfg.client_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let token_url = cfg.token_url.as_deref().unwrap_or(default_token_url);
        let mut mgr = OAuthTokenManager::new(
            token_url,
            cid.trim(),
            &client_secret,
            &token_val,
            AsyncBridge::default(),
        );
        if !has_explicit_override {
            if let Some(ref acct) = cfg.keychain_account {
                let kc = SystemKeychain::platform_default();
                mgr = mgr.with_keychain(acct, &kc)?;
            }
        }
        Ok(mgr)
    } else {
        Ok(OAuthTokenManager::with_static_token(&token_val))
    }
}

fn resolve_s3_credentials(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
) -> Result<S3Credentials> {
    let access_key = cfg
        .s3_access_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("S3 access_key is required"))?;
    let region = cfg
        .s3_region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("us-east-1");

    let secret_key = if let Some(s) = secret_override.filter(|s| !s.trim().is_empty()) {
        Zeroizing::new(s.trim().to_string())
    } else if let Some(ref acct) = cfg.keychain_account {
        load_secret_from_keychain(acct).ok_or_else(|| {
            anyhow!("No S3 secret key found in OS Keychain for account '{acct}'")
        })?
    } else if let Ok(env_sk) = std::env::var("TARFS_S3_SECRET_KEY") {
        if env_sk.trim().is_empty() {
            return Err(anyhow!("TARFS_S3_SECRET_KEY is empty"));
        }
        Zeroizing::new(env_sk.trim().to_string())
    } else {
        return Err(anyhow!(
            "S3 secret key missing: store in OS Keychain or provide via stdin/HTTPS"
        ));
    };

    Ok(S3Credentials::new(
        access_key,
        &secret_key,
        region,
        cfg.s3_endpoint.clone(),
    ))
}

/// Build a `RemoteStorageProvider` from `CloudProviderConfig` and optional in-memory secret.
pub fn build_remote_provider(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<Arc<dyn RemoteStorageProvider>> {
    build_remote_provider_with_client_secret(cfg, secret_override, None, transport)
}

/// Resolve an `OAuthTokenManager` for `Gdrive` or `Onedrive` from `CloudProviderConfig` and optional secrets.
pub fn resolve_oauth_manager_for_config(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    client_secret_override: Option<&str>,
) -> Result<OAuthTokenManager> {
    let kind = cfg
        .provider
        .ok_or_else(|| anyhow!("Cloud provider kind is not configured"))?;
    match kind {
        CloudProviderKind::Gdrive => resolve_oauth_manager(
            cfg,
            secret_override,
            client_secret_override,
            "https://oauth2.googleapis.com/token",
            "TARFS_GDRIVE_ACCESS_TOKEN",
        ),
        CloudProviderKind::Onedrive => resolve_oauth_manager(
            cfg,
            secret_override,
            client_secret_override,
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "TARFS_ONEDRIVE_ACCESS_TOKEN",
        ),
        _ => Err(anyhow!(
            "OAuthTokenManager is only applicable to gdrive or onedrive providers"
        )),
    }
}

/// Build a `RemoteStorageProvider` from `CloudProviderConfig`, optional token/secret, and optional OAuth client secret.
pub fn build_remote_provider_with_client_secret(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    client_secret_override: Option<&str>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<Arc<dyn RemoteStorageProvider>> {
    build_remote_provider_with_auth(
        cfg,
        secret_override,
        client_secret_override,
        None,
        transport,
    )
}

/// Build a `RemoteStorageProvider`, optionally reusing a shared `OAuthTokenManager` across vaults.
pub fn build_remote_provider_with_auth(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    client_secret_override: Option<&str>,
    shared_auth: Option<&OAuthTokenManager>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<Arc<dyn RemoteStorageProvider>> {
    let kind = cfg
        .provider
        .ok_or_else(|| anyhow!("Cloud provider kind is not configured"))?;
    let transport = transport.unwrap_or_else(|| Arc::new(HttpTransport::new()));
    let buffer_bytes = cfg
        .stream_buffer_mb
        .unwrap_or(2)
        .saturating_mul(1024 * 1024);

    match kind {
        CloudProviderKind::LocalSync => {
            let folder = cfg
                .local_sync_folder
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("local_sync_folder is required for local_sync provider"))?;
            let provider = FilesystemRemoteStorageProvider::new(PathBuf::from(folder))
                .with_buffer_size(buffer_bytes);
            Ok(Arc::new(provider))
        }
        CloudProviderKind::Gdrive => {
            let auth = match shared_auth {
                Some(a) => a.clone(),
                None => resolve_oauth_manager(
                    cfg,
                    secret_override,
                    client_secret_override,
                    "https://oauth2.googleapis.com/token",
                    "TARFS_GDRIVE_ACCESS_TOKEN",
                )?,
            };
            let vault_name = cfg
                .vault_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let provider = GoogleDriveProvider::for_vault_with_transport(
                auth,
                cfg.namespace.as_deref(),
                vault_name,
                transport,
            )?
            .with_buffer_size(buffer_bytes);
            Ok(Arc::new(provider))
        }
        CloudProviderKind::Onedrive => {
            let auth = match shared_auth {
                Some(a) => a.clone(),
                None => resolve_oauth_manager(
                    cfg,
                    secret_override,
                    client_secret_override,
                    "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                    "TARFS_ONEDRIVE_ACCESS_TOKEN",
                )?,
            };
            let vault_name = cfg
                .vault_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let provider = OneDriveProvider::for_vault_with_transport(
                auth,
                cfg.namespace.as_deref(),
                vault_name,
                transport,
            )
            .with_buffer_size(buffer_bytes);
            Ok(Arc::new(provider))
        }
        CloudProviderKind::S3 => {
            let bucket = cfg
                .s3_bucket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("s3_bucket is required for s3 provider"))?;
            let creds = resolve_s3_credentials(cfg, secret_override)?;
            let vault_name = cfg
                .vault_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            let provider = S3StorageProvider::for_vault_with_transport(
                creds,
                bucket,
                cfg.namespace.as_deref(),
                vault_name,
                transport,
            )
            .with_buffer_size(buffer_bytes);
            Ok(Arc::new(provider))
        }
    }
}

/// Test connectivity and credentials for the configured cloud provider.
pub fn test_cloud_connection(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<CloudConnectionStatus> {
    test_cloud_connection_with_client_secret(cfg, secret_override, None, transport)
}

/// Test connectivity and credentials for the configured cloud provider with an optional OAuth client secret.
pub fn test_cloud_connection_with_client_secret(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    client_secret_override: Option<&str>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<CloudConnectionStatus> {
    let kind = cfg
        .provider
        .ok_or_else(|| anyhow!("Cloud provider kind is not configured"))?;
    let transport = transport.unwrap_or_else(|| Arc::new(HttpTransport::new()));
    let started = Instant::now();

    match kind {
        CloudProviderKind::LocalSync => {
            let folder = cfg
                .local_sync_folder
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("local_sync_folder is required"))?;
            let path = PathBuf::from(folder);
            if !path.is_dir() {
                return Err(anyhow!("Sync folder '{}' does not exist or is not a directory", folder));
            }
            let latency_ms = started.elapsed().as_millis() as u64;
            Ok(CloudConnectionStatus {
                ok: true,
                provider: kind.as_str().to_string(),
                account: Some(folder.to_string()),
                quota: None,
                latency_ms,
                detail: Some("Local sync folder accessible".to_string()),
            })
        }
        CloudProviderKind::Gdrive => {
            let auth = resolve_oauth_manager(
                cfg,
                secret_override,
                client_secret_override,
                "https://oauth2.googleapis.com/token",
                "TARFS_GDRIVE_ACCESS_TOKEN",
            )?;
            let provider = GoogleDriveProvider::with_transport(auth, "root", transport);
            let (account, quota) = provider.test_connection()?;
            let latency_ms = started.elapsed().as_millis() as u64;
            Ok(CloudConnectionStatus {
                ok: true,
                provider: kind.as_str().to_string(),
                account,
                quota,
                latency_ms,
                detail: Some("Google Drive API v3 authenticated".to_string()),
            })
        }
        CloudProviderKind::Onedrive => {
            let auth = resolve_oauth_manager(
                cfg,
                secret_override,
                client_secret_override,
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                "TARFS_ONEDRIVE_ACCESS_TOKEN",
            )?;
            let provider = OneDriveProvider::with_transport(auth, "", transport);
            let (account, drive_type) = provider.test_connection()?;
            let latency_ms = started.elapsed().as_millis() as u64;
            Ok(CloudConnectionStatus {
                ok: true,
                provider: kind.as_str().to_string(),
                account,
                quota: drive_type,
                latency_ms,
                detail: Some("Microsoft OneDrive Graph API authenticated".to_string()),
            })
        }
        CloudProviderKind::S3 => {
            let bucket = cfg
                .s3_bucket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("s3_bucket is required for s3 provider"))?;
            let creds = resolve_s3_credentials(cfg, secret_override)?;
            let ns = cfg
                .namespace
                .as_deref()
                .unwrap_or(DEFAULT_GDRIVE_NAMESPACE);
            let provider = S3StorageProvider::with_transport(creds, bucket, ns, transport);
            provider.test_connection()?;
            let latency_ms = started.elapsed().as_millis() as u64;
            Ok(CloudConnectionStatus {
                ok: true,
                provider: kind.as_str().to_string(),
                account: Some(format!("s3://{bucket}")),
                quota: None,
                latency_ms,
                detail: Some("S3 bucket accessible".to_string()),
            })
        }
    }
}

/// Discover remote vaults (`<namespace>/*/tarfs.vault`) on the configured cloud provider.
pub fn discover_cloud_vaults(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<Vec<String>> {
    discover_cloud_vaults_with_client_secret(cfg, secret_override, None, transport)
}

/// Discover remote vaults (`<namespace>/*/tarfs.vault`) with an optional OAuth client secret.
pub fn discover_cloud_vaults_with_client_secret(
    cfg: &CloudProviderConfig,
    secret_override: Option<&str>,
    client_secret_override: Option<&str>,
    transport: Option<Arc<dyn CloudTransport>>,
) -> Result<Vec<String>> {
    let kind = cfg
        .provider
        .ok_or_else(|| anyhow!("Cloud provider kind is not configured"))?;
    let transport = transport.unwrap_or_else(|| Arc::new(HttpTransport::new()));

    match kind {
        CloudProviderKind::LocalSync => {
            let folder = cfg
                .local_sync_folder
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("local_sync_folder is required"))?;
            let root = PathBuf::from(folder);
            let mut vaults = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() && path.join("tarfs.vault").is_file() {
                        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                            vaults.push(name.to_string());
                        }
                    }
                }
            }
            vaults.sort();
            Ok(vaults)
        }
        CloudProviderKind::Gdrive => {
            let auth = resolve_oauth_manager(
                cfg,
                secret_override,
                client_secret_override,
                "https://oauth2.googleapis.com/token",
                "TARFS_GDRIVE_ACCESS_TOKEN",
            )?;
            GoogleDriveProvider::discover_vaults_with_transport(
                auth,
                cfg.namespace.as_deref(),
                None,
                transport,
            )
            .map_err(Into::into)
        }
        CloudProviderKind::Onedrive => {
            let auth = resolve_oauth_manager(
                cfg,
                secret_override,
                client_secret_override,
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                "TARFS_ONEDRIVE_ACCESS_TOKEN",
            )?;
            OneDriveProvider::discover_vaults_with_transport(
                auth,
                cfg.namespace.as_deref(),
                None,
                transport,
            )
            .map_err(Into::into)
        }
        CloudProviderKind::S3 => {
            let bucket = cfg
                .s3_bucket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("s3_bucket is required for s3 provider"))?;
            let creds = resolve_s3_credentials(cfg, secret_override)?;
            S3StorageProvider::discover_vaults_with_transport(
                creds,
                bucket,
                cfg.namespace.as_deref(),
                transport,
            )
            .map_err(Into::into)
        }
    }
}

/// Read `<vault_dir>/tarfs.vault` and upload it to the remote provider (`<namespace>/<vault_name>/tarfs.vault`).
pub fn sync_vault_header_to_provider(
    vault_dir: &Path,
    provider: &dyn RemoteStorageProvider,
) -> Result<()> {
    let header_path = vault_dir.join("tarfs.vault");
    let bytes = std::fs::read(&header_path)?;
    provider.upload_vault_header(&bytes)
}

/// If `<vault_dir>/tarfs.vault` does not exist locally, download it from the remote provider
/// and write it atomically with `0o600` permissions. Returns `Ok(true)` if downloaded.
pub fn bootstrap_vault_header_from_provider(
    vault_dir: &Path,
    provider: &dyn RemoteStorageProvider,
) -> Result<bool> {
    let header_path = vault_dir.join("tarfs.vault");
    if header_path.exists() {
        return Ok(false);
    }
    if let Some(bytes) = provider.download_vault_header()? {
        create_dir_all_private(vault_dir)?;
        atomic_write(&header_path, &bytes)?;
        return Ok(true);
    }
    Ok(false)
}
