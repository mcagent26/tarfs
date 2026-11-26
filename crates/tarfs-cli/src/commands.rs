//! Command-line argument definitions (`Cli`, `Commands`) for `tarfs`.

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "tarfs",
    about = "TarFS CLI — Encrypted Incremental Tar UnionFS with Multi-Mount Cloning & 3-Way Merge"
)]
pub struct Cli {
    /// REST Daemon URL (used by `daemon-*` and `--detach` commands)
    #[arg(long, default_value = "https://127.0.0.1:7860")]
    pub daemon_url: String,

    /// Optional PEM certificate path for trusting `tarfsd` self-signed loopback HTTPS
    #[arg(long, global = true)]
    pub tls_cert: Option<PathBuf>,

    /// Optional path to remote storage directory (e.g. Google Drive, OneDrive, or remote vault folder)
    #[arg(long, global = true)]
    pub remote_dir: Option<PathBuf>,

    /// Transfer buffer size in MiB for remote streaming snapshot uploads (sized for WAN latency BDP; default: 2 MiB)
    #[arg(long, global = true, default_value = "2")]
    pub stream_buffer_mb: usize,

    /// Enable zero-local-tar stream mode: caches only metadata locally with zero .tar files on local disk
    #[arg(long, global = true, default_value_t = false)]
    pub stream_mode: bool,

    /// Native cloud storage provider: gdrive, onedrive, s3, or local_sync
    #[arg(long, global = true, value_enum)]
    pub cloud_provider: Option<CliCloudProvider>,

    /// Top-level cloud namespace folder/prefix (defaults to "TarFS")
    #[arg(long, global = true)]
    pub cloud_namespace: Option<String>,

    /// Vault name inside the cloud namespace (<namespace>/<vault_name>/)
    #[arg(long, global = true)]
    pub cloud_vault: Option<String>,

    /// OS Keychain account label (under com.tarfs.cloud) for OAuth token or S3 secret key
    #[arg(long, global = true)]
    pub cloud_keychain_account: Option<String>,

    /// Read cloud OAuth token or S3 secret key from stdin (never pass secrets in argv)
    #[arg(long, global = true, default_value_t = false)]
    pub cloud_secret_stdin: bool,

    /// S3 bucket name (for --cloud-provider s3)
    #[arg(long, global = true)]
    pub s3_bucket: Option<String>,

    /// S3 region (for --cloud-provider s3, defaults to us-east-1)
    #[arg(long, global = true)]
    pub s3_region: Option<String>,

    /// Optional S3-compatible endpoint URL (Cloudflare R2, MinIO, etc.)
    #[arg(long, global = true)]
    pub s3_endpoint: Option<String>,

    /// S3 Access Key ID (for --cloud-provider s3)
    #[arg(long, global = true)]
    pub s3_access_key: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CliCloudProvider {
    LocalSync,
    Gdrive,
    Onedrive,
    S3,
}

impl Cli {
    pub fn cloud_config(&self) -> Option<tarfs_cloud::CloudProviderConfig> {
        let kind = self.cloud_provider.map(|p| match p {
            CliCloudProvider::LocalSync => tarfs_cloud::CloudProviderKind::LocalSync,
            CliCloudProvider::Gdrive => tarfs_cloud::CloudProviderKind::Gdrive,
            CliCloudProvider::Onedrive => tarfs_cloud::CloudProviderKind::Onedrive,
            CliCloudProvider::S3 => tarfs_cloud::CloudProviderKind::S3,
        })?;
        Some(tarfs_cloud::CloudProviderConfig {
            provider: Some(kind),
            namespace: self.cloud_namespace.clone(),
            vault_name: self.cloud_vault.clone(),
            local_sync_folder: self.remote_dir.as_ref().map(|p| p.to_string_lossy().to_string()),
            keychain_account: self.cloud_keychain_account.clone(),
            client_id: None,
            token_url: None,
            s3_bucket: self.s3_bucket.clone(),
            s3_region: self.s3_region.clone(),
            s3_endpoint: self.s3_endpoint.clone(),
            s3_access_key: self.s3_access_key.clone(),
            stream_buffer_mb: Some(self.stream_buffer_mb),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountBackend {
    /// Standard materialized local directory projection (default; works on all macOS and Linux versions)
    #[default]
    Projection,
    /// Apple FileProvider on-demand virtual cloud drive (macOS 12+ Locations sidebar; zero SIP changes)
    Fileprovider,
    /// macOS FSKit virtual volume mount (/Volumes; macOS 15.4+ ExtensionKit; enabled in System Settings)
    Fskit,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize a new encrypted TarFS vault in a cloud-synced directory
    Init {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        /// Explicit passphrase. Note: command arguments may be recorded in shell history and process lists.
        #[arg(long)]
        passphrase: Option<String>,
        /// Also store the vault unlock key in Apple Passwords / OS Keychain
        #[arg(long)]
        save_to_keychain: bool,
    },
    /// Manage OS Keychain enrollment and key slots
    Keychain {
        #[command(subcommand)]
        action: KeychainSubcommand,
    },
    /// List all mount views / branches and their current head `.tar` layer
    Views {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Clone an existing mount view (`source_view` -> `new_view`) in O(1) zero-copy time
    Clone {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        source_view: String,
        #[arg(long)]
        new_view: String,
    },
    /// Mount / project a view onto a local directory
    Mount {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
        #[arg(long)]
        mount_point: Option<PathBuf>,
        /// Mount in read-only mode (does not require or register a writable remote lease)
        #[arg(long)]
        read_only: bool,
        /// Detach and let the background daemon (`tarfsd`) own and manage the mount
        #[arg(long)]
        detach: bool,
        /// Mounting backend: projection (default), fileprovider, or fskit
        #[arg(long, value_enum, default_value = "projection")]
        mount_backend: MountBackend,
        /// List active remote mount leases for this view instead of mounting
        #[arg(long)]
        list: bool,
        /// Prune expired/stale mount leases for this view instead of mounting
        #[arg(long)]
        prune: bool,
    },
    /// Unmount a previously mounted view and release its remote lease
    Unmount {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
        #[arg(long)]
        mount_point: Option<PathBuf>,
    },
    /// Sync changes from local directory projection (`mount_point`) back into CoW cache
    Sync {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
        #[arg(long)]
        mount_point: PathBuf,
    },
    /// Display view status, head layer ID, unmerged sibling tips, dirty files, and conflict counts
    Status {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
    },
    /// Commit dirty CoW changes of a view into a new incremental encrypted `.tar` layer
    Snapshot {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
        #[arg(short, long, default_value = "CLI snapshot")]
        message: String,
        #[arg(long)]
        force: bool,
    },
    /// Run a verified backup (auto-snapshot, verify DAG `.tar` layers, and export checkpoint)
    Backup {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Inspect or restore a verified TarFS backup directory into a target vault directory
    Restore {
        #[arg(long)]
        backup_dir: PathBuf,
        #[arg(long)]
        target_vault_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        use_keychain: bool,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        publish_to_remote: bool,
    },
    /// Perform a 3-way DAG merge from `source_view`, `--head`, or `--all-siblings` into `target_view`
    Merge {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        target_view: String,
        #[arg(long)]
        source_view: Option<String>,
        /// Merge directly from a specific head ID (such as a sibling tip discovered on remote)
        #[arg(long)]
        head: Option<String>,
        /// Automatically merge all discovered remote sibling tips for target view
        #[arg(long)]
        all_siblings: bool,
        /// Conflict resolution strategy: manual, local, cloud (incoming), newer, both
        #[arg(long, default_value = "manual")]
        conflict_strategy: String,
    },
    /// List active merge conflicts in `.tarfs/merge/`
    Conflicts {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
    },
    /// Resolve a file conflict in `.tarfs/merge/` (`local`, `incoming`, or `both`)
    Resolve {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
        #[arg(long)]
        path: String,
        #[arg(long, default_value = "incoming")]
        keep: String,
    },
    /// Compact `.tar` layers of a view without decrypting or re-encrypting unchanged files
    Compact {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value = "main")]
        view: String,
    },
    /// Clean up unreferenced, provider-durable cached layers
    CacheClean {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Query status from a running `tarfsd` REST daemon
    DaemonStatus,
}

#[derive(Subcommand, Debug)]
pub enum KeychainSubcommand {
    /// Enroll device-local OS Keychain slot for passwordless auto-unlock
    Enroll {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// List enrolled key slots in vault header
    List {
        #[arg(long)]
        vault_dir: PathBuf,
        #[arg(long)]
        cache_dir: PathBuf,
        #[arg(long)]
        passphrase: Option<String>,
    },
}
