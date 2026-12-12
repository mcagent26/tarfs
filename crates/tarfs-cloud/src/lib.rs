//! `tarfs-cloud`: Native cloud drive storage providers and desktop cloud-sync durability verification for TarFS.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod async_bridge;
pub mod auth;
pub mod config;
pub mod error;
pub mod google_drive;
pub mod onedrive;
pub mod s3;
pub mod sync_verifier;
pub mod transport;

#[cfg(test)]
mod tests;

pub use async_bridge::AsyncBridge;
pub use auth::{OAuthTokenManager, S3Credentials};
pub use config::{
    bootstrap_vault_header_from_provider, build_remote_provider, build_remote_provider_with_auth,
    build_remote_provider_with_client_secret, discover_cloud_vaults,
    discover_cloud_vaults_with_client_secret, resolve_oauth_manager_for_config,
    sync_vault_header_to_provider, test_cloud_connection, test_cloud_connection_with_client_secret,
    CloudConnectionStatus, CloudProviderConfig, CloudProviderKind,
};
pub use error::CloudError;
pub use google_drive::{GoogleDriveProvider, GoogleDriveStagedWriter, DEFAULT_GDRIVE_NAMESPACE};
pub use onedrive::{OneDriveProvider, OneDriveStagedWriter};
pub use s3::{S3StorageProvider, S3StagedWriter};
pub use sync_verifier::{is_file_xattr_synced, DesktopSyncVerifier, OsSyncAttributeReader, SyncAttributeReader};
pub use transport::{
    shared_cloud_transfer_budget, BufferReservation, CloudTransport, HttpTransport, MockTransport,
    RequestBody, SlabLease, TransferBufferBudget, TransferPoolGuard, TransferProgress,
    TransportRequest, TransportResponse, DEFAULT_TRANSFER_BUFFER_BUDGET_BYTES,
};
