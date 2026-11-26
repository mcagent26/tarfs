//! Error types for cloud storage providers.

use tarfs_vfs::RemoteStorageError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CloudError {
    #[error("Cloud remote is offline or unreachable: {0}")]
    Unavailable(String),

    #[error("Authentication or authorization failure: {0}")]
    Auth(String),

    #[error("Resource not found: {0}")]
    NotFound(String),

    #[error("Rate limited (HTTP 429) by remote provider: {0}")]
    RateLimited(String),

    #[error("Remote cloud storage error: {0}")]
    Storage(String),

    #[error("Payload integrity or checksum mismatch: {0}")]
    Integrity(String),

    #[error("Invalid parameter: {0}")]
    InvalidInput(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("Transfer cancelled: {0}")]
    Cancelled(String),
}

impl Clone for CloudError {
    fn clone(&self) -> Self {
        match self {
            Self::Unavailable(s) => Self::Unavailable(s.clone()),
            Self::Auth(s) => Self::Auth(s.clone()),
            Self::NotFound(s) => Self::NotFound(s.clone()),
            Self::RateLimited(s) => Self::RateLimited(s.clone()),
            Self::Storage(s) => Self::Storage(s.clone()),
            Self::Integrity(s) => Self::Integrity(s.clone()),
            Self::InvalidInput(s) => Self::InvalidInput(s.clone()),
            Self::Io(e) => Self::Io(std::io::Error::new(e.kind(), e.to_string())),
            Self::Json(e) => Self::Storage(format!("JSON error: {e}")),
            Self::Http(s) => Self::Http(s.clone()),
            Self::Cancelled(s) => Self::Cancelled(s.clone()),
        }
    }
}

impl From<CloudError> for RemoteStorageError {
    fn from(err: CloudError) -> Self {
        match err {
            CloudError::Unavailable(msg) => RemoteStorageError::Unavailable(msg),
            CloudError::RateLimited(msg) => RemoteStorageError::Unavailable(format!("rate limited: {msg}")),
            CloudError::Io(e) => RemoteStorageError::Storage(e),
            CloudError::Integrity(msg) => RemoteStorageError::Integrity(msg),
            CloudError::Storage(msg) => {
                RemoteStorageError::Storage(std::io::Error::new(std::io::ErrorKind::Other, msg))
            }
            CloudError::Cancelled(msg) => RemoteStorageError::Cancelled(msg),
            other => RemoteStorageError::Other(other.to_string()),
        }
    }
}

impl CloudError {
    /// Convert this `CloudError` directly into a typed `RemoteStorageError` boxed in `anyhow::Error`.
    pub fn into_remote_err(self) -> anyhow::Error {
        anyhow::Error::from(RemoteStorageError::from(self))
    }
}

/// Helper extension trait to map results with `CloudError` or `Into<RemoteStorageError>` into typed `RemoteStorageError`.
pub trait ResultExt<T> {
    fn map_remote_err(self) -> anyhow::Result<T>;
}

impl<T, E> ResultExt<T> for Result<T, E>
where
    E: Into<RemoteStorageError>,
{
    fn map_remote_err(self) -> anyhow::Result<T> {
        self.map_err(|e| anyhow::Error::from(e.into()))
    }
}

/// Execute a provider closure and wrap any returned error so that any `CloudError`
/// in the error chain is converted to a typed `RemoteStorageError`.
pub fn wrap_remote_err<T>(f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    f().map_err(|err| {
        if let Some(ce) = err.downcast_ref::<CloudError>() {
            return anyhow::Error::from(RemoteStorageError::from(ce.clone()));
        }
        for cause in err.chain() {
            if let Some(ce) = cause.downcast_ref::<CloudError>() {
                return anyhow::Error::from(RemoteStorageError::from(ce.clone()));
            }
        }
        err
    })
}

impl From<tarfs_tar::SlabError> for CloudError {
    fn from(err: tarfs_tar::SlabError) -> Self {
        match err {
            tarfs_tar::SlabError::Cancelled(msg) => Self::Cancelled(msg),
            tarfs_tar::SlabError::ExceedsBudget {
                requested,
                max_bytes,
            } => Self::InvalidInput(format!(
                "Requested transfer buffer ({requested} bytes) exceeds aggregate budget ({max_bytes} bytes)"
            )),
        }
    }
}
