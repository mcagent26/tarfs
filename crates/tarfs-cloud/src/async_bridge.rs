//! Bridge for executing async network requests from synchronous filesystem & provider methods.

use std::future::Future;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use tokio::runtime::{Builder, Handle};
use tokio::sync::Notify;

use crate::error::CloudError;

struct BridgeInner {
    shutdown: Arc<Notify>,
    thread_handle: Option<JoinHandle<()>>,
}

impl Drop for BridgeInner {
    fn drop(&mut self) {
        self.shutdown.notify_one();
        if let Some(handle) = self.thread_handle.take() {
            if std::thread::current().id() != handle.thread().id() {
                let _ = handle.join();
            }
        }
    }
}

/// Synchronous bridge to a dedicated Tokio runtime background thread.
#[derive(Clone)]
pub struct AsyncBridge {
    handle: Handle,
    _inner: Arc<BridgeInner>,
}

static SHARED_BRIDGE: OnceLock<Result<AsyncBridge, String>> = OnceLock::new();

impl AsyncBridge {
    /// Returns a clone of the process-wide shared `AsyncBridge` so callers do not
    /// spawn a new OS thread and Tokio runtime per request.
    pub fn shared() -> Result<Self, CloudError> {
        let res = SHARED_BRIDGE.get_or_init(|| Self::new().map_err(|e| e.to_string()));
        match res {
            Ok(bridge) => Ok(bridge.clone()),
            Err(msg) => Err(CloudError::Unavailable(msg.clone())),
        }
    }

    pub fn new() -> Result<Self, CloudError> {
        let (tx, rx) = sync_channel::<Result<Handle, String>>(1);
        let shutdown = Arc::new(Notify::new());
        let shutdown_worker = Arc::clone(&shutdown);
        let thread_handle = std::thread::Builder::new()
            .name("tarfs-cloud-worker".to_string())
            .spawn(move || {
                let rt = match Builder::new_current_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let msg = format!("Failed to initialize tokio runtime for cloud worker: {e}");
                        eprintln!("{msg}");
                        let _ = tx.send(Err(msg));
                        return;
                    }
                };
                let _ = tx.send(Ok(rt.handle().clone()));
                rt.block_on(async move {
                    shutdown_worker.notified().await;
                });
            })
            .map_err(|e| CloudError::Unavailable(format!("Failed to spawn cloud worker thread: {e}")))?;

        let handle = rx
            .recv()
            .map_err(|e| CloudError::Unavailable(format!("Failed to receive cloud runtime handle: {e}")))?
            .map_err(CloudError::Unavailable)?;

        Ok(Self {
            handle,
            _inner: Arc::new(BridgeInner {
                shutdown,
                thread_handle: Some(thread_handle),
            }),
        })
    }

    /// Access the underlying Tokio runtime handle for spawning streaming background tasks.
    pub fn handle(&self) -> &tokio::runtime::Handle {
        &self.handle
    }

    /// Execute a future to completion on the dedicated runtime thread, blocking the current thread.
    pub fn block_on<F, T>(&self, fut: F) -> Result<T, CloudError>
    where
        F: Future<Output = Result<T, CloudError>> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = sync_channel::<Result<T, CloudError>>(1);
        self.handle.spawn(async move {
            let res = fut.await;
            let _ = tx.send(res);
        });
        match rx.recv() {
            Ok(res) => res,
            Err(e) => Err(CloudError::Unavailable(format!(
                "Cloud worker runtime terminated unexpectedly: {e}"
            ))),
        }
    }
}

impl Default for AsyncBridge {
    fn default() -> Self {
        Self::shared().expect("Failed to create default AsyncBridge")
    }
}
