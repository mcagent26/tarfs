//! Shared `DaemonState` and request/response DTOs for `tarfsd`.

use tarfs_crypto::sync::MutexExt;
use anyhow::{anyhow, Result};
use axum::{http::StatusCode, response::Json};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tarfs_cloud::{CloudProviderConfig, CloudTransport};
use tarfs_mount::LocalMountHandle;
use tarfs_vfs::{ConflictResolution, VaultManager};

use crate::store::DaemonStore;
use crate::tasks::TaskManager;

#[derive(Default)]
pub struct VaultLifecycle {
    locking: HashSet<String>,
    active_mounts: HashMap<String, usize>,
    cloud_reconfiguring: bool,
}

pub struct DaemonState {
    /// Multi-vault storage keyed by `vault_id`.
    pub vaults: Mutex<HashMap<String, Arc<VaultManager>>>,
    /// Tracks default/primary vault ID for single-vault workflows.
    pub default_vault: Mutex<Option<String>>,
    /// Active mounted projections keyed by view name (or `{vault_id}:{view}`).
    pub mounts: Mutex<HashMap<String, Arc<Mutex<LocalMountHandle>>>>,
    /// In-flight mount point reservations (canonicalized paths) preventing concurrent mount races ().
    pub reserved_mount_points: Mutex<HashSet<PathBuf>>,
    /// Per-vault mount/lock lifecycle gate preventing lock-vs-mount races.
    pub vault_lifecycle: Mutex<VaultLifecycle>,
    /// Serializes every Cloud Drive configuration write (destination changes and same-destination
    /// credential refreshes) so a write's same-destination decision can never become stale ().
    pub cloud_config_write: tokio::sync::Mutex<()>,
    /// Incremented on every published Cloud Drive config change; used to discard derived state
    /// (e.g. a lazily built OAuth manager) computed from a superseded config snapshot.
    pub cloud_config_gen: std::sync::atomic::AtomicU64,
    /// Active Cloud Drive configuration (Mode A local sync or Mode B direct cloud API).
    pub cloud_config: Mutex<Option<CloudProviderConfig>>,
    /// Optional in-memory secret override (never serialized or logged; cleared on drop/replace).
    pub cloud_secret: Mutex<Option<zeroize::Zeroizing<String>>>,
    /// Optional in-memory OAuth client secret override (never serialized or logged; cleared on drop/replace).
    pub cloud_client_secret: Mutex<Option<zeroize::Zeroizing<String>>>,
    /// Optional transport override (primarily for mock-transport testing).
    pub cloud_transport: Mutex<Option<Arc<dyn CloudTransport>>>,
    /// Shared OAuth token manager across all unlocked vaults and cloud routes (MACOS-BUG-11).
    pub oauth_manager: Mutex<Option<tarfs_cloud::OAuthTokenManager>>,
    /// Persistent SQLite state store (`<runtime_dir>/state.db`).
    pub store: Arc<DaemonStore>,
    /// In-memory async task manager and per-(vault, view) mutation gate.
    pub tasks: Arc<TaskManager>,
    /// Runtime directory for sockets, locks, and temporary files.
    pub runtime_dir: PathBuf,
    /// Whether plain HTTP is allowed to accept passphrases (testing only).
    pub allow_insecure_http: bool,
    /// Whether X-Forwarded-Proto headers are trusted from reverse proxies ().
    pub trust_forwarded_headers: bool,
    /// Bearer-token / Host / Origin enforcement for TCP and HTTPS requests. `None` disables it
    /// (in-process tests only; `tarfsd` always sets it via [`DaemonState::with_api_auth`]).
    pub api_auth: Option<Arc<crate::auth::ApiAuth>>,
}

impl Default for DaemonState {
    fn default() -> Self {
        Self {
            vaults: Mutex::new(HashMap::new()),
            default_vault: Mutex::new(None),
            mounts: Mutex::new(HashMap::new()),
            reserved_mount_points: Mutex::new(HashSet::new()),
            vault_lifecycle: Mutex::new(VaultLifecycle::default()),
            cloud_config_write: tokio::sync::Mutex::new(()),
            cloud_config_gen: std::sync::atomic::AtomicU64::new(0),
            cloud_config: Mutex::new(None),
            cloud_secret: Mutex::new(None),
            cloud_client_secret: Mutex::new(None),
            cloud_transport: Mutex::new(None),
            oauth_manager: Mutex::new(None),
            store: Arc::new(DaemonStore::in_memory().expect("Failed to initialize in-memory DaemonStore")),
            tasks: Arc::new(TaskManager::new()),
            runtime_dir: std::env::temp_dir().join("tarfsd_run"),
            allow_insecure_http: true,
            trust_forwarded_headers: false,
            api_auth: None,
        }
    }
}

impl DaemonState {
    pub fn new(runtime_dir: PathBuf, allow_insecure_http: bool) -> Self {
        let store = Arc::new(DaemonStore::open(&runtime_dir).expect("Failed to open daemon state.db"));
        Self {
            vaults: Mutex::new(HashMap::new()),
            default_vault: Mutex::new(None),
            mounts: Mutex::new(HashMap::new()),
            reserved_mount_points: Mutex::new(HashSet::new()),
            vault_lifecycle: Mutex::new(VaultLifecycle::default()),
            cloud_config_write: tokio::sync::Mutex::new(()),
            cloud_config_gen: std::sync::atomic::AtomicU64::new(0),
            cloud_config: Mutex::new(None),
            cloud_secret: Mutex::new(None),
            cloud_client_secret: Mutex::new(None),
            cloud_transport: Mutex::new(None),
            oauth_manager: Mutex::new(None),
            store,
            tasks: Arc::new(TaskManager::new()),
            runtime_dir,
            allow_insecure_http,
            trust_forwarded_headers: false,
            api_auth: None,
        }
    }

    pub fn new_with_forwarding(
        runtime_dir: PathBuf,
        allow_insecure_http: bool,
        trust_forwarded_headers: bool,
    ) -> Self {
        let store = Arc::new(DaemonStore::open(&runtime_dir).expect("Failed to open daemon state.db"));
        Self {
            vaults: Mutex::new(HashMap::new()),
            default_vault: Mutex::new(None),
            mounts: Mutex::new(HashMap::new()),
            reserved_mount_points: Mutex::new(HashSet::new()),
            vault_lifecycle: Mutex::new(VaultLifecycle::default()),
            cloud_config_write: tokio::sync::Mutex::new(()),
            cloud_config_gen: std::sync::atomic::AtomicU64::new(0),
            cloud_config: Mutex::new(None),
            cloud_secret: Mutex::new(None),
            cloud_client_secret: Mutex::new(None),
            cloud_transport: Mutex::new(None),
            oauth_manager: Mutex::new(None),
            store,
            tasks: Arc::new(TaskManager::new()),
            runtime_dir,
            allow_insecure_http,
            trust_forwarded_headers,
            api_auth: None,
        }
    }

    /// Enable API authentication (bearer token, Host and Origin checks) for TCP/HTTPS requests.
    pub fn with_api_auth(mut self, auth: crate::auth::ApiAuth) -> Self {
        self.api_auth = Some(Arc::new(auth));
        self
    }

    /// Add an unlocked vault manager to the daemon state.
    pub fn add_vault(&self, mgr: Arc<VaultManager>) -> String {
        let vid = mgr.header.vault_id.clone();
        let mut vaults = self.vaults.lock_or_recover();
        vaults.insert(vid.clone(), mgr);
        let mut def = self.default_vault.lock_or_recover();
        *def = Some(vid.clone());
        vid
    }

    /// Add an unlocked vault manager only if no lock/restore is currently holding its lifecycle gate.
    pub fn try_add_vault(&self, mgr: Arc<VaultManager>) -> Result<String> {
        let vid = mgr.header.vault_id.clone();
        let lc = self.vault_lifecycle.lock_or_recover();
        if lc.locking.contains(&vid) {
            return Err(anyhow!(
                "Vault '{vid}' is currently being locked or restored; retry shortly"
            ));
        }
        Ok(self.add_vault(mgr))
    }

    /// Lookup an unlocked vault by optional `vault_id`, falling back to the default vault.
    pub fn get_vault(&self, vault_id: Option<&str>) -> Result<Arc<VaultManager>> {
        let vaults = self.vaults.lock_or_recover();
        if let Some(id) = vault_id {
            vaults
                .get(id)
                .cloned()
                .ok_or_else(|| anyhow!("Vault with ID '{id}' is not currently unlocked in tarfsd"))
        } else if let Some(ref def_id) = *self.default_vault.lock_or_recover() {
            vaults
                .get(def_id)
                .cloned()
                .ok_or_else(|| anyhow!("Default vault '{def_id}' is not found"))
        } else if vaults.len() == 1 {
            Ok(vaults.values().next().unwrap().clone())
        } else if vaults.is_empty() {
            Err(anyhow!("No vault unlocked in tarfsd"))
        } else {
            Err(anyhow!(
                "Multiple vaults unlocked; specify 'vault_id' parameter"
            ))
        }
    }

    /// Remove an unlocked vault manager from daemon state, updating `default_vault`.
    pub fn remove_vault(&self, vault_id: &str) -> Result<()> {
        let mut vaults = self.vaults.lock_or_recover();
        if vaults.remove(vault_id).is_none() {
            return Err(anyhow!("Vault with ID '{vault_id}' is not currently unlocked in tarfsd"));
        }
        let mut def = self.default_vault.lock_or_recover();
        if def.as_deref() == Some(vault_id) {
            *def = vaults.keys().next().cloned();
        }
        Ok(())
    }

    /// List all unlocked vault IDs.
    pub fn list_vault_ids(&self) -> Vec<String> {
        let vaults = self.vaults.lock_or_recover();
        let mut ids: Vec<String> = vaults.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Build composite mount key `{vault_id}:{view_name}` so multiple vaults can mount `"main"` simultaneously.
    pub fn mount_key(vault_id: &str, view_name: &str) -> String {
        format!("{vault_id}:{view_name}")
    }

    /// Get active mount handle for a view (scoped to `vault_id` when provided, or uniquely matching `view_name`).
    pub fn get_mount_for_vault(
        &self,
        vault_id: Option<&str>,
        view_name: &str,
    ) -> Result<Option<(String, Arc<Mutex<LocalMountHandle>>)>> {
        let mounts = self.mounts.lock_or_recover();
        if let Some(vid) = vault_id {
            let key = Self::mount_key(vid, view_name);
            return Ok(mounts.get(&key).cloned().map(|h| (key, h)));
        }
        if let Ok(mgr) = self.get_vault(None) {
            let key = Self::mount_key(&mgr.header.vault_id, view_name);
            if let Some(h) = mounts.get(&key).cloned() {
                return Ok(Some((key, h)));
            }
        }
        let suffix = format!(":{view_name}");
        let mut matches: Vec<(String, Arc<Mutex<LocalMountHandle>>)> = mounts
            .iter()
            .filter(|(k, _)| k.ends_with(&suffix) || k.as_str() == view_name)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if matches.len() > 1 {
            return Err(anyhow!(
                "Multiple vaults have view '{view_name}' mounted; specify 'vault_id'"
            ));
        }
        Ok(matches.pop())
    }

    /// Get active mount handle for a view if mounted.
    pub fn get_mount(&self, view_name: &str) -> Option<Arc<Mutex<LocalMountHandle>>> {
        self.get_mount_for_vault(None, view_name)
            .ok()
            .flatten()
            .map(|(_, h)| h)
    }
}

/// Validate relative path against traversal, null bytes, and path escapes.
pub fn sanitize_rel_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(anyhow!("Path contains null bytes"));
    }
    let p = Path::new(raw);
    for component in p.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(anyhow!("Path traversal detected ('..')"));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(anyhow!("Absolute paths are not permitted in relative browse"));
            }
            _ => {}
        }
    }
    let normalized = raw.trim_matches('/').replace('\\', "/");
    Ok(normalized)
}

#[derive(Deserialize, Debug)]
pub struct InitVaultRequest {
    pub vault_dir: String,
    #[serde(default)]
    pub cache_dir: Option<String>,
    pub passphrase: String,
    pub enroll_apple_passwords: Option<bool>,
    pub remote_dir: Option<String>,
    pub cloud: Option<CloudProviderConfig>,
    pub cloud_secret: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub stream_buffer_mb: Option<usize>,
    pub stream_mode: Option<bool>,
}

#[derive(Deserialize, Debug)]
pub struct UnlockVaultRequest {
    pub vault_dir: String,
    #[serde(default)]
    pub cache_dir: Option<String>,
    pub passphrase: Option<String>,
    pub use_keychain: Option<bool>,
    pub remote_dir: Option<String>,
    pub cloud: Option<CloudProviderConfig>,
    pub cloud_secret: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub stream_buffer_mb: Option<usize>,
    pub stream_mode: Option<bool>,
}

#[derive(Deserialize, Debug)]
pub struct InspectBackupRequest {
    pub backup_dir: String,
}

#[derive(Deserialize)]
pub struct RestoreBackupRequest {
    pub backup_dir: String,
    pub target_vault_dir: String,
    #[serde(default)]
    pub cache_dir: Option<String>,
    pub passphrase: Option<String>,
    pub use_keychain: Option<bool>,
    pub overwrite_allow: Option<bool>,
    pub publish_to_remote: Option<bool>,
    pub unlock_after_restore: Option<bool>,
    pub remote_dir: Option<String>,
    pub cloud: Option<CloudProviderConfig>,
    pub cloud_secret: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub stream_buffer_mb: Option<usize>,
}

impl std::fmt::Debug for RestoreBackupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreBackupRequest")
            .field("backup_dir", &self.backup_dir)
            .field("target_vault_dir", &self.target_vault_dir)
            .field("cache_dir", &self.cache_dir)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "[REDACTED]"))
            .field("use_keychain", &self.use_keychain)
            .field("overwrite_allow", &self.overwrite_allow)
            .field("publish_to_remote", &self.publish_to_remote)
            .field("unlock_after_restore", &self.unlock_after_restore)
            .field("remote_dir", &self.remote_dir)
            .field("cloud", &self.cloud)
            .field(
                "cloud_secret",
                &self.cloud_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "oauth_client_secret",
                &self.oauth_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("stream_buffer_mb", &self.stream_buffer_mb)
            .finish()
    }
}

impl Drop for RestoreBackupRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(ref mut p) = self.passphrase {
            p.zeroize();
        }
        if let Some(ref mut s) = self.cloud_secret {
            s.zeroize();
        }
        if let Some(ref mut s) = self.oauth_client_secret {
            s.zeroize();
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct LockVaultRequest {
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct CloneViewRequest {
    pub source_view: String,
    pub new_view: String,
    pub from_layer_id: Option<String>,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct MountViewRequest {
    pub mount_point: String,
    pub read_only: Option<bool>,
    pub local_only: Option<bool>,
    pub vault_id: Option<String>,
    pub mount_backend: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct SnapshotRequest {
    pub message: Option<String>,
    pub force: Option<bool>,
    pub non_blocking: Option<bool>,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct CloudConfigRequest {
    #[serde(flatten)]
    pub config: CloudProviderConfig,
    pub secret: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub save_to_keychain: Option<bool>,
}

#[derive(Deserialize, Debug)]
pub struct CloudTestRequest {
    #[serde(flatten)]
    pub config: Option<CloudProviderConfig>,
    pub secret: Option<String>,
    pub oauth_client_secret: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct CloudVaultsQuery {
    pub namespace: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct VerifyDurabilityRequest {
    pub vault_id: Option<String>,
    pub layer_ids: Option<Vec<String>>,
    pub local_sync_folder: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct BackupRequest {
    pub destination: Option<String>,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct MergeRequest {
    pub source_view: Option<String>,
    pub head: Option<String>,
    pub all_siblings: Option<bool>,
    pub conflict_strategy: Option<String>,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct ResolveRequest {
    pub path: String,
    pub strategy: ConflictResolution,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct BrowseQuery {
    pub path: Option<String>,
    pub vault_id: Option<String>,
    #[serde(rename = "async", default)]
    pub is_async: bool,
    /// When true, listing routes first sync the view(s) with the remote provider (best effort).
    #[serde(default)]
    pub sync_remote: bool,
}

#[derive(Deserialize, Debug)]
pub struct ReadQuery {
    pub path: String,
    pub offset: Option<u64>,
    pub size: Option<usize>,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct AttrQuery {
    pub path: String,
    pub vault_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct PruneMountsRequest {
    pub view: Option<String>,
    pub mount_id: Option<String>,
    pub vault_id: Option<String>,
}

#[derive(Serialize)]
pub struct ApiResponse<T: Serialize = serde_json::Value> {
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

pub fn ok_json<T: Serialize>(data: T) -> (StatusCode, Json<ApiResponse<serde_json::Value>>) {
    (
        StatusCode::OK,
        Json(ApiResponse {
            ok: true,
            data: Some(serde_json::to_value(data).unwrap_or(serde_json::Value::Null)),
            error: None,
        }),
    )
}

pub fn err_json(msg: impl ToString) -> (StatusCode, Json<ApiResponse<serde_json::Value>>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ApiResponse {
            ok: false,
            data: None,
            error: Some(msg.to_string()),
        }),
    )
}

pub fn forbidden_json(msg: impl ToString) -> (StatusCode, Json<ApiResponse<serde_json::Value>>) {
    (
        StatusCode::FORBIDDEN,
        Json(ApiResponse {
            ok: false,
            data: None,
            error: Some(msg.to_string()),
        }),
    )
}

pub fn accepted_json<T: Serialize>(data: T) -> (StatusCode, Json<ApiResponse<serde_json::Value>>) {
    (
        StatusCode::ACCEPTED,
        Json(ApiResponse {
            ok: true,
            data: Some(serde_json::to_value(data).unwrap_or(serde_json::Value::Null)),
            error: None,
        }),
    )
}

pub fn conflict_json(
    msg: impl ToString,
    active_task_id: Option<&str>,
) -> (StatusCode, Json<ApiResponse<serde_json::Value>>) {
    (
        StatusCode::CONFLICT,
        Json(ApiResponse {
            ok: false,
            data: active_task_id.map(|id| serde_json::json!({ "active_task_id": id })),
            error: Some(msg.to_string()),
        }),
    )
}

pub struct MountPointReservation {
    state: Arc<DaemonState>,
    canonical_path: PathBuf,
}

impl Drop for MountPointReservation {
    fn drop(&mut self) {
        self.state
            .reserved_mount_points
            .lock_or_recover()
            .remove(&self.canonical_path);
    }
}

pub fn canonicalize_mount_point(path: &Path) -> PathBuf {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Component;

    enum Seg {
        Prefix(OsString),
        Root(OsString),
        Cur,
        Parent,
        Name(OsString),
    }

    fn segs_of(p: &Path) -> Vec<Seg> {
        p.components()
            .map(|c| match c {
                Component::Prefix(x) => Seg::Prefix(x.as_os_str().to_os_string()),
                Component::RootDir => Seg::Root(c.as_os_str().to_os_string()),
                Component::CurDir => Seg::Cur,
                Component::ParentDir => Seg::Parent,
                Component::Normal(n) => Seg::Name(n.to_os_string()),
            })
            .collect()
    }

    const MAX_SYMLINK_HOPS: usize = 40;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    // Resolve components left-to-right with filesystem semantics: symlinks are expanded
    // *before* a following `..` is applied, so `/tmp/link/../shared` resolves relative to
    // the symlink target's parent exactly as the kernel would. Non-existent trailing
    // components are kept verbatim (and later `..` pops them), matching `create_dir_all`.
    let mut queue: VecDeque<Seg> = segs_of(&abs).into();
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;
    while let Some(seg) = queue.pop_front() {
        match seg {
            Seg::Prefix(os) => resolved = PathBuf::from(os),
            Seg::Root(os) => resolved.push(os),
            Seg::Cur => {}
            Seg::Parent => {
                resolved.pop();
            }
            Seg::Name(name) => {
                let candidate = resolved.join(&name);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            // Symlink loop: keep the unresolved candidate so the reservation is
                            // still deterministic; mounting will fail on the loop itself.
                            resolved = candidate;
                            continue;
                        }
                        match std::fs::read_link(&candidate) {
                            Ok(target) => {
                                if target.is_absolute() {
                                    resolved = PathBuf::new();
                                }
                                for s in segs_of(&target).into_iter().rev() {
                                    queue.push_front(s);
                                }
                            }
                            Err(_) => resolved = candidate,
                        }
                    }
                    _ => resolved = candidate,
                }
            }
        }
    }
    resolved
}

pub struct VaultMountGuard {
    state: Arc<DaemonState>,
    vault_id: String,
}

impl Drop for VaultMountGuard {
    fn drop(&mut self) {
        let mut lc = self.state.vault_lifecycle.lock_or_recover();
        if let Some(n) = lc.active_mounts.get_mut(&self.vault_id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                lc.active_mounts.remove(&self.vault_id);
            }
        }
    }
}

pub struct VaultLockGuard {
    state: Arc<DaemonState>,
    vault_id: String,
}

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        self.state
            .vault_lifecycle
            .lock_or_recover()
            .locking
            .remove(&self.vault_id);
    }
}

pub struct CloudReconfigGuard {
    state: Arc<DaemonState>,
}

impl Drop for CloudReconfigGuard {
    fn drop(&mut self) {
        self.state
            .vault_lifecycle
            .lock_or_recover()
            .cloud_reconfiguring = false;
    }
}

impl DaemonState {
    /// Register an in-flight mount for `vault_id`. Fails if a Cloud Drive destination
    /// reconfiguration is in progress, if the vault is being locked, or if `mgr` is no
    /// longer the manager registered for `vault_id` (e.g. the vault was locked after
    /// the caller looked it up). The registration check and the in-flight registration happen
    /// atomically under the lifecycle mutex, and `begin_vault_lock` / `begin_cloud_reconfig`
    /// take the same mutex, so a stale manager or concurrent cloud switch can never race.
    /// The guard must be held until the mount handle is inserted (or the mount fails).
    pub fn begin_vault_mount(
        self: &Arc<Self>,
        vault_id: &str,
        mgr: &Arc<VaultManager>,
    ) -> Result<VaultMountGuard> {
        let mut lc = self.vault_lifecycle.lock_or_recover();
        if lc.cloud_reconfiguring {
            return Err(anyhow!(
                "Cloud Drive reconfiguration is in progress; cannot mount"
            ));
        }
        if lc.locking.contains(vault_id) {
            return Err(anyhow!("Vault '{vault_id}' is being locked; cannot mount"));
        }
        let still_registered = self
            .vaults
            .lock_or_recover()
            .get(vault_id)
            .is_some_and(|cur| Arc::ptr_eq(cur, mgr));
        if !still_registered {
            return Err(anyhow!(
                "Vault '{vault_id}' is no longer unlocked in tarfsd; cannot mount"
            ));
        }
        *lc.active_mounts.entry(vault_id.to_string()).or_insert(0) += 1;
        Ok(VaultMountGuard {
            state: Arc::clone(self),
            vault_id: vault_id.to_string(),
        })
    }

    /// Begin locking `vault_id`. Fails if a mount is in flight or another lock is running.
    /// While the guard is held no new mount may start, so a post-guard recheck of
    /// `state.mounts` is authoritative.
    pub fn begin_vault_lock(self: &Arc<Self>, vault_id: &str) -> Result<VaultLockGuard> {
        let mut lc = self.vault_lifecycle.lock_or_recover();
        if lc.active_mounts.get(vault_id).copied().unwrap_or(0) > 0 {
            return Err(anyhow!(
                "Cannot lock vault '{vault_id}' while a mount is in progress; retry shortly"
            ));
        }
        if !lc.locking.insert(vault_id.to_string()) {
            return Err(anyhow!("Vault '{vault_id}' is already being locked"));
        }
        Ok(VaultLockGuard {
            state: Arc::clone(self),
            vault_id: vault_id.to_string(),
        })
    }

    /// Atomically gate a Cloud Drive mode/provider/destination reconfiguration against active
    /// or in-flight mounts. While the returned guard is held, no new mount may start, and
    /// `begin_cloud_reconfig` fails if any mount is active, reserved, or in flight.
    /// Resolve `cache_dir` from an explicit optional string, auto-defaulting to
    /// `<runtime_dir>/cache/<blake3_prefix>` when omitted or empty.
    pub fn resolve_cache_dir(&self, vault_dir: &Path, cache_dir: Option<&str>) -> PathBuf {
        if let Some(raw) = cache_dir.map(str::trim).filter(|s| !s.is_empty()) {
            return PathBuf::from(raw);
        }
        let canon = canonicalize_mount_point(vault_dir);
        let hash = blake3::hash(canon.to_string_lossy().as_bytes());
        let short = &hash.to_hex()[..16];
        self.runtime_dir.join("cache").join(short)
    }

    pub fn begin_cloud_reconfig(self: &Arc<Self>) -> Result<CloudReconfigGuard> {
        let mut lc = self.vault_lifecycle.lock_or_recover();
        if lc.cloud_reconfiguring {
            return Err(anyhow!(
                "Another Cloud Drive reconfiguration is already in progress"
            ));
        }
        if !lc.active_mounts.is_empty()
            || !self.mounts.lock_or_recover().is_empty()
            || !self.reserved_mount_points.lock_or_recover().is_empty()
        {
            return Err(anyhow!(
                "Cannot switch Cloud Drive mode, provider, or destination while mounts are active; unmount all views first"
            ));
        }
        lc.cloud_reconfiguring = true;
        Ok(CloudReconfigGuard {
            state: Arc::clone(self),
        })
    }
}

impl DaemonState {
    pub fn try_reserve_mount_point(
        self: &Arc<Self>,
        mount_point: &Path,
    ) -> Result<MountPointReservation> {
        let canon = canonicalize_mount_point(mount_point);
        let mut reserved = self.reserved_mount_points.lock_or_recover();
        if !reserved.insert(canon.clone()) {
            return Err(anyhow!(
                "Mount point '{}' is already reserved by an in-flight mount",
                mount_point.display()
            ));
        }
        Ok(MountPointReservation {
            state: Arc::clone(self),
            canonical_path: canon,
        })
    }
}

pub fn not_found_json(msg: impl ToString) -> (StatusCode, Json<ApiResponse<serde_json::Value>>) {
    (
        StatusCode::NOT_FOUND,
        Json(ApiResponse {
            ok: false,
            data: None,
            error: Some(msg.to_string()),
        }),
    )
}
