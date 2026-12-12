//! `VaultManager`: Top-level manager for a TarFS Vault and all of its cloned Mount Views.

use tarfs_crypto::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use chrono::Utc;
use serde::{ Deserialize, Serialize };
use std::collections::{ HashMap, HashSet };
use std::path::{ Path, PathBuf };
use std::sync::atomic::{ AtomicBool, Ordering };
use std::sync::{ Arc, Mutex };
use tarfs_crypto::{ keychain::KeychainProvider, MasterKey, VaultHeader };
use tarfs_tar::{
    compact_layers_with_parents,
    compact_layers_zero_reencrypt,
    fsutil::{
        atomic_write,
        cleanup_on_err,
        commit_temp,
        create_dir_all_private,
        create_new_private,
        temp_sibling,
    },
    load_layer_index,
    load_layer_index_with_recovery,
    types::EntryKind,
    validate::validate_id,
    IndexedTarReader,
    LayerCache,
    LayerDag,
    LayerEntry,
    LayerIndex,
    ViewHead,
};
use uuid::Uuid;

use crate::view::TarFsView;

/// Summary metadata for a layer in a view, annotated with view pointers and `.tar` file size.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultLayerSummary {
    pub layer_id: String,
    pub parents: Vec<String>,
    pub view_name: String,
    pub head_views: Vec<String>,
    pub message: String,
    pub created_at: String,
    pub entry_count: usize,
    pub tar_size: Option<u64>,
}

/// Summary of an unmounted view that has uncommitted CoW state, an encrypted stash, or an unpushed local head.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetachedViewState {
    pub view_name: String,
    pub head_layer_id: Option<String>,
    pub dirty_count: usize,
    pub has_stash: bool,
    pub remote_head_missing: bool,
    pub reason: String,
}

fn get_or_create_machine_id(cache_root: &Path) -> String {
    let id_file = cache_root.join("machine_id");
    if let Ok(content) = std::fs::read_to_string(&id_file) {
        let trimmed = content.trim();
        if !trimmed.is_empty() && validate_id("machine id", trimmed).is_ok() {
            return trimmed.to_string();
        }
    }
    let new_id = format!("dev_{}", Uuid::new_v4().simple());
    let _ = create_dir_all_private(cache_root);
    let _ = atomic_write(&id_file, new_id.as_bytes());
    new_id
}

/// Determine if an error represents genuine remote provider unavailability
/// (e.g. offline, connection refused, timed out, network unreachable),
/// as opposed to corruption, tamper, missing listed objects, or storage access/permission errors.
pub fn is_provider_unavailable(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(rse) = cause.downcast_ref::<crate::provider::RemoteStorageError>() {
            if rse.is_unavailable() {
                return true;
            }
        }
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            match io_err.kind() {
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::NotConnected
                | std::io::ErrorKind::NetworkDown
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::TimedOut => return true,
                // Note: AddrInUse and AddrNotAvailable are local interface/socket setup errors,
                // not remote provider unavailability, so they propagate rather than trigger offline fallback.
                _ => {}
            }
        }
    }
    false
}

fn init_client_identity(
    cache_root: &Path,
) -> Result<(String, String, String, Arc<crate::provider::ProcessLock>)> {
    let machine_id = get_or_create_machine_id(cache_root);
    let session_id = format!("sess_{}_{}", std::process::id(), Uuid::new_v4().simple());
    let client_id = format!("{machine_id}__{session_id}");
    let sessions_dir = cache_root.join("sessions");
    create_dir_all_private(&sessions_dir)?;
    let lock = crate::provider::ProcessLock::acquire(&sessions_dir, &session_id)
        .with_context(|| format!("Failed to acquire session liveness lock for session '{session_id}' in {:?}", sessions_dir))?;
    Ok((machine_id, session_id, client_id, Arc::new(lock)))
}

pub struct VaultManager {
    pub vault_dir: PathBuf,
    pub cache_root: PathBuf,
    pub header: VaultHeader,
    pub machine_id: String,
    pub session_id: String,
    pub client_id: String,
    pub session_lock: Arc<crate::provider::ProcessLock>,
    master_key: MasterKey,
    tar_reader: Arc<IndexedTarReader>,
    views: Mutex<HashMap<String, Arc<TarFsView>>>,
    remote_provider: Mutex<Option<Arc<dyn crate::provider::RemoteStorageProvider>>>,
    stream_mode: AtomicBool,
}

mod backup;
mod compact;
mod durability;
mod layers;
mod reconcile;
mod remote_tips;
mod view_lifecycle;

pub(crate) use self::remote_tips::{discover_remote_view_tips_with_key, prune_subsumed_heads_with_key};
pub(crate) use self::reconcile::verify_view_in_sync_for_snapshot;
pub(crate) use self::durability::upload_missing_local_dag_layers_with_progress;

impl VaultManager {
    fn load_header(
        vault_dir: &std::path::Path,
        cache_root: &std::path::Path,
    ) -> Result<(VaultHeader, bool)> {
        let vault_header_path = vault_dir.join("tarfs.vault");
        let cached_header_path = cache_root.join("metadata").join("tarfs.vault");

        if vault_header_path.exists() {
            match VaultHeader::load_from_file(&vault_header_path) {
                Ok(header) => {
                    if let Some(parent) = cached_header_path.parent() {
                        let _ = create_dir_all_private(parent);
                    }
                    let _ = header.save_to_file(&cached_header_path);
                    return Ok((header, false));
                }
                Err(remote_err) => {
                    if cached_header_path.exists() {
                        let header = VaultHeader::load_from_file(&cached_header_path)?;
                        return Ok((header, true));
                    }
                    return Err(remote_err).with_context(|| {
                        format!("Failed to load vault header from {:?}", vault_header_path)
                    });
                }
            }
        }

        if cached_header_path.exists() {
            let header = VaultHeader::load_from_file(&cached_header_path)?;
            return Ok((header, true));
        }

        Err(anyhow!(
            "Vault header not found at {:?} or in local cache {:?}",
            vault_header_path,
            cached_header_path
        ))
    }

    /// Initialize a brand-new encrypted TarFS vault at `vault_dir` with an initial `"main"` view.
    pub fn init_vault(
        vault_dir: PathBuf,
        cache_root: PathBuf,
        passphrase: &str,
        keychain: Option<(&str, &str, &dyn KeychainProvider)>,
    ) -> Result<Arc<Self>> {
        create_dir_all_private(&vault_dir.join("layers"))?;
        create_dir_all_private(&vault_dir.join("heads"))?;
        create_dir_all_private(&cache_root)?;

        let (mut header, master_key) = VaultHeader::create_with_passphrase(passphrase)?;
        if let Some((slot_id, hint, provider)) = keychain {
            header.enroll_keychain_slot(slot_id, hint, provider, &master_key)?;
        }
        header.save_to_file(&vault_dir.join("tarfs.vault"))?;

        let layer_cache = Arc::new(LayerCache::new(cache_root.clone())?);
        let _ = header.save_to_file(&layer_cache.metadata_dir().join("tarfs.vault"));

        let tar_reader = Arc::new(
            IndexedTarReader::new(
                vault_dir.clone(),
                master_key.clone(),
                256,
            )
            .with_layer_cache(layer_cache)
            .with_on_demand_chunk_cache(false),
        );
        let (machine_id, session_id, client_id, session_lock) = init_client_identity(&cache_root)?;
        let mgr = Arc::new(Self {
            vault_dir,
            cache_root,
            header,
            machine_id,
            session_id,
            client_id,
            session_lock,
            master_key,
            tar_reader,
            views: Mutex::new(HashMap::new()),
            remote_provider: Mutex::new(None),
            stream_mode: AtomicBool::new(false),
        });

        mgr.open_view("main")?;
        Ok(mgr)
    }

    /// Open an existing vault using a passphrase.
    pub fn open_with_passphrase(
        vault_dir: PathBuf,
        cache_root: PathBuf,
        passphrase: &str,
    ) -> Result<Arc<Self>> {
        let (header, is_offline) = Self::load_header(&vault_dir, &cache_root)?;
        let master_key = header.unlock_with_passphrase(passphrase)?;
        let layer_cache = Arc::new(LayerCache::new(cache_root.clone())?);
        let tar_reader = Arc::new(
            IndexedTarReader::new(
                vault_dir.clone(),
                master_key.clone(),
                256,
            )
            .with_layer_cache(layer_cache)
            .with_on_demand_chunk_cache(false),
        );
        if is_offline || !vault_dir.exists() {
            tar_reader.set_offline(true);
        }
        let (machine_id, session_id, client_id, session_lock) = init_client_identity(&cache_root)?;
        let mgr = Arc::new(Self {
            vault_dir,
            cache_root,
            header,
            machine_id,
            session_id,
            client_id,
            session_lock,
            master_key,
            tar_reader,
            views: Mutex::new(HashMap::new()),
            remote_provider: Mutex::new(None),
            stream_mode: AtomicBool::new(false),
        });
        if !is_offline && mgr.vault_dir.exists() && mgr.vault_dir.join("heads").exists() {
            let _ = mgr.cleanup_stale_cache(true);
        }
        Ok(mgr)
    }

    /// Open an existing vault using Apple Passwords / OS Keychain without typing a passphrase.
    pub fn open_with_keychain(
        vault_dir: PathBuf,
        cache_root: PathBuf,
        slot_id: Option<&str>,
        keychain: &dyn KeychainProvider,
    ) -> Result<Arc<Self>> {
        let (header, is_offline) = Self::load_header(&vault_dir, &cache_root)?;
        let master_key = header.unlock_with_keychain(slot_id, keychain)?;
        let layer_cache = Arc::new(LayerCache::new(cache_root.clone())?);
        let tar_reader = Arc::new(
            IndexedTarReader::new(
                vault_dir.clone(),
                master_key.clone(),
                256,
            )
            .with_layer_cache(layer_cache)
            .with_on_demand_chunk_cache(false),
        );
        if is_offline || !vault_dir.exists() {
            tar_reader.set_offline(true);
        }
        let (machine_id, session_id, client_id, session_lock) = init_client_identity(&cache_root)?;
        let mgr = Arc::new(Self {
            vault_dir,
            cache_root,
            header,
            machine_id,
            session_id,
            client_id,
            session_lock,
            master_key,
            tar_reader,
            views: Mutex::new(HashMap::new()),
            remote_provider: Mutex::new(None),
            stream_mode: AtomicBool::new(false),
        });
        if !is_offline && mgr.vault_dir.exists() && mgr.vault_dir.join("heads").exists() {
            let _ = mgr.cleanup_stale_cache(true);
        }
        Ok(mgr)
    }

    /// Access the underlying layer cache, if configured.
    pub fn layer_cache(&self) -> Option<&Arc<LayerCache>> {
        self.tar_reader.layer_cache()
    }

    /// Access the underlying `IndexedTarReader`.
    pub fn tar_reader(&self) -> &Arc<IndexedTarReader> {
        &self.tar_reader
    }

    /// Access the vault's master key.
    pub fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    /// Open or retrieve an active `TarFsView` by name.
    /// If the view is not present locally, but a remote provider is configured and
    /// contains the published view head, it is automatically pulled from the provider.
    pub fn get_open_view(&self, view_name: &str) -> Option<Arc<TarFsView>> {
        self.views.lock_or_recover().get(view_name).cloned()
    }

    pub fn open_view(&self, view_name: &str) -> Result<Arc<TarFsView>> {
        let mut map = self.views.lock_or_recover();
        if let Some(v) = map.get(view_name) {
            v.set_client_identity_and_lock(&self.machine_id, &self.session_id, Some(self.session_lock.clone()));
            if let Some(provider) = self.remote_provider() {
                self.refresh_remote_tips_for_view(v, view_name, provider.as_ref())?;
            }
            return Ok(v.clone());
        }

        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
        if !head_path.exists() {
            if let Some(provider) = self.remote_provider() {
                match self.discover_remote_view_tips(view_name, provider.as_ref()) {
                    Ok(tips) => {
                        if !tips.is_empty() {
                            drop(map);
                            return self.pull_view_from_provider(view_name, provider.as_ref());
                        }
                    }
                    Err(e) => {
                        if !is_provider_unavailable(&e) {
                            return Err(e);
                        }
                    }
                }
            }
        }

        let open_res = TarFsView::open(
            self.vault_dir.clone(),
            self.cache_root.clone(),
            view_name,
            self.master_key.clone(),
            self.tar_reader.clone(),
        );

        let view = match open_res {
            Ok(v) => v,
            Err(e) => {
                if let Some(provider) = self.remote_provider() {
                    drop(map);
                    return self.pull_view_from_provider(view_name, provider.as_ref());
                }
                return Err(e);
            }
        };

        view.set_client_identity_and_lock(&self.machine_id, &self.session_id, Some(self.session_lock.clone()));
        if let Some(provider) = self.remote_provider() {
            view.set_remote_provider(provider.clone());
            self.refresh_remote_tips_for_view(&view, view_name, provider.as_ref())?;
        }
        view.set_stream_mode(self.is_stream_mode());
        Self::reconcile_on_open(&view);
        map.insert(view_name.to_string(), view.clone());
        Ok(view)
    }

    pub fn list_views_local(&self) -> Result<Vec<ViewHead>> {
        ViewHead::list_views(&self.vault_dir, &self.master_key)
    }

    /// Enable or disable the underlying `IndexedTarReader` decrypted chunk LRU on demand.
    pub fn set_chunk_cache_enabled(&self, enabled: bool) {
        self.tar_reader.set_chunk_cache_enabled(enabled);
    }

    pub fn is_chunk_cache_enabled(&self) -> bool {
        self.tar_reader.is_chunk_cache_enabled()
    }

    /// Enable or disable zero-duplicate-tar caching for Mode A (local cloud sync folder).
    pub fn set_bypass_cache_for_local_tar(&self, bypass: bool) {
        self.tar_reader.set_bypass_cache_for_local_tar(bypass);
    }

    pub fn is_bypass_cache_for_local_tar(&self) -> bool {
        self.tar_reader.is_bypass_cache_for_local_tar()
    }

    pub fn list_views(&self) -> Result<Vec<ViewHead>> {
        let provider_opt = self.remote_provider.lock_or_recover().clone();
        if let Some(provider) = provider_opt {
            if let Ok(remote_views) = provider.list_remote_views() {
                let local_heads_dir = self.vault_dir.join("heads");
                for rv in remote_views {
                    let is_open = self.views.lock_or_recover().contains_key(&rv);
                    let has_head_file = local_heads_dir.join(format!("{rv}.head.enc")).is_file();
                    let view_heads_dir = local_heads_dir.join(&rv);
                    let has_head_dir = view_heads_dir
                        .read_dir()
                        .map(|mut it| it.next().is_some())
                        .unwrap_or(false);
                    if !is_open && !has_head_file && !has_head_dir {
                        let _ = self.pull_view_from_provider(&rv, provider.as_ref());
                    }
                }
            }
        }
        ViewHead::list_views(&self.vault_dir, &self.master_key)
    }

    /// Check if zero-local-tar stream mode is active on this manager.
    pub fn is_stream_mode(&self) -> bool {
        self.stream_mode.load(Ordering::Relaxed)
    }

    /// Check whether a remote storage provider is configured.
    pub fn has_remote_provider(&self) -> bool {
        self.remote_provider.lock_or_recover().is_some()
    }

    /// Validate that zero-local-tar stream mode can be safely enabled.
    /// Fails if no remote provider is configured or if the provider lacks streaming/finalization capabilities.
    pub fn validate_stream_mode(&self) -> Result<()> {
        let guard = self.remote_provider.lock_or_recover();
        match guard.as_ref() {
            Some(p) => {
                if !p.supports_stream_mode() {
                    anyhow::bail!(
                        "Configured provider '{}' lacks streaming/finalization capabilities required for --stream-mode; persistent offline tar ranges are unavailable in this mode",
                        p.provider_name()
                    );
                }
                Ok(())
            }
            None => {
                anyhow::bail!(
                    "--stream-mode requires a configured remote provider with streaming capabilities; persistent offline tar ranges are unavailable in this mode"
                );
            }
        }
    }

    /// Enable or disable zero-local-tar stream mode on this manager, propagating to reader and views.
    pub fn set_stream_mode(&self, stream_mode: bool) {
        self.stream_mode.store(stream_mode, Ordering::SeqCst);
        self.tar_reader.set_stream_mode(stream_mode);
        let views = self.views.lock_or_recover();
        for v in views.values() {
            v.set_stream_mode(stream_mode);
        }
    }

    /// Builder pattern helper to set stream mode.
    pub fn with_stream_mode(self: Arc<Self>, stream_mode: bool) -> Arc<Self> {
        self.set_stream_mode(stream_mode);
        self
    }

    /// Configure an active remote storage provider on this manager without blocking on remote stale-mount cleanup.
    pub fn set_remote_provider_deferred_cleanup(
        &self,
        provider: Arc<dyn crate::provider::RemoteStorageProvider>,
    ) {
        let is_mode_a = provider.provider_name() == "filesystem" || !provider.confirms_cloud_durability();
        *self.remote_provider.lock_or_recover() = Some(provider.clone());
        self.tar_reader.set_range_reader(Some(provider.clone()));
        self.tar_reader.set_bypass_cache_for_local_tar(is_mode_a);
        let views = self.views.lock_or_recover();
        for (_view_name, v) in views.iter() {
            v.set_remote_provider(provider.clone());
        }
    }

    /// Configure an active remote storage provider on this manager.
    /// Unlocking / attaching a provider does not auto-push views; sync happens on view mount.
    pub fn set_remote_provider(&self, provider: Arc<dyn crate::provider::RemoteStorageProvider>) {
        let is_mode_a = provider.provider_name() == "filesystem" || !provider.confirms_cloud_durability();
        *self.remote_provider.lock_or_recover() = Some(provider.clone());
        self.tar_reader.set_range_reader(Some(provider.clone()));
        self.tar_reader.set_bypass_cache_for_local_tar(is_mode_a);
        let views = self.views.lock_or_recover();
        for (view_name, v) in views.iter() {
            v.set_remote_provider(provider.clone());
            let _ = self.refresh_remote_tips_for_view(v, view_name, provider.as_ref());
        }
        // Self-cleanup: safely remove expired leases and dead-session leases from this machine
        let _ = self.cleanup_stale_mounts(provider.as_ref());
    }

    /// Retrieve the configured remote storage provider, if any.
    pub fn remote_provider(&self) -> Option<Arc<dyn crate::provider::RemoteStorageProvider>> {
        self.remote_provider.lock_or_recover().clone()
    }
}
