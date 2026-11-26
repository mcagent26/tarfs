//! `VaultManager`: Top-level manager for a TarFS Vault and all of its cloned Mount Views.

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
        self.views.lock().unwrap().get(view_name).cloned()
    }

    pub fn open_view(&self, view_name: &str) -> Result<Arc<TarFsView>> {
        let mut map = self.views.lock().unwrap();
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

    /// Refresh remote tips for an active view, preserving the local mounted image while surfacing unmerged tips.
    pub fn refresh_remote_tips_for_view(
        &self,
        view: &Arc<TarFsView>,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<Vec<String>> {
        let tips = match self.discover_remote_view_tips(view_name, provider) {
            Ok(t) => t,
            Err(e) => {
                if is_provider_unavailable(&e) {
                    return Ok(Vec::new());
                }
                return Err(e);
            }
        };

        let local_head = view.head_layer_id();
        let mut unmerged_ids: Vec<String> = Vec::new();
        if let Some((primary_id, _)) = tips.first() {
            if Some(primary_id.as_str()) != local_head.as_deref() {
                self.ensure_remote_tip_layers_cached(&tips[..1], provider)?;
                unmerged_ids.push(primary_id.clone());
            }
        }
        for tip in tips.iter().skip(1) {
            if Some(tip.0.as_str()) == local_head.as_deref() {
                continue;
            }
            if self
                .ensure_remote_tip_layers_cached(std::slice::from_ref(tip), provider)
                .is_ok()
            {
                unmerged_ids.push(tip.0.clone());
            }
        }
        view.set_sibling_tips(unmerged_ids.clone());
        Ok(unmerged_ids)
    }

    /// Download missing `.idx.enc` and `.tar` files for discovered remote tips into the local vault/cache.
    fn ensure_remote_tip_layers_cached(
        &self,
        tips: &[(String, ViewHead)],
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        self.ensure_remote_tip_layers_cached_with_progress(tips, provider, None, 0, 100)
    }

    fn ensure_remote_tip_layers_cached_with_progress(
        &self,
        tips: &[(String, ViewHead)],
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::TaskProgress>,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<()> {
        let mut queue: Vec<String> = tips
            .iter()
            .filter_map(|(_, h)| h.head_layer_id.clone())
            .collect();
        let mut visited = HashSet::new();
        let transfer = progress.map(|p| {
            p.transfer_progress(start_pct, end_pct, "Downloading remote layers")
        });

        while let Some(layer_id) = queue.pop() {
            if let Some(p) = progress {
                p.check_cancelled("Remote layer download")?;
            }
            if !visited.insert(layer_id.clone()) {
                continue;
            }
            let local_idx = self.vault_dir.join("layers").join(format!("{layer_id}.idx.enc"));
            let local_tar = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
            let mut downloaded_idx = false;

            if !local_idx.exists() {
                if let Some(idx_bytes) = provider.get_layer_idx(&layer_id)? {
                    create_dir_all_private(&self.vault_dir.join("layers"))?;
                    atomic_write(&local_idx, &idx_bytes)?;
                    downloaded_idx = true;
                }
            }

            if !self.is_stream_mode() && !local_tar.exists() {
                let tmp_tar = temp_sibling(&local_tar);
                let res = (|| -> Result<()> {
                    let mut out = create_new_private(&tmp_tar)?;
                    let found = provider.get_layer_tar_stream_with_progress(
                        &layer_id,
                        &mut out,
                        transfer.as_ref(),
                    )?;
                    if !found {
                        return Err(anyhow!(
                            "Missing remote .tar layer '{layer_id}' while caching remote tip"
                        ));
                    }
                    out.sync_all()?;
                    commit_temp(&tmp_tar, &local_tar, false)?;
                    Ok(())
                })();
                cleanup_on_err(res, &[&tmp_tar])?;
            }

            if provider.confirms_cloud_durability() && provider.verify_remote_durability(&layer_id)? {
                if let Some(ref cache) = self.layer_cache() {
                    cache.mark_remotely_durable(&layer_id)?;
                }
            }

            let idx = if self.is_stream_mode() {
                match load_layer_index(&self.vault_dir, &self.master_key, &layer_id) {
                    Ok(idx) => idx,
                    Err(e) => {
                        if downloaded_idx {
                            let _ = std::fs::remove_file(&local_idx);
                        }
                        return Err(e);
                    }
                }
            } else {
                load_layer_index_with_recovery(&self.vault_dir, &self.master_key, &layer_id)?
            };
            for p in idx.parents {
                if !visited.contains(&p) {
                    queue.push(p);
                }
            }
            for entry in idx.entries {
                if !entry.blob_layer_id.is_empty() && !visited.contains(&entry.blob_layer_id) {
                    queue.push(entry.blob_layer_id);
                }
            }
        }
        Ok(())
    }

    /// Explicitly refresh and discover remote DAG tips for a view from the remote provider.
    pub fn refresh_remote_tips(&self, view_name: &str) -> Result<Vec<String>> {
        let view = self.open_view(view_name)?;
        if let Some(provider) = self.remote_provider() {
            self.refresh_remote_tips_for_view(&view, view_name, provider.as_ref())
        } else {
            Ok(Vec::new())
        }
    }

    /// Finish or discard an interrupted remote head publication when a view is opened.
    /// A provider outage must not prevent opening (offline use); the durable pending record is
    /// retained and reconciled by the next snapshot, which fails closed until it can decide.
    fn reconcile_on_open(view: &Arc<TarFsView>) {
        if let Err(e) = view.recover_pending_publication() {
            eprintln!(
                "tarfs: pending head publication for view '{}' not reconciled yet: {e:#}",
                view.view_name
            );
        }
    }

    /// Pull a published view head and reachable DAG metadata from a remote provider into the local vault.
    pub fn pull_view_from_provider(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<Arc<TarFsView>> {
        self.pull_view_from_provider_with_progress(view_name, provider, None)
    }

    /// Progress- and cancellation-aware variant of `pull_view_from_provider`.
    pub fn pull_view_from_provider_with_progress(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<Arc<TarFsView>> {
        validate_id("view name", view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Pull view")?;
            p.report(15, "Discovering remote view tips");
        }
        let tips = self.discover_remote_view_tips(view_name, provider)?;
        if tips.is_empty() {
            return Err(anyhow!(
                "View '{view_name}' has no published heads on remote provider '{}'",
                provider.provider_name()
            ));
        }

        let (_primary_id, primary_head) = &tips[0];

        // Download/cache remote tip layers BEFORE overwriting local ViewHead so cancellation
        // or download failure preserves any existing committed local ViewHead.
        self.ensure_remote_tip_layers_cached_with_progress(&tips[..1], provider, progress, 20, 90)?;

        if let Some(p) = progress {
            p.check_cancelled("Pull view")?;
            p.report(92, "Writing local view head");
        }

        let heads_dir = self.vault_dir.join("heads");
        create_dir_all_private(&heads_dir)?;
        let local_head_path = heads_dir.join(format!("{view_name}.head.enc"));
        let head_bytes = primary_head.encrypt_to_bytes(&self.master_key)?;
        atomic_write(&local_head_path, &head_bytes)?;

        if let Some(c) = self.layer_cache() {
            let _ = c.cache_view_head(&self.master_key, primary_head);
        }

        let view = TarFsView::open(
            self.vault_dir.clone(),
            self.cache_root.clone(),
            view_name,
            self.master_key.clone(),
            self.tar_reader.clone(),
        )?;
        if let Some(provider_arc) = self.remote_provider() {
            view.set_remote_provider(provider_arc);
        }
        view.set_client_identity_and_lock(&self.machine_id, &self.session_id, Some(self.session_lock.clone()));
        view.set_stream_mode(self.is_stream_mode());

        if tips.len() > 1 {
            let sibling_ids: Vec<String> = tips.iter().skip(1).map(|(id, _)| id.clone()).collect();
            view.set_sibling_tips(sibling_ids);
        }

        Self::reconcile_on_open(&view);
        let mut map = self.views.lock().unwrap();
        map.insert(view_name.to_string(), view.clone());
        Ok(view)
    }

    /// Zero-copy clone a mount point (`source_view` -> `new_view`).
    pub fn clone_view(&self, source_view: &str, new_view: &str) -> Result<Arc<TarFsView>> {
        self.clone_view_from(source_view, new_view, None)
    }

    pub fn clone_view_from(
        &self,
        source_view: &str,
        new_view: &str,
        from_layer_id: Option<&str>,
    ) -> Result<Arc<TarFsView>> {
        {
            let map = self.views.lock().unwrap();
            if map.contains_key(new_view) {
                return Err(anyhow!(
                    "Cannot clone view: view '{new_view}' is already active in VaultManager"
                ));
            }
        }
        let src = self.open_view(source_view)?;
        let cloned = src.clone_to_layer(new_view, from_layer_id)?;
        let mut map = self.views.lock().unwrap();
        map.insert(new_view.to_string(), cloned.clone());
        Ok(cloned)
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
        let provider_opt = self.remote_provider.lock().unwrap().clone();
        if let Some(provider) = provider_opt {
            if let Ok(remote_views) = provider.list_remote_views() {
                let local_heads_dir = self.vault_dir.join("heads");
                for rv in remote_views {
                    let is_open = self.views.lock().unwrap().contains_key(&rv);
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

    /// List all layers reachable from `view_name` using local vault/cache metadata only.
    pub fn list_layers_for_view_local(&self, view_name: &str) -> Result<Vec<LayerIndex>> {
        let view = self.open_view(view_name)?;
        let Some(head_id) = view.head_layer_id() else {
            return Ok(Vec::new());
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;
        let mut out = Vec::new();
        for lid in dag.topological_order(&head_id)? {
            if let Some(idx) = dag.layers.get(&lid) {
                out.push(idx.clone());
            }
        }
        Ok(out)
    }

    pub fn list_layers_for_view(&self, view_name: &str) -> Result<Vec<LayerIndex>> {
        self.ensure_view_in_sync(view_name)?;
        self.list_layers_for_view_local(view_name)
    }

    fn layer_tar_file_size(&self, layer_id: &str) -> Option<u64> {
        let local_path = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
        if let Ok(meta) = std::fs::metadata(&local_path) {
            return Some(meta.len());
        }
        if let Some(cache) = self.layer_cache() {
            let cached_path = cache.layer_tar_path(layer_id);
            if let Ok(meta) = std::fs::metadata(&cached_path) {
                return Some(meta.len());
            }
        }
        None
    }

    /// List reachable layers for `view_name`, annotated with view head pointers and `.tar` file sizes.
    pub fn list_layers_for_view_summary(&self, view_name: &str) -> Result<Vec<VaultLayerSummary>> {
        self.ensure_view_in_sync(view_name)?;
        let view = self.open_view(view_name)?;
        let Some(head_id) = view.head_layer_id() else {
            return Ok(Vec::new());
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;
        let views = self.list_views()?;
        let mut head_map: HashMap<String, Vec<String>> = HashMap::new();
        for vh in views {
            if let Some(hid) = vh.head_layer_id {
                head_map.entry(hid).or_default().push(vh.view_name);
            }
        }
        for vlist in head_map.values_mut() {
            vlist.sort();
        }
        let mut out = Vec::new();
        for lid in dag.topological_order(&head_id)? {
            if let Some(idx) = dag.layers.get(&lid) {
                let head_views = head_map.get(&idx.layer_id).cloned().unwrap_or_default();
                out.push(VaultLayerSummary {
                    layer_id: idx.layer_id.clone(),
                    parents: idx.parents.clone(),
                    view_name: idx.view_name.clone(),
                    head_views,
                    message: idx.message.clone(),
                    created_at: idx.created_at.clone(),
                    entry_count: idx.entries.len(),
                    tar_size: self.layer_tar_file_size(&idx.layer_id),
                });
            }
        }
        out.reverse();
        Ok(out)
    }

    /// Compact a selected contiguous suffix of `view_name` into its parent layer, provided the
    /// parent (and every absorbed layer) is not pointed to or shared by another view.
    pub fn compact_selected_layers(
        &self,
        view_name: &str,
        selected_layer_ids: &[String],
    ) -> Result<String> {
        self.compact_selected_layers_with_progress(view_name, selected_layer_ids, None)
    }

    /// Progress- and cancellation-aware variant of `compact_selected_layers`.
    pub fn compact_selected_layers_with_progress(
        &self,
        view_name: &str,
        selected_layer_ids: &[String],
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<String> {
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(5, "Validating compaction range");
        }
        if selected_layer_ids.is_empty() {
            return Err(anyhow!("Select at least one layer to compact"));
        }
        self.ensure_view_in_sync(view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(15, "Loading layer DAG");
        }
        let view = self.open_view(view_name)?;
        if view.dirty_count() > 0 {
            return Err(anyhow!(
                "Cannot compact view '{view_name}' while it has uncommitted CoW files"
            ));
        }
        let Some(head_id) = view.head_layer_id() else {
            return Err(anyhow!("View '{view_name}' has no layers to compact"));
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;

        let mut selected_set = HashSet::new();
        for id in selected_layer_ids {
            if !dag.layers.contains_key(id) {
                return Err(anyhow!("Layer '{id}' is not in view '{view_name}' history"));
            }
            selected_set.insert(id.clone());
        }

        let mut descendants_above_rev = Vec::new();
        let mut chain_rev = Vec::new();
        let mut extra_merge_parents = Vec::new();
        let mut cursor = Some(head_id.clone());
        let mut in_selected = false;
        while let Some(curr) = cursor {
            let idx = &dag.layers[&curr];
            if selected_set.contains(&curr) {
                if idx.parents.len() > 2 {
                    return Err(anyhow!(
                        "Cannot compact across layer '{curr}' ({} parents)",
                        idx.parents.len()
                    ));
                }
                if idx.parents.len() == 2 {
                    extra_merge_parents.push(idx.parents[1].clone());
                }
                in_selected = true;
                chain_rev.push(curr.clone());
            } else if in_selected {
                break;
            } else {
                if idx.parents.len() > 2 {
                    return Err(anyhow!(
                        "Cannot re-parent descendant layer '{curr}' ({} parents) above selected range",
                        idx.parents.len()
                    ));
                }
                descendants_above_rev.push(curr.clone());
            }
            cursor = idx.parents.first().cloned();
        }
        if chain_rev.len() != selected_set.len() {
            return Err(anyhow!(
                "Selected layers must form a contiguous linear chain in view '{view_name}'"
            ));
        }
        chain_rev.reverse();
        descendants_above_rev.reverse();

        let oldest_selected = &chain_rev[0];
        let newest_selected = chain_rev.last().unwrap().clone();
        let oldest_idx = &dag.layers[oldest_selected];
        let all_views = self.list_views()?;

        let (absorbed, mut new_parents) = if oldest_idx.parents.is_empty() {
            if chain_rev.len() < 2 {
                return Err(anyhow!(
                    "Selected root layer '{oldest_selected}' has no parent to compact into; select at least 2 layers"
                ));
            }
            (chain_rev, Vec::new())
        } else {
            let parent_id = oldest_idx.parents[0].clone();
            let parent_referenced_by_view = all_views
                .iter()
                .find(|vh| vh.head_layer_id.as_deref() == Some(parent_id.as_str()));
            if let Some(vh) = parent_referenced_by_view {
                if chain_rev.len() >= 2 {
                    // Preserve the parent layer pointed to by another view and squash only the selected layers on top of it.
                    (chain_rev, vec![parent_id])
                } else {
                    return Err(anyhow!(
                        "Cannot compact into parent layer '{parent_id}' because view '{}' points to it",
                        vh.view_name
                    ));
                }
            } else {
                let parent_idx = dag
                    .layers
                    .get(&parent_id)
                    .ok_or_else(|| anyhow!("Missing parent layer '{parent_id}'"))?;
                let mut list = vec![parent_id];
                list.extend(chain_rev);
                (list, parent_idx.parents.clone())
            }
        };

        let mut base_ancestors = HashSet::new();
        for np in &new_parents {
            for anc in dag.topological_order(np)? {
                base_ancestors.insert(anc);
            }
        }
        for ep in extra_merge_parents {
            if !base_ancestors.contains(&ep) && !new_parents.contains(&ep) {
                if new_parents.len() >= 2 {
                    return Err(anyhow!(
                        "Cannot compact: merge parent '{ep}' is outside base ancestry"
                    ));
                }
                new_parents.push(ep);
            }
        }

        let absorbed_set: HashSet<String> = absorbed.iter().cloned().collect();
        for other_head in &all_views {
            if other_head.view_name == view_name {
                continue;
            }
            if let Some(ref other_hid) = other_head.head_layer_id {
                let other_dag = LayerDag::load_reachable_with_cache(
                    &self.vault_dir,
                    &self.master_key,
                    &[other_hid.clone()],
                    self.layer_cache().map(|c| c.as_ref()),
                )?;
                for layer in other_dag.topological_order(other_hid)? {
                    if absorbed_set.contains(&layer) {
                        return Err(anyhow!(
                            "Cannot compact: view '{}' depends on layer '{layer}'",
                            other_head.view_name
                        ));
                    }
                }
            }
        }

        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(25, "Building compacted layer");
        }

        let target_tree = dag.materialize_tree(Some(&newest_selected))?;
        let mut net_entries: Vec<LayerEntry> = if new_parents.is_empty() {
            target_tree.into_values().collect()
        } else {
            let base_tree = dag.materialize_tree(Some(&new_parents[0]))?;
            let mut entries = Vec::new();
            for (path, entry) in &target_tree {
                if base_tree.get(path) != Some(entry) {
                    entries.push(entry.clone());
                }
            }
            for (path, base_entry) in &base_tree {
                if !target_tree.contains_key(path) {
                    entries.push(LayerEntry {
                        path: path.clone(),
                        kind: EntryKind::Whiteout,
                        mode: 0,
                        uid: 0,
                        gid: 0,
                        size: 0,
                        mtime_sec: base_entry.mtime_sec,
                        blob_layer_id: String::new(),
                        tar_offset: 0,
                        tar_length: 0,
                        file_id: [0u8; 16],
                        blake3_hex: String::new(),
                        symlink_target: None,
                        xattrs: HashMap::new(),
                    });
                }
            }
            entries
        };
        net_entries.sort_by(|a, b| a.path.cmp(&b.path));

        let now_dt = Utc::now();
        let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
        let new_layer_id = format!("compact_{}_{}", now_dt.format("%Y%m%d%H%M%S"), short_uuid);
        let msg = format!("Compacted {} layer(s)", absorbed.len());

        compact_layers_with_parents(
            &self.vault_dir,
            &self.master_key,
            &new_layer_id,
            new_parents,
            view_name,
            &msg,
            &now_dt.to_rfc3339(),
            net_entries,
        )?;

        let mut new_layer_ids = vec![new_layer_id.clone()];
        let mut current_head_id = new_layer_id;
        for desc_id in &descendants_above_rev {
            if let Some(p) = progress {
                if let Err(e) = p.check_cancelled("Compaction") {
                    if let Err(cleanup_err) = self.remove_local_layer_files_strict(&new_layer_ids) {
                        return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                    }
                    return Err(e);
                }
            }
            let desc_idx = &dag.layers[desc_id];
            let desc_new_id = format!(
                "compact_{}_{}",
                Utc::now().format("%Y%m%d%H%M%S"),
                &Uuid::new_v4().simple().to_string()[..8]
            );
            let mut desc_parents = vec![current_head_id.clone()];
            if let Some(second_parent) = desc_idx.parents.get(1) {
                if second_parent != &current_head_id {
                    desc_parents.push(second_parent.clone());
                }
            }
            compact_layers_with_parents(
                &self.vault_dir,
                &self.master_key,
                &desc_new_id,
                desc_parents,
                view_name,
                &desc_idx.message,
                &desc_idx.created_at,
                desc_idx.entries.clone(),
            )?;
            new_layer_ids.push(desc_new_id.clone());
            current_head_id = desc_new_id;
        }

        let prev_gen = ViewHead::load(&self.vault_dir, view_name, &self.master_key)
            .map(|h| h.generation)
            .unwrap_or(0);
        let new_head = ViewHead {
            view_name: view_name.to_string(),
            head_layer_id: Some(current_head_id.clone()),
            parent_heads: vec![head_id],
            generation: prev_gen.saturating_add(1),
            updated_at: Utc::now().to_rfc3339(),
        };

        let mut candidate_obsolete = absorbed;
        candidate_obsolete.extend(descendants_above_rev);
        if let Some(p) = progress {
            p.report(45, "Publishing compacted view");
        }
        self.commit_and_prune_compacted_view_with_progress(
            view_name,
            &new_head,
            &new_layer_ids,
            &candidate_obsolete,
            progress,
        )?;
        if let Some(p) = progress {
            p.report(100, "Compaction complete");
        }

        Ok(current_head_id)
    }

    /// Drop any stale local `heads/<view>.head.enc` and re-pull the view head from the remote provider.
    pub fn resync_view_head_from_remote(&self, view_name: &str) -> Result<()> {
        self.resync_view_head_from_remote_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `resync_view_head_from_remote`.
    pub fn resync_view_head_from_remote_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        validate_id("view name", view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Resync view")?;
        }
        let provider = self
            .remote_provider()
            .ok_or_else(|| anyhow!("No remote storage provider configured"))?;
        self.pull_view_from_provider_with_progress(view_name, provider.as_ref(), progress)?;
        Ok(())
    }

    /// Inspect local views for uncommitted WAL/stash state (100% local, zero remote calls).
    /// Remote sync/divergence is reconciled when the user mounts/reattaches the view.
    pub fn list_detached_views(&self) -> Result<Vec<DetachedViewState>> {
        let local_views = self.list_views_local()?;
        let mut out = Vec::new();
        for vh in local_views {
            let view_cache_dir = self.cache_root.join("views").join(&vh.view_name);
            let has_stash = view_cache_dir.join("stash.idx.enc").exists()
                && view_cache_dir.join("stash.tar").exists();
            let dirty_count = if let Some(v) = self.get_open_view(&vh.view_name) {
                v.dirty_count()
            } else {
                let wal_path = view_cache_dir.join("wal.log");
                if wal_path.exists() {
                    std::fs::read(&wal_path)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<crate::types::ViewWalState>(&b).ok())
                        .map(|w| w.dirty.len())
                        .unwrap_or(0)
                } else {
                    0
                }
            };
            if dirty_count > 0 || has_stash {
                let mut reasons = Vec::new();
                if has_stash {
                    reasons.push("encrypted stash".to_string());
                }
                if dirty_count > 0 {
                    reasons.push(format!("{dirty_count} dirty item(s)"));
                }
                out.push(DetachedViewState {
                    view_name: vh.view_name,
                    head_layer_id: vh.head_layer_id,
                    dirty_count,
                    has_stash,
                    remote_head_missing: false,
                    reason: reasons.join(", "),
                });
            }
        }
        Ok(out)
    }

    /// Delete an unmounted non-default view locally and remotely, then prune any
    /// unreferenced remote `.tar` layers that belonged exclusively to the deleted view.
    pub fn delete_view(&self, view_name: &str) -> Result<()> {
        self.delete_view_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `delete_view`.
    pub fn delete_view_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        if let Some(p) = progress {
            p.check_cancelled("Delete view")?;
            p.report(10, "Validating view deletion");
        }
        validate_id("view name", view_name)?;
        if view_name == "main" {
            return Err(anyhow!("Cannot delete the primary 'main' view"));
        }
        let local_views = self.list_views_local()?;
        if local_views.len() <= 1 && local_views.iter().any(|v| v.view_name == view_name) {
            return Err(anyhow!("Cannot delete the last remaining view '{view_name}'"));
        }

        if let Some(provider) = self.remote_provider() {
            if let Some(p) = progress {
                p.check_cancelled("Delete view")?;
                p.report(30, "Checking active remote mounts");
            }
            let active_mounts = provider.list_mounts(view_name, false)?;
            if !active_mounts.is_empty() {
                return Err(anyhow!(
                    "Cannot delete view '{view_name}': {} active remote mount(s) still reference it",
                    active_mounts.len()
                ));
            }
            if let Some(p) = progress {
                p.check_cancelled("Delete view")?;
                p.report(50, "Deleting remote view metadata");
            }
            provider.delete_remote_view(view_name)?;
        }

        if let Some(p) = progress {
            p.report(75, "Removing local view state");
        }
        self.views.lock().unwrap().remove(view_name);
        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
        if head_path.exists() {
            std::fs::remove_file(&head_path)
                .with_context(|| format!("Failed to remove local view head {:?}", head_path))?;
        }
        let view_cache_dir = self.cache_root.join("views").join(view_name);
        if view_cache_dir.exists() {
            std::fs::remove_dir_all(&view_cache_dir)
                .with_context(|| format!("Failed to remove local view cache {:?}", view_cache_dir))?;
        }

        if let Some(p) = progress {
            p.report(90, "Pruning unreferenced remote layers");
        }
        if let Err(e) = self.prune_unreferenced_remote_layers(&[]) {
            eprintln!("tarfs-vfs: skipping unreferenced remote layer GC after delete_view: {e}");
        }
        if let Some(p) = progress {
            p.report(100, "View deleted");
        }
        Ok(())
    }

    /// Save a detached view's local state (base head + stash/dirty CoW) as a new view,
    /// optionally syncing leftover files from `mount_point`, and discard the old detached stash/dirty state.
    pub fn save_detached_as_new_view(
        &self,
        source_view: &str,
        new_view: &str,
    ) -> Result<String> {
        validate_id("source view", source_view)?;
        validate_id("new view", new_view)?;
        let src = self.open_view(source_view)?;
        let src_head = src.head_layer_id();

        let _cloned = self.clone_view_from(source_view, new_view, src_head.as_deref())?;
        if src.dirty_count() > 0 {
            let _ = src.seal_dirty_to_stash()?;
            let src_tar = src.stash_tar_path();
            let src_idx = src.stash_idx_path();
            let dst_cache = self.cache_root.join("views").join(new_view);
            create_dir_all_private(&dst_cache)?;
            if src_tar.exists() && src_idx.exists() {
                std::fs::rename(&src_tar, dst_cache.join("stash.tar"))?;
                std::fs::rename(&src_idx, dst_cache.join("stash.idx.enc"))?;
            }
        }
        self.views.lock().unwrap().remove(new_view);
        let new_v = self.open_view(new_view)?;
        if new_v.dirty_count() > 0 {
            let report = new_v.snapshot(&format!("Recovered from '{source_view}'"), false)?;
            return Ok(report.layer_id);
        }
        if let Some(provider) = self.remote_provider() {
            self.sync_view_dag_layers_to_provider(new_view, provider.as_ref())?;
            self.sync_view_head_to_provider(new_view, provider.as_ref())?;
        }
        Ok(new_v.head_layer_id().unwrap_or_default())
    }

    /// Discard local detached stash/dirty CoW state for `view_name` (and stale unpushed local head if any).
    pub fn discard_detached_view(&self, view_name: &str) -> Result<()> {
        validate_id("view name", view_name)?;
        self.views.lock().unwrap().remove(view_name);
        let view_cache_dir = self.cache_root.join("views").join(view_name);
        for fname in ["stash.tar", "stash.idx.enc", "wal.log", "pending_publication.json"] {
            let p = view_cache_dir.join(fname);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        let upper = view_cache_dir.join("upper");
        if upper.exists() {
            let _ = std::fs::remove_dir_all(&upper);
        }
        if let Some(provider) = self.remote_provider() {
            if let Ok(local_head) = ViewHead::load(&self.vault_dir, view_name, &self.master_key) {
                if let Some(ref hid) = local_head.head_layer_id {
                    if matches!(provider.get_view_head_by_id(view_name, hid), Ok(None)) {
                        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
                        let _ = std::fs::remove_file(&head_path);
                        let _ = self.pull_view_from_provider(view_name, provider.as_ref());
                    }
                }
            }
        }
        Ok(())
    }

    fn remove_local_layer_files_strict(&self, layer_ids: &[String]) -> Result<()> {
        let layers_dir = self.vault_dir.join("layers");
        let mut errors = Vec::new();
        for lid in layer_ids {
            for ext in ["tar", "idx.enc"] {
                let p = layers_dir.join(format!("{lid}.{ext}"));
                if let Err(e) = crate::provider::safe_remove_file(&p) {
                    errors.push(format!("{e:#}"));
                }
            }
        }
        self.tar_reader.clear_tar_pool();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }

    fn commit_and_prune_compacted_view_with_progress(
        &self,
        view_name: &str,
        new_head: &ViewHead,
        new_layer_ids: &[String],
        candidate_obsolete_ids: &[String],
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<()> {
        if let Some(provider) = self.remote_provider() {
            let mut uploaded_remote_layers = Vec::new();
            let mut head_publish_attempted = false;
            let head_id = new_head.head_layer_id.as_deref().unwrap_or(view_name).to_string();
            let publish_res = (|| -> Result<()> {
                let total = new_layer_ids.len().max(1);
                for (i, lid) in new_layer_ids.iter().enumerate() {
                    if let Some(p) = progress {
                        p.check_cancelled("Compaction upload")?;
                    }
                    let start = 45u8.saturating_add(((i * 35) / total) as u8);
                    let end = 45u8.saturating_add((((i + 1) * 35) / total) as u8);
                    let tp = progress.map(|p| p.transfer_progress(start, end, "Uploading compacted layer"));
                    // Record the unique unpublished candidate ID before calling sync_layer_to_provider_with_progress
                    // so rollback deletes it even if cancellation/durability check fails after upload completes.
                    uploaded_remote_layers.push(lid.clone());
                    self.sync_layer_to_provider_with_progress(lid, provider.as_ref(), tp.as_ref())?;
                }
                if let Some(p) = progress {
                    p.check_cancelled("Compaction publish")?;
                    p.report(82, "Publishing compacted view head");
                }
                let head_bytes = new_head.encrypt_to_bytes(&self.master_key)?;
                head_publish_attempted = true;
                provider.publish_view_head(view_name, &head_id, &head_bytes)?;
                uploaded_remote_layers.clear();
                let _ = self.prune_subsumed_heads(view_name, provider.as_ref());
                Ok(())
            })();
            if let Err(e) = publish_res {
                // If head publication was attempted, verify whether the head actually landed on
                // the remote provider before deleting any layers. Only delete when confirmed absent.
                let safe_to_delete = if head_publish_attempted {
                    match provider.get_view_head_by_id(view_name, &head_id) {
                        Ok(None) => true,
                        Ok(Some(_)) => {
                            if let Err(save_err) = new_head.save(&self.vault_dir, &self.master_key) {
                                return Err(e.context(format!(
                                    "Remote compacted view head was published before error, and saving recovered local head failed: {save_err:#}"
                                )));
                            }
                            let existing_view = self.views.lock().unwrap().get(view_name).cloned();
                            if let Some(view) = existing_view {
                                if let Err(reload_err) = view.reload_committed_head(new_head.clone()) {
                                    return Err(e.context(format!(
                                        "Remote compacted view head was published before error, and refreshing cached view failed: {reload_err:#}"
                                    )));
                                }
                            } else if let Err(open_err) = self.open_view(view_name) {
                                return Err(e.context(format!(
                                    "Remote compacted view head was published before error, and reopening view failed: {open_err:#}"
                                )));
                            }
                            return Err(e.context(
                                "Remote compacted view head was published before error; retained compacted layers and refreshed local head for recovery"
                            ));
                        }
                        Err(check_err) => {
                            return Err(e.context(format!(
                                "Remote compacted view head publication status is uncertain ({check_err:#}); retained local and remote compacted layers to prevent data loss"
                            )));
                        }
                    }
                } else {
                    true
                };

                if safe_to_delete {
                    let mut cleanup_errors = Vec::new();
                    if let Err(local_err) = self.remove_local_layer_files_strict(new_layer_ids) {
                        cleanup_errors.push(format!("{local_err:#}"));
                    }
                    for lid in &uploaded_remote_layers {
                        if let Err(remote_err) = provider.delete_layer(lid) {
                            cleanup_errors.push(format!(
                                "Failed to delete unpublished remote layer '{lid}': {remote_err:#}"
                            ));
                        }
                    }
                    if !cleanup_errors.is_empty() {
                        return Err(e.context(format!(
                            "Rollback cleanup also failed: {}",
                            cleanup_errors.join("; ")
                        )));
                    }
                }
                return Err(e);
            }
        } else if let Some(p) = progress {
            if let Err(e) = p.check_cancelled("Compaction commit") {
                if let Err(cleanup_err) = self.remove_local_layer_files_strict(new_layer_ids) {
                    return Err(e.context(format!("Rollback cleanup also failed: {cleanup_err:#}")));
                }
                return Err(e);
            }
        }

        if let Some(p) = progress {
            p.report(88, "Saving compacted local head");
        }

        new_head.save(&self.vault_dir, &self.master_key)?;
        self.views.lock().unwrap().remove(view_name);
        self.open_view(view_name)?;

        let mut live_ids = HashSet::new();
        let views = self.list_views()?;
        let mut head_ids: Vec<String> = views
            .iter()
            .filter_map(|v| v.head_layer_id.clone())
            .collect();
        if let Some(provider) = self.remote_provider() {
            for v in &views {
                if let Ok(mounts) = provider.list_mounts(&v.view_name, false) {
                    for m in mounts {
                        if let Ok(Some(bytes)) =
                            provider.get_view_head_by_id(&v.view_name, &m.base_head_id)
                        {
                            if let Ok(h) =
                                ViewHead::decrypt_from_bytes(&self.master_key, &v.view_name, &bytes)
                            {
                                if let Some(hid) = h.head_layer_id {
                                    if !head_ids.contains(&hid) {
                                        head_ids.push(hid);
                                    }
                                }
                            }
                        } else if !head_ids.contains(&m.base_head_id) {
                            head_ids.push(m.base_head_id);
                        }
                    }
                }
            }
        }
        if !head_ids.is_empty() {
            let dag = LayerDag::load_reachable_with_cache(
                &self.vault_dir,
                &self.master_key,
                &head_ids,
                self.layer_cache().map(|c| c.as_ref()),
            )?;
            for (lid, idx) in &dag.layers {
                live_ids.insert(lid.clone());
                for entry in &idx.entries {
                    if !entry.blob_layer_id.is_empty() {
                        live_ids.insert(entry.blob_layer_id.clone());
                    }
                }
            }
        }

        let layers_dir = self.vault_dir.join("layers");
        let provider_opt = self.remote_provider();
        let mut deleted_any_local = false;
        for old_id in candidate_obsolete_ids {
            if live_ids.contains(old_id) {
                continue;
            }
            if let Some(ref provider) = provider_opt {
                provider.delete_layer(old_id)?;
            }
            for ext in ["tar", "idx.enc"] {
                let p = layers_dir.join(format!("{old_id}.{ext}"));
                if p.exists() && std::fs::remove_file(&p).is_ok() {
                    deleted_any_local = true;
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&layers_dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                let lid_opt = fname
                    .strip_suffix(".tar")
                    .or_else(|| fname.strip_suffix(".idx.enc"));
                if let Some(lid) = lid_opt {
                    if lid.starts_with("compact_") && !live_ids.contains(lid) {
                        if std::fs::remove_file(entry.path()).is_ok() {
                            deleted_any_local = true;
                        }
                    }
                }
            }
        }
        if deleted_any_local {
            self.tar_reader.clear_tar_pool();
        }
        if let Err(e) = self.prune_unreferenced_remote_layers(new_layer_ids) {
            eprintln!("tarfs-vfs: skipping unreferenced remote layer GC after compaction: {e}");
        }
        Ok(())
    }

    /// Garbage-collect any remote layers (and matching local copies) that are no longer
    /// reachable from any local view head, any remote view's active tips, or any active
    /// remote mount's `base_head_id`.
    ///
    /// Fail-closed: if any remote view, tip, mount head, or reachable layer index cannot
    /// be listed or authenticated, returns an error without deleting anything.
    pub fn prune_unreferenced_remote_layers(&self, extra_live_ids: &[String]) -> Result<usize> {
        let Some(provider) = self.remote_provider() else {
            return Ok(0);
        };
        let Some(remote_layers) = provider.list_remote_layers()? else {
            return Ok(0);
        };
        if remote_layers.is_empty() {
            return Ok(0);
        }

        let mut root_layer_ids: HashSet<String> = HashSet::new();
        for id in extra_live_ids {
            root_layer_ids.insert(id.clone());
        }
        for vh in self.list_views_local()? {
            if let Some(hid) = vh.head_layer_id {
                root_layer_ids.insert(hid);
            }
        }
        for rv in provider.list_remote_views()? {
            for (_tip_id, tip) in self.discover_remote_view_tips(&rv, provider.as_ref())? {
                if let Some(hid) = tip.head_layer_id {
                    root_layer_ids.insert(hid);
                }
            }
            for m in provider.list_mounts(&rv, false)? {
                if let Some(bytes) = provider.get_view_head_by_id(&rv, &m.base_head_id)? {
                    let head = ViewHead::decrypt_from_bytes(&self.master_key, &rv, &bytes)?;
                    if let Some(hid) = head.head_layer_id {
                        root_layer_ids.insert(hid);
                    }
                } else {
                    root_layer_ids.insert(m.base_head_id);
                }
            }
        }

        let mut live_ids: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = root_layer_ids.into_iter().collect();
        let mut visited: HashSet<String> = HashSet::new();
        let layers_dir = self.vault_dir.join("layers");
        while let Some(lid) = queue.pop() {
            if !visited.insert(lid.clone()) {
                continue;
            }
            live_ids.insert(lid.clone());
            let local_idx = layers_dir.join(format!("{lid}.idx.enc"));
            let idx = if local_idx.is_file() {
                tarfs_tar::load_layer_index(&self.vault_dir, &self.master_key, &lid)?
            } else if let Some(bytes) = provider.get_layer_idx(&lid)? {
                tarfs_tar::open_index(&self.master_key, &lid, &bytes)?
            } else {
                return Err(anyhow!(
                    "Aborting remote layer GC: reachable layer index '{lid}' is missing"
                ));
            };
            for entry in &idx.entries {
                if !entry.blob_layer_id.is_empty() {
                    live_ids.insert(entry.blob_layer_id.clone());
                }
            }
            for p in idx.parents {
                if !visited.contains(&p) {
                    queue.push(p);
                }
            }
        }

        let mut deleted = 0usize;
        let mut deleted_any_local = false;
        for remote_lid in remote_layers {
            if live_ids.contains(&remote_lid) || self.tar_reader.has_open_handles(&remote_lid) {
                continue;
            }
            if provider.delete_layer(&remote_lid)? {
                deleted += 1;
            }
            for ext in ["tar", "idx.enc"] {
                let p = layers_dir.join(format!("{remote_lid}.{ext}"));
                if p.exists() && std::fs::remove_file(&p).is_ok() {
                    deleted_any_local = true;
                }
            }
        }
        if deleted_any_local {
            self.tar_reader.clear_tar_pool();
        }
        Ok(deleted)
    }

    /// Compact a view's ancestor `.tar` layers into a single base `.tar` layer without decrypting/re-encrypting unchanged files.
    pub fn compact_view(&self, view_name: &str) -> Result<String> {
        self.compact_view_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `compact_view`.
    pub fn compact_view_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<String> {
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(5, "Checking view sync status");
        }
        self.ensure_view_in_sync(view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(15, "Loading view DAG");
        }
        let view = self.open_view(view_name)?;
        if view.dirty_count() > 0 {
            return Err(anyhow!(
                "Cannot compact view '{view_name}' while it has uncommitted CoW files"
            ));
        }
        let Some(head_id) = view.head_layer_id() else {
            return Err(anyhow!("View '{view_name}' has no layers to compact"));
        };
        let dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[head_id.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )?;

        let ancestors = dag.topological_order(&head_id)?;
        let ancestor_set: std::collections::HashSet<String> = ancestors.iter().cloned().collect();

        for other_head in self.list_views()? {
            if other_head.view_name == view_name {
                continue;
            }
            if let Some(ref other_hid) = other_head.head_layer_id {
                let other_dag = LayerDag::load_reachable_with_cache(
                    &self.vault_dir,
                    &self.master_key,
                    &[other_hid.clone()],
                    self.layer_cache().map(|c| c.as_ref()),
                )?;
                for layer in other_dag.topological_order(other_hid)? {
                    if ancestor_set.contains(&layer) {
                        return Err(anyhow!(
                            "Cannot compact view '{view_name}': live view '{}' shares ancestry (layer {layer}) with this view. Compaction is rejected while live clones share ancestry.",
                            other_head.view_name
                        ));
                    }
                }
            }
        }

        if let Some(p) = progress {
            p.check_cancelled("Compaction")?;
            p.report(30, "Building compacted layer");
        }
        let tree = dag.materialize_tree(Some(&head_id))?;
        let live: Vec<LayerEntry> = tree.into_values().collect();

        let now_dt = Utc::now();
        let short_uuid = &Uuid::new_v4().simple().to_string()[..8];
        let new_layer_id = format!("compact_{}_{}", now_dt.format("%Y%m%d%H%M%S"), short_uuid);

        compact_layers_zero_reencrypt(
            &self.vault_dir,
            &self.master_key,
            &new_layer_id,
            view_name,
            &now_dt.to_rfc3339(),
            live,
        )?;

        let prev_gen = ViewHead::load(&self.vault_dir, view_name, &self.master_key)
            .map(|h| h.generation)
            .unwrap_or(0);
        let new_head = ViewHead {
            view_name: view_name.to_string(),
            head_layer_id: Some(new_layer_id.clone()),
            parent_heads: vec![head_id],
            generation: prev_gen.saturating_add(1),
            updated_at: now_dt.to_rfc3339(),
        };

        if let Some(p) = progress {
            p.report(45, "Publishing compacted view");
        }
        self.commit_and_prune_compacted_view_with_progress(
            view_name,
            &new_head,
            std::slice::from_ref(&new_layer_id),
            &ancestors,
            progress,
        )?;
        if let Some(p) = progress {
            p.report(100, "Compaction complete");
        }

        Ok(new_layer_id)
    }

    /// Scan all active view heads to establish complete live references (including both DAG layers
    /// and cross-layer `blob_layer_id`s), and evict eligible unreferenced cached layers.
    ///
    /// Fails closed if:
    /// - The vault is in offline mode or `vault_dir` is unreachable (cannot verify live references).
    /// - `heads/` directory is missing, empty, or cannot be read.
    /// - Any view head fails to load or authenticate.
    /// - Any reachable DAG layer or index fails to load.
    ///
    /// Per-layer remote durability is verified against the remote vault before eviction.
    pub fn cleanup_stale_cache(&self, remotely_durable: bool) -> Result<usize> {
        self.cleanup_stale_cache_with_progress(remotely_durable, None)
    }

    /// Progress- and cancellation-aware variant of `cleanup_stale_cache`.
    pub fn cleanup_stale_cache_with_progress(
        &self,
        remotely_durable: bool,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<usize> {
        if let Some(p) = progress {
            p.check_cancelled("Cache cleanup")?;
            p.report(5, "Validating cache cleanup preconditions");
        }
        if !remotely_durable {
            return Err(anyhow!(
                "Cannot run cache cleanup: remote durability is not confirmed"
            ));
        }

        if self.tar_reader.is_offline() || !self.vault_dir.exists() {
            return Err(anyhow!(
                "Cannot run cache cleanup while offline: full live references and remote durability cannot be verified"
            ));
        }

        let cache = match self.layer_cache() {
            Some(c) => c,
            None => return Ok(0),
        };

        let heads_dir = self.vault_dir.join("heads");
        if !heads_dir.exists() {
            return Err(anyhow!(
                "Cannot run cache cleanup: heads directory {:?} does not exist",
                heads_dir
            ));
        }

        let mut head_entries = Vec::new();
        for entry in std::fs::read_dir(&heads_dir).with_context(|| {
            format!("Cannot read heads directory {:?}", heads_dir)
        })? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if let Some(view_name) = fname.strip_suffix(".head.enc") {
                head_entries.push(view_name.to_string());
            }
        }

        if head_entries.is_empty() {
            return Err(anyhow!(
                "Cannot run cache cleanup: no view heads found in {:?}",
                heads_dir
            ));
        }

        let mut active_layers = std::collections::BTreeSet::new();

        // 1. Fully load and authenticate every view head; abort on any failure (fail-closed)
        let head_count = head_entries.len().max(1);
        for (idx_i, view_name) in head_entries.into_iter().enumerate() {
            if let Some(p) = progress {
                p.check_cancelled("Cache cleanup")?;
                let pct = 15u8.saturating_add((((idx_i + 1) * 55) / head_count) as u8);
                p.report(pct, "Scanning live view references");
            }
            let head = ViewHead::load(&self.vault_dir, &view_name, &self.master_key)
                .with_context(|| format!("Failed to load or authenticate view head '{view_name}'"))?;
            if let Some(ref hid) = head.head_layer_id {
                // 2. Fully load and authenticate reachable DAG; abort on any failure
                let dag = LayerDag::load_reachable_with_cache(
                    &self.vault_dir,
                    &self.master_key,
                    &[hid.clone()],
                    Some(cache.as_ref()),
                )
                .with_context(|| format!("Failed to load reachable DAG from head '{view_name}' ({hid})"))?;

                // 3. Include both DAG layer IDs and all cross-layer blob_layer_id references
                for (lid, idx) in dag.layers {
                    active_layers.insert(lid);
                    for entry in idx.entries {
                        active_layers.insert(entry.blob_layer_id);
                    }
                }
            }
        }

        // 4. For unreferenced cached layers, verify per-layer provider remote durability before evicting
        let cached = cache.list_cached_layers()?;
        let mut evicted_count = 0;

        for id in cached {
            if let Some(p) = progress {
                p.check_cancelled("Cache cleanup")?;
            }
            if active_layers.contains(&id) {
                continue; // Live DAG or blob reference
            }
            if cache.has_open_handles(&id) {
                continue; // Protected by active open file handle
            }

            // Verify per-layer provider remote durability: candidate layer must be confirmed remotely durable!
            if !cache.is_remotely_durable(&id) {
                // Unsynced, unconfirmed, or local-only layer: do NOT evict!
                continue;
            }

            if cache.evict_layer(&id, true).is_ok() {
                evicted_count += 1;
            }
        }

        // 5. In Mode B (cloud-backed remote provider), also prune stale/consolidated layer files
        //    from the local mirror (`vault_dir/layers/`) that are no longer referenced by any live view.
        if let Some(provider) = self.remote_provider() {
            if provider.confirms_cloud_durability() {
                let vault_layers_dir = self.vault_dir.join("layers");
                let mut removed_mirror_ids = HashSet::new();
                if let Ok(entries) = std::fs::read_dir(&vault_layers_dir) {
                    for entry in entries.flatten() {
                        let fname = entry.file_name().to_string_lossy().to_string();
                        let Some(lid) = fname
                            .strip_suffix(".tar")
                            .or_else(|| fname.strip_suffix(".idx.enc"))
                        else {
                            continue;
                        };
                        if active_layers.contains(lid) || cache.has_open_handles(lid) {
                            continue;
                        }
                        let safe_to_prune = cache.is_remotely_durable(lid)
                            || lid.starts_with("compact_")
                            || matches!(provider.verify_remote_durability(lid), Ok(false));
                        if !safe_to_prune {
                            continue;
                        }
                        if std::fs::remove_file(entry.path()).is_ok() {
                            removed_mirror_ids.insert(lid.to_string());
                        }
                    }
                }
                if !removed_mirror_ids.is_empty() {
                    self.tar_reader.clear_tar_pool();
                    evicted_count += removed_mirror_ids.len();
                }
            }
        }

        if let Some(p) = progress {
            p.report(100, "Cache cleanup complete");
        }
        Ok(evicted_count)
    }

    /// Check if zero-local-tar stream mode is active on this manager.
    pub fn is_stream_mode(&self) -> bool {
        self.stream_mode.load(Ordering::Relaxed)
    }

    /// Check whether a remote storage provider is configured.
    pub fn has_remote_provider(&self) -> bool {
        self.remote_provider.lock().unwrap().is_some()
    }

    /// Validate that zero-local-tar stream mode can be safely enabled.
    /// Fails if no remote provider is configured or if the provider lacks streaming/finalization capabilities.
    pub fn validate_stream_mode(&self) -> Result<()> {
        let guard = self.remote_provider.lock().unwrap();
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
        let views = self.views.lock().unwrap();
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
        *self.remote_provider.lock().unwrap() = Some(provider.clone());
        self.tar_reader.set_range_reader(Some(provider.clone()));
        self.tar_reader.set_bypass_cache_for_local_tar(is_mode_a);
        let views = self.views.lock().unwrap();
        for (_view_name, v) in views.iter() {
            v.set_remote_provider(provider.clone());
        }
    }

    /// Configure an active remote storage provider on this manager.
    /// Unlocking / attaching a provider does not auto-push views; sync happens on view mount.
    pub fn set_remote_provider(&self, provider: Arc<dyn crate::provider::RemoteStorageProvider>) {
        let is_mode_a = provider.provider_name() == "filesystem" || !provider.confirms_cloud_durability();
        *self.remote_provider.lock().unwrap() = Some(provider.clone());
        self.tar_reader.set_range_reader(Some(provider.clone()));
        self.tar_reader.set_bypass_cache_for_local_tar(is_mode_a);
        let views = self.views.lock().unwrap();
        for (view_name, v) in views.iter() {
            v.set_remote_provider(provider.clone());
            let _ = self.refresh_remote_tips_for_view(v, view_name, provider.as_ref());
        }
        // Self-cleanup: safely remove expired leases and dead-session leases from this machine
        let _ = self.cleanup_stale_mounts(provider.as_ref());
    }

    /// Reconcile local and remote state for `view_name` before mounting/reattaching:
    /// - In sync -> returns `"in_sync"`.
    /// - Local cleanly behind remote -> pulls missing remote layers and fast-forwards local head (`"pulled"`).
    /// - Local cleanly ahead of remote -> uploads missing local layers and publishes local head (`"pushed"`).
    /// - Diverged (or remote has multiple active tips) -> fails closed with a clear divergence error.
    pub fn reconcile_view_for_mount(&self, view_name: &str) -> Result<&'static str> {
        self.reconcile_view_for_mount_with_progress(view_name, None)
    }

    /// Progress- and cancellation-aware variant of `reconcile_view_for_mount`.
    pub fn reconcile_view_for_mount_with_progress(
        &self,
        view_name: &str,
        progress: Option<&crate::provider::TaskProgress>,
    ) -> Result<&'static str> {
        validate_id("view name", view_name)?;
        if let Some(p) = progress {
            p.check_cancelled("Reconcile view")?;
            p.report(5, "Checking local and remote view state");
        }
        let Some(provider) = self.remote_provider() else {
            if let Some(p) = progress {
                p.report(100, "View in sync");
            }
            return Ok("in_sync");
        };

        let head_path = self.vault_dir.join("heads").join(format!("{view_name}.head.enc"));
        let local_head = if head_path.exists() {
            Some(ViewHead::load(&self.vault_dir, view_name, &self.master_key)?)
        } else {
            None
        };
        let local_hid = local_head.as_ref().and_then(|h| h.head_layer_id.clone());

        if let Some(p) = progress {
            p.check_cancelled("Reconcile view")?;
            p.report(15, "Discovering remote view tips");
        }
        let remote_tips = self
            .discover_remote_view_tips(view_name, provider.as_ref())
            .with_context(|| {
                format!(
                    "Cannot reconcile view '{view_name}' before mount: remote provider unreachable or unreadable"
                )
            })?;

        if remote_tips.len() > 1 {
            if let Err(e) = self.ensure_remote_tip_layers_cached_with_progress(
                &remote_tips,
                provider.as_ref(),
                progress,
                20,
                90,
            ) {
                if crate::provider::is_operation_cancelled(&e) {
                    return Err(e);
                }
            }
            let tip_ids: Vec<&str> = remote_tips.iter().map(|(id, _)| id.as_str()).collect();
            return Err(anyhow!(
                "View '{view_name}' has diverged on remote ({} active tips: {:?}). Merge remote tips or re-pull from cloud before mounting.",
                remote_tips.len(),
                tip_ids
            ));
        }

        if remote_tips.is_empty() {
            if let Some(ref l_hid) = local_hid {
                self.sync_view_dag_layers_to_provider_with_progress(
                    view_name,
                    provider.as_ref(),
                    progress,
                    20,
                    85,
                )?;
                if let Some(p) = progress {
                    p.check_cancelled("Reconcile view")?;
                    p.report(90, "Publishing local view head");
                }
                let head_bytes = local_head.as_ref().unwrap().encrypt_to_bytes(&self.master_key)?;
                provider.publish_view_head(view_name, l_hid, &head_bytes)?;
                if let Some(p) = progress {
                    p.report(100, "Pushed local view to remote");
                }
                return Ok("pushed");
            }
            if let Some(p) = progress {
                p.report(100, "View in sync");
            }
            return Ok("in_sync");
        }

        let (remote_tip_id, remote_head) = &remote_tips[0];
        let remote_hid = remote_head.head_layer_id.clone();

        if local_hid == remote_hid {
            if remote_hid.is_some() {
                self.ensure_remote_tip_layers_cached_with_progress(
                    &remote_tips,
                    provider.as_ref(),
                    progress,
                    20,
                    95,
                )?;
            }
            if let Some(p) = progress {
                p.report(100, "View in sync");
            }
            return Ok("in_sync");
        }

        let Some(ref l_hid) = local_hid else {
            // Local has no head yet -> pull from remote.
            self.resync_view_head_from_remote_with_progress(view_name, progress)?;
            if let Some(p) = progress {
                p.report(100, "Pulled remote view");
            }
            return Ok("pulled");
        };

        let Some(ref r_hid) = remote_hid else {
            // Remote tip is empty genesis while local has commits -> push local.
            self.sync_view_dag_layers_to_provider_with_progress(
                view_name,
                provider.as_ref(),
                progress,
                20,
                85,
            )?;
            if let Some(p) = progress {
                p.check_cancelled("Reconcile view")?;
                p.report(90, "Publishing local view head");
            }
            let head_bytes = local_head.as_ref().unwrap().encrypt_to_bytes(&self.master_key)?;
            provider.publish_view_head(view_name, l_hid, &head_bytes)?;
            if let Some(p) = progress {
                p.report(100, "Pushed local view to remote");
            }
            return Ok("pushed");
        };

        // Check if local is cleanly ahead of remote (remote tip is in local head's ancestry).
        let local_dag = LayerDag::load_reachable_with_cache(
            &self.vault_dir,
            &self.master_key,
            &[l_hid.clone()],
            self.layer_cache().map(|c| c.as_ref()),
        )
        .ok();
        let local_ahead = local_dag
            .as_ref()
            .map(|d| d.layers.contains_key(r_hid))
            .unwrap_or(false)
            || local_head
                .as_ref()
                .map(|h| h.parent_heads.iter().any(|p| p == r_hid || p == remote_tip_id))
                .unwrap_or(false);
        if local_ahead {
            self.sync_view_dag_layers_to_provider_with_progress(
                view_name,
                provider.as_ref(),
                progress,
                20,
                85,
            )?;
            if let Some(p) = progress {
                p.check_cancelled("Reconcile view")?;
                p.report(90, "Publishing local view head");
            }
            let head_bytes = local_head.as_ref().unwrap().encrypt_to_bytes(&self.master_key)?;
            provider.publish_view_head(view_name, l_hid, &head_bytes)?;
            if let Some(p) = progress {
                p.report(100, "Pushed local view to remote");
            }
            return Ok("pushed");
        }

        // Check if local is cleanly behind remote (local head is an ancestor of remote tip in DAG or head chain).
        let local_behind = self
            .is_layer_ancestor_via_provider(l_hid, r_hid, provider.as_ref())
            .unwrap_or(false)
            || self
                .prove_subsumption(view_name, l_hid, remote_tip_id)
                .is_ok();
        if local_behind {
            self.resync_view_head_from_remote_with_progress(view_name, progress)?;
            if let Some(p) = progress {
                p.report(100, "Pulled remote view");
            }
            return Ok("pulled");
        }

        // Diverged: cache remote tip layers so Merge Remote can run immediately, and block mount.
        if let Err(e) = self.ensure_remote_tip_layers_cached_with_progress(
            &remote_tips,
            provider.as_ref(),
            progress,
            20,
            90,
        ) {
            if crate::provider::is_operation_cancelled(&e) {
                return Err(e);
            }
        }
        Err(anyhow!(
            "View '{view_name}' has diverged from remote (local head: '{l_hid}', remote head: '{r_hid}'). Merge remote into local, save as a new view, or re-pull from cloud before mounting."
        ))
    }

    fn is_layer_ancestor_via_provider(
        &self,
        candidate_ancestor: &str,
        descendant: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<bool> {
        let mut queue = vec![descendant.to_string()];
        let mut visited = HashSet::new();
        let layers_dir = self.vault_dir.join("layers");
        while let Some(curr) = queue.pop() {
            if curr == candidate_ancestor {
                return Ok(true);
            }
            if !visited.insert(curr.clone()) {
                continue;
            }
            let local_idx = layers_dir.join(format!("{curr}.idx.enc"));
            let idx = if local_idx.is_file() {
                tarfs_tar::load_layer_index(&self.vault_dir, &self.master_key, &curr)?
            } else if let Some(bytes) = provider.get_layer_idx(&curr)? {
                tarfs_tar::open_index(&self.master_key, &curr, &bytes)?
            } else {
                continue;
            };
            for p in idx.parents {
                if !visited.contains(&p) {
                    queue.push(p);
                }
            }
        }
        Ok(false)
    }

    fn sync_view_dag_layers_to_provider(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        self.sync_view_dag_layers_to_provider_with_progress(view_name, provider, None, 0, 100)
    }

    fn sync_view_dag_layers_to_provider_with_progress(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::TaskProgress>,
        start_pct: u8,
        end_pct: u8,
    ) -> Result<()> {
        validate_id("view name", view_name)?;
        let head = ViewHead::load(&self.vault_dir, view_name, &self.master_key)?;
        let Some(ref head_id) = head.head_layer_id else {
            return Ok(());
        };
        let cache_opt = self.layer_cache();
        upload_missing_local_dag_layers_with_progress(
            &self.vault_dir,
            &self.master_key,
            view_name,
            head_id,
            cache_opt.as_ref().map(|c| c.as_ref()),
            provider,
            progress,
            start_pct,
            end_pct,
        )
    }

    /// Verify fail-closed that `view_name` is in sync with the configured remote provider.
    pub fn ensure_view_in_sync(&self, view_name: &str) -> Result<()> {
        validate_id("view name", view_name)?;
        let Some(provider) = self.remote_provider() else {
            return Ok(());
        };
        verify_view_in_sync(&self.vault_dir, &self.master_key, view_name, provider.as_ref())
    }

    /// Safely cleans up stale mount leases on the remote provider:
    /// - Expired leases are removed regardless of machine/client identity.
    /// - Unexpired leases belonging to other machines are strictly protected and NEVER deleted.
    /// - Unexpired leases belonging to this machine are checked for active session ownership:
    ///   only leases belonging to proven dead sessions (verified via advisory file lock) are removed;
    ///   concurrent live sessions in the same process or another process are strictly preserved.
    pub fn cleanup_stale_mounts(&self, provider: &dyn crate::provider::RemoteStorageProvider) -> Result<usize> {
        let views = match provider.list_remote_views() {
            Ok(v) => v,
            Err(_) => return Ok(0),
        };
        let mut cleaned = 0;
        let sessions_dir = self.cache_root.join("sessions");

        for view in views {
            let mounts = match provider.list_mounts(&view, true) {
                Ok(m) => m,
                Err(_) => continue,
            };
            for m in mounts {
                // Rule 1: Expired leases can be cleaned up regardless of device
                if m.is_expired() {
                    if provider.remove_mount(&view, &m.mount_id).unwrap_or(false) {
                        cleaned += 1;
                    }
                    continue;
                }

                // Rule 2: If unexpired, only clean up if it belongs to THIS machine
                let is_this_machine = m.machine_id.as_deref() == Some(&self.machine_id)
                    || m.client_id.starts_with(&format!("{}__", self.machine_id))
                    || m.client_id.starts_with(&format!("{}_", self.machine_id));

                if !is_this_machine {
                    // Belongs to another device/machine: NEVER delete still-active leases!
                    continue;
                }

                // Rule 3: On this machine, don't delete our own current session's leases
                if m.session_id.as_deref() == Some(&self.session_id) || m.client_id == self.client_id {
                    continue;
                }

                // Rule 4: For other sessions on this machine, verify if the session is dead
                let session_name = if let Some(ref sid) = m.session_id {
                    sid.clone()
                } else if let Some(stripped) = m.client_id.strip_prefix(&format!("{}__", self.machine_id)) {
                    stripped.to_string()
                } else if let Some(stripped) = m.client_id.strip_prefix(&format!("{}_", self.machine_id)) {
                    stripped.to_string()
                } else {
                    m.client_id.clone()
                };

                // Try non-blocking flock acquisition on the session lockfile
                match crate::provider::ProcessLock::try_acquire(&sessions_dir, &session_name) {
                    Ok(Some(_dead_session_lock)) => {
                        // Successfully acquired the lock! That proves NO live manager is running this session!
                        if provider.remove_mount(&view, &m.mount_id).unwrap_or(false) {
                            cleaned += 1;
                        }
                    }
                    Ok(None) => {
                        // Lock is held by an active live manager on this machine: DO NOT remove!
                        continue;
                    }
                    Err(_) => {
                        // Inconclusive or error: fail safe, do NOT remove
                        continue;
                    }
                }
            }
        }
        Ok(cleaned)
    }

    /// Retrieve the configured remote storage provider, if any.
    pub fn remote_provider(&self) -> Option<Arc<dyn crate::provider::RemoteStorageProvider>> {
        self.remote_provider.lock().unwrap().clone()
    }

    /// Synchronize an immutable layer to the configured remote provider and, upon confirmed
    /// durable upload acknowledgement, register its remote durability in the persistent cache.
    pub fn sync_layer_durability(&self, layer_id: &str) -> Result<()> {
        validate_id("layer id", layer_id)?;
        let provider = self
            .remote_provider()
            .ok_or_else(|| anyhow!("No remote storage provider configured"))?;
        self.sync_layer_to_provider(layer_id, provider.as_ref())
    }

    /// Upload and confirm durable persistence of a layer through a specific provider adapter.
    /// Only upon receiving positive durable acknowledgement from the provider is durability registered.
    /// Uses bounded streaming to avoid buffering whole archives in RAM.
    pub fn sync_layer_to_provider(
        &self,
        layer_id: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        self.sync_layer_to_provider_with_progress(layer_id, provider, None)
    }

    pub fn sync_layer_to_provider_with_progress(
        &self,
        layer_id: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
        progress: Option<&crate::provider::RemoteTransferProgress>,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        let tar_path = self.vault_dir.join("layers").join(format!("{layer_id}.tar"));
        let idx_path = self.vault_dir.join("layers").join(format!("{layer_id}.idx.enc"));
        if !tar_path.exists() || !idx_path.exists() {
            return Err(anyhow!(
                "Cannot sync layer {layer_id}: layer files are missing from local vault directory"
            ));
        }

        // 1. Stream upload to provider without whole-file buffering
        provider.upload_layer_file_with_progress(layer_id, &tar_path, &idx_path, progress)?;

        if let Some(p) = progress {
            p.check_cancelled()?;
        }

        // 2. Query provider confirmation to establish verified remote durability
        if !provider.verify_remote_durability(layer_id)? {
            return Err(anyhow!(
                "Remote provider '{}' failed to confirm durable persistence of layer {}",
                provider.provider_name(),
                layer_id
            ));
        }

        // 3. Register durability in the local cache only for providers that confirm a
        // recoverable remote copy (not merely local persistence)
        if provider.confirms_cloud_durability() {
            if let Some(ref cache) = self.layer_cache() {
                cache.mark_remotely_durable(layer_id)?;
            }
        }
        Ok(())
    }

    /// Publish a view head to a remote provider adapter.
    pub fn sync_view_head_to_provider(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        validate_id("view name", view_name)?;
        let head = ViewHead::load(&self.vault_dir, view_name, &self.master_key)?;
        let head_bytes = head.encrypt_to_bytes(&self.master_key)?;
        let head_id = head.head_layer_id.as_deref().unwrap_or(view_name);
        provider.publish_view_head(view_name, head_id, &head_bytes)?;
        Ok(())
    }

    /// Register provider-confirmed remote durability for a layer after verifying with a provider.
    pub fn register_layer_remote_durability(
        &self,
        layer_id: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<()> {
        validate_id("layer id", layer_id)?;
        if !provider.verify_remote_durability(layer_id)? {
            return Err(anyhow!(
                "Cannot register remote durability for layer {layer_id}: provider '{}' did not confirm durability",
                provider.provider_name()
            ));
        }
        if !provider.confirms_cloud_durability() {
            return Err(anyhow!(
                "Cannot register remote durability for layer {layer_id}: provider '{}' only confirms local persistence",
                provider.provider_name()
            ));
        }
        if let Some(ref cache) = self.layer_cache() {
            cache.mark_remotely_durable(layer_id)?;
        }
        Ok(())
    }

    /// Discover all active DAG tips for a view published on the remote provider.
    ///
    /// Reads and authenticates all published heads under `heads/<view>/` using the vault's master key,
    /// verifies binding of each authenticated head to its published path ID (with genesis rule),
    /// fails closed if any listed head is missing or unreadable, evaluates parent references, and
    /// returns all heads that are not referenced as parents by any other head in the view.
    pub fn discover_remote_view_tips(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<Vec<(String, ViewHead)>> {
        discover_remote_view_tips_with_key(&self.master_key, view_name, provider)
    }

    /// Prune subsumed ancestor heads on the remote provider for a view.
    ///
    /// Validates the authenticated head DAG, verifies that each candidate head is a true ancestor
    /// of an active tip (and not an active tip itself), and deletes only heads that are verified
    /// subsumed by an active tip and not protected by an active, unexpired mount.
    pub fn prune_subsumed_heads(
        &self,
        view_name: &str,
        provider: &dyn crate::provider::RemoteStorageProvider,
    ) -> Result<usize> {
        prune_subsumed_heads_with_key(&self.master_key, view_name, provider)
    }

    /// Prove that `candidate_head` is an authenticated ancestor of `retained_tip_id` in `view_name`.
    /// Returns `SubsumptionProof` on success, or an error if ancestry cannot be verified.
    pub fn prove_subsumption(
        &self,
        view_name: &str,
        candidate_head: &str,
        retained_tip_id: &str,
    ) -> Result<crate::provider::SubsumptionProof> {
        let provider = self
            .remote_provider()
            .ok_or_else(|| anyhow!("Remote provider required to verify subsumption"))?;

        if candidate_head == retained_tip_id {
            return Err(anyhow!("Candidate cannot be its own retained tip"));
        }

        let head_ids = provider.list_view_heads(view_name)?;
        let mut heads_map = HashMap::new();
        for id in &head_ids {
            let bytes = provider
                .get_view_head_by_id(view_name, id)?
                .ok_or_else(|| anyhow!("Head '{id}' missing on remote provider"))?;
            let head = ViewHead::decrypt_from_bytes(&self.master_key, view_name, &bytes)?;
            heads_map.insert(id.clone(), head);
        }

        if !heads_map.contains_key(candidate_head) {
            return Err(anyhow!("Candidate head '{candidate_head}' not found on provider"));
        }
        if !heads_map.contains_key(retained_tip_id) {
            return Err(anyhow!("Retained tip '{retained_tip_id}' not found on provider"));
        }

        let mut visited = HashSet::new();
        let mut queue = vec![retained_tip_id.to_string()];
        let mut is_ancestor = false;
        while let Some(curr) = queue.pop() {
            if let Some(h) = heads_map.get(&curr) {
                for p in &h.parent_heads {
                    if p == candidate_head || h.head_layer_id.as_deref() == Some(candidate_head) {
                        is_ancestor = true;
                        break;
                    }
                    if visited.insert(p.clone()) {
                        queue.push(p.clone());
                    }
                }
            }
            if is_ancestor {
                break;
            }
        }

        if is_ancestor {
            Ok(crate::provider::SubsumptionProof::new(
                view_name,
                candidate_head,
                retained_tip_id,
            ))
        } else {
            Err(anyhow!(
                "Candidate '{candidate_head}' is not an ancestor of '{retained_tip_id}'"
            ))
        }
    }

    /// Inspect a TarFS backup directory (`tarfs.vault`, `heads/*`, `layers/*`, and
    /// `backups/backup_*.json`) without requiring decryption keys.
    ///
    /// Note: Unkeyed inspection validates `tarfs.vault` header structure and enumerates on-disk
    /// files, but cannot cryptographically authenticate encrypted heads/layers or unsigned
    /// `backup_*.json` manifest claims (`manifest_authenticated = false`).
    pub fn inspect_backup(backup_dir: &Path) -> Result<crate::types::BackupInspectionReport> {
        let vault_path = backup_dir.join("tarfs.vault");
        let header = tarfs_crypto::VaultHeader::load_from_file(&vault_path)
            .with_context(|| format!("Failed to load or validate backup vault header {:?}", vault_path))?;

        let mut views = Vec::new();
        let heads_dir = backup_dir.join("heads");
        if heads_dir.is_dir() {
            for entry in std::fs::read_dir(&heads_dir)
                .with_context(|| format!("Failed to read backup heads directory {:?}", heads_dir))?
            {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if let Some(view_name) = fname.strip_suffix(".head.enc") {
                    validate_id("view name", view_name)?;
                    views.push(view_name.to_string());
                }
            }
        }
        views.sort();

        let mut tar_ids = HashSet::new();
        let mut idx_ids = HashSet::new();
        let layers_dir = backup_dir.join("layers");
        if layers_dir.is_dir() {
            for entry in std::fs::read_dir(&layers_dir)
                .with_context(|| format!("Failed to read backup layers directory {:?}", layers_dir))?
            {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if let Some(lid) = fname.strip_suffix(".tar") {
                    validate_id("layer id", lid)?;
                    tar_ids.insert(lid.to_string());
                } else if let Some(lid) = fname.strip_suffix(".idx.enc") {
                    validate_id("layer id", lid)?;
                    idx_ids.insert(lid.to_string());
                }
            }
        }
        let layer_count = tar_ids.len();
        let has_complete_layer_pairs = tar_ids == idx_ids;

        let mut untrusted_manifest_timestamp: Option<String> = None;
        let mut untrusted_manifest_layer_count: Option<usize> = None;
        let backups_dir = backup_dir.join("backups");
        if backups_dir.is_dir() {
            for entry in std::fs::read_dir(&backups_dir)
                .with_context(|| format!("Failed to read backup manifests directory {:?}", backups_dir))?
            {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if fname.starts_with("backup_") && fname.ends_with(".json") {
                    let data = std::fs::read(entry.path())?;
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&data) {
                        let ts = val
                            .get("timestamp")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let vl = val
                            .get("verified_layers")
                            .and_then(|v| v.as_u64())
                            .map(|n| n as usize);
                        let is_newer = match (&untrusted_manifest_timestamp, &ts) {
                            (None, Some(_)) => true,
                            (Some(prev), Some(curr)) => curr > prev,
                            _ => false,
                        };
                        if is_newer {
                            untrusted_manifest_timestamp = ts;
                            untrusted_manifest_layer_count = vl;
                        }
                    }
                }
            }
        }

        Ok(crate::types::BackupInspectionReport {
            backup_dir: backup_dir.to_path_buf(),
            vault_id: header.vault_id,
            views,
            layer_count,
            has_complete_layer_pairs,
            manifest_authenticated: false,
            untrusted_manifest_layer_count,
            untrusted_manifest_timestamp,
        })
    }

    /// Restore a verified TarFS backup directory into `target_vault_dir`, and optionally
    /// publish `tarfs.vault`, `layers/*`, and `heads/*` to `remote_provider` (Mode A or Mode B).
    pub fn restore_backup_to_target(
        backup_dir: &Path,
        target_vault_dir: &Path,
        master_key: &MasterKey,
        remote_provider: Option<&dyn crate::provider::RemoteStorageProvider>,
        overwrite_allow: bool,
    ) -> Result<crate::types::RestoreReport> {
        let src_vault = backup_dir.join("tarfs.vault");
        let header = tarfs_crypto::VaultHeader::load_from_file(&src_vault)
            .with_context(|| format!("Failed to load backup vault header {:?}", src_vault))?;
        let vault_bytes = std::fs::read(&src_vault)?;

        let dst_vault = target_vault_dir.join("tarfs.vault");
        if !overwrite_allow && dst_vault.exists() {
            return Err(anyhow!(
                "Target vault directory {:?} already contains tarfs.vault (pass overwrite_allow=true to overwrite)",
                target_vault_dir
            ));
        }

        // 1. Authenticate all backup heads, compute their full reachable DAG + cross-layer
        //    blob closure, and cryptographically verify every required layer BEFORE writing anything.
        let mut verified_heads: Vec<(String, ViewHead, Vec<u8>)> = Vec::new();
        let src_heads_dir = backup_dir.join("heads");
        if src_heads_dir.is_dir() {
            for entry in std::fs::read_dir(&src_heads_dir)? {
                let entry = entry?;
                let fname = entry.file_name().to_string_lossy().to_string();
                if let Some(view_name) = fname.strip_suffix(".head.enc") {
                    validate_id("view name", view_name)?;
                    let head = ViewHead::load(backup_dir, view_name, master_key)
                        .with_context(|| format!("Failed to authenticate backup head '{view_name}'"))?;
                    let bytes = std::fs::read(entry.path())?;
                    verified_heads.push((view_name.to_string(), head, bytes));
                }
            }
        }
        verified_heads.sort_by(|a, b| a.0.cmp(&b.0));

        let head_ids: Vec<String> = verified_heads
            .iter()
            .filter_map(|(_, h, _)| h.head_layer_id.clone())
            .collect();
        let mut required_layers = std::collections::BTreeSet::new();
        if !head_ids.is_empty() {
            let dag = LayerDag::load_reachable_with_cache(backup_dir, master_key, &head_ids, None)
                .with_context(|| "Backup restore failed verifying reachable layer DAG closure")?;
            for (lid, idx) in &dag.layers {
                required_layers.insert(lid.clone());
                for entry in &idx.entries {
                    if !entry.blob_layer_id.is_empty() {
                        required_layers.insert(entry.blob_layer_id.clone());
                    }
                }
            }
        }

        let src_layers_dir = backup_dir.join("layers");
        let layer_ids: Vec<String> = required_layers.into_iter().collect();
        for lid in &layer_ids {
            validate_id("layer id", lid)?;
            let tar_path = src_layers_dir.join(format!("{lid}.tar"));
            let idx_path = src_layers_dir.join(format!("{lid}.idx.enc"));
            if !tar_path.is_file() {
                return Err(anyhow!(
                    "Backup restore failed: missing required layer archive {:?}",
                    tar_path
                ));
            }
            if !idx_path.is_file() {
                return Err(anyhow!(
                    "Backup restore failed: missing required layer index {:?}",
                    idx_path
                ));
            }
            load_layer_index_with_recovery(backup_dir, master_key, lid)
                .with_context(|| format!("Backup restore failed verifying index for '{lid}'"))?;
            tarfs_tar::rebuild_index_from_tar(backup_dir, master_key, lid)
                .with_context(|| format!("Backup restore failed verifying tar for '{lid}'"))?;
        }

        // 2. Materialize verified backup into target_vault_dir atomically.
        create_dir_all_private(target_vault_dir)?;
        create_dir_all_private(&target_vault_dir.join("layers"))?;
        create_dir_all_private(&target_vault_dir.join("heads"))?;
        create_dir_all_private(&target_vault_dir.join("backups"))?;

        atomic_write(&dst_vault, &vault_bytes)?;

        for lid in &layer_ids {
            for ext in ["tar", "idx.enc"] {
                let src_file = src_layers_dir.join(format!("{lid}.{ext}"));
                if src_file.is_file() {
                    let dst_file = target_vault_dir.join("layers").join(format!("{lid}.{ext}"));
                    let tmp_dst = temp_sibling(&dst_file);
                    let res = (|| -> Result<()> {
                        std::fs::copy(&src_file, &tmp_dst)?;
                        commit_temp(&tmp_dst, &dst_file, true)?;
                        Ok(())
                    })();
                    cleanup_on_err(res, &[&tmp_dst])?;
                }
            }
        }

        let mut restored_views = Vec::new();
        for (view_name, _head, bytes) in &verified_heads {
            let dst_head = target_vault_dir.join("heads").join(format!("{view_name}.head.enc"));
            atomic_write(&dst_head, bytes)?;
            restored_views.push(view_name.clone());
        }

        let src_backups_dir = backup_dir.join("backups");
        if src_backups_dir.is_dir() {
            for entry in std::fs::read_dir(&src_backups_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_file() {
                    let bytes = std::fs::read(entry.path())?;
                    atomic_write(&target_vault_dir.join("backups").join(entry.file_name()), &bytes)?;
                }
            }
        }

        if overwrite_allow {
            let keep_views: HashSet<&str> =
                restored_views.iter().map(|s| s.as_str()).collect();
            let dst_heads_dir = target_vault_dir.join("heads");
            if dst_heads_dir.is_dir() {
                for entry in std::fs::read_dir(&dst_heads_dir)? {
                    let entry = entry?;
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let keep = fname
                        .strip_suffix(".head.enc")
                        .is_some_and(|v| keep_views.contains(v));
                    if !keep && entry.file_type()?.is_file() {
                        std::fs::remove_file(entry.path())?;
                    }
                }
            }

            let keep_layers: HashSet<&str> = layer_ids.iter().map(|s| s.as_str()).collect();
            let dst_layers_dir = target_vault_dir.join("layers");
            if dst_layers_dir.is_dir() {
                for entry in std::fs::read_dir(&dst_layers_dir)? {
                    let entry = entry?;
                    let fname = entry.file_name().to_string_lossy().to_string();
                    let lid_opt = fname
                        .strip_suffix(".tar")
                        .or_else(|| fname.strip_suffix(".idx.enc"));
                    let keep = lid_opt.is_some_and(|l| keep_layers.contains(l));
                    if !keep && entry.file_type()?.is_file() {
                        std::fs::remove_file(entry.path())?;
                    }
                }
            }

            let dst_stash_dir = target_vault_dir.join("stash");
            if dst_stash_dir.exists() {
                std::fs::remove_dir_all(&dst_stash_dir)?;
            }
        }

        // 3. Optionally publish to active Mode A or Mode B remote provider.
        let mut published_to_remote = false;
        if let Some(provider) = remote_provider {
            provider.upload_vault_header(&vault_bytes)?;
            for lid in &layer_ids {
                let tar_path = src_layers_dir.join(format!("{lid}.tar"));
                let idx_path = src_layers_dir.join(format!("{lid}.idx.enc"));
                provider.upload_layer_file(lid, &tar_path, &idx_path)?;
                if !provider.verify_remote_durability(lid)? {
                    return Err(anyhow!(
                        "Remote provider '{}' failed to confirm durability for restored layer '{}'",
                        provider.provider_name(),
                        lid
                    ));
                }
            }
            for (view_name, head, _bytes) in &verified_heads {
                let head_id = head.head_layer_id.as_deref().unwrap_or(view_name.as_str());
                let head_bytes = head.encrypt_to_bytes(master_key)?;
                provider.publish_view_head(view_name, head_id, &head_bytes)?;
            }
            published_to_remote = true;
        }

        Ok(crate::types::RestoreReport {
            vault_id: header.vault_id,
            target_vault_dir: target_vault_dir.to_path_buf(),
            restored_views,
            restored_layers: layer_ids.len(),
            published_to_remote,
        })
    }
}

pub(crate) fn discover_remote_view_tips_with_key(
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
) -> Result<Vec<(String, ViewHead)>> {
    validate_id("view name", view_name)?;
    let head_ids = provider.list_view_heads(view_name)?;
    if head_ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut heads_map: HashMap<String, ViewHead> = HashMap::new();
    let mut parent_set: HashSet<String> = HashSet::new();

    for id in &head_ids {
        let bytes = provider.get_view_head_by_id(view_name, id)?.ok_or_else(|| {
            anyhow::Error::from(crate::provider::RemoteStorageError::Integrity(format!(
                "Listed head '{id}' for view '{view_name}' is missing or unreadable on remote provider"
            )))
        })?;
        let head = ViewHead::decrypt_from_bytes(master_key, view_name, &bytes).map_err(|e| {
            anyhow::Error::from(crate::provider::RemoteStorageError::Integrity(format!(
                "Failed to authenticate view head '{id}' for view '{view_name}': {e:#}"
            )))
        })?;

        let expected_id = head.head_layer_id.as_deref().unwrap_or(view_name);
        if expected_id != id {
            let is_genesis_alias =
                head.head_layer_id.is_none() && (id == "genesis" || id == view_name);
            if !is_genesis_alias {
                return Err(anyhow::Error::from(crate::provider::RemoteStorageError::Integrity(format!(
                    "View head ID mismatch: remote file is '{id}.head' but decrypted head declares layer '{:?}' for view '{view_name}'",
                    head.head_layer_id
                ))));
            }
        }

        for p in &head.parent_heads {
            parent_set.insert(p.clone());
        }
        heads_map.insert(id.clone(), head);
    }

    let mut active_tips = Vec::new();
    for (id, head) in heads_map {
        let is_parent = parent_set.contains(&id)
            || head
                .head_layer_id
                .as_ref()
                .map(|lid| parent_set.contains(lid))
                .unwrap_or(false);
        if !is_parent {
            active_tips.push((id, head));
        }
    }

    // Once any non-empty head exists, empty genesis heads (head_layer_id == None) are
    // implicitly subsumed and must not be treated as a diverged sibling tip.
    if active_tips.iter().any(|(_, h)| h.head_layer_id.is_some()) {
        active_tips.retain(|(_, h)| h.head_layer_id.is_some());
    }

    active_tips.sort_by(|a, b| {
        b.1.generation
            .cmp(&a.1.generation)
            .then_with(|| b.1.updated_at.cmp(&a.1.updated_at))
    });
    Ok(active_tips)
}

pub(crate) fn prune_subsumed_heads_with_key(
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
) -> Result<usize> {
    validate_id("view name", view_name)?;
    let head_ids = provider.list_view_heads(view_name)?;
    if head_ids.len() <= 1 {
        return Ok(0);
    }

    let mut heads_map: HashMap<String, ViewHead> = HashMap::new();
    for id in &head_ids {
        let Some(bytes) = provider.get_view_head_by_id(view_name, id)? else {
            continue;
        };
        let head = ViewHead::decrypt_from_bytes(master_key, view_name, &bytes)?;
        heads_map.insert(id.clone(), head);
    }

    let active_tips = discover_remote_view_tips_with_key(master_key, view_name, provider)?;
    if active_tips.is_empty() {
        return Ok(0);
    }
    let active_tip_ids: HashSet<String> = active_tips.iter().map(|(id, _)| id.clone()).collect();
    let primary_non_empty_tip = active_tips
        .iter()
        .find(|(_, h)| h.head_layer_id.is_some())
        .map(|(id, _)| id.clone());

    let mut remaining: HashSet<String> = head_ids.iter().cloned().collect();
    let mut pruned = 0usize;
    loop {
        let mut made_progress = false;
        let snapshot_remaining: Vec<String> = remaining.iter().cloned().collect();
        for candidate_id in snapshot_remaining {
            if active_tip_ids.contains(&candidate_id) {
                continue;
            }
            let Some(candidate_head) = heads_map.get(&candidate_id) else {
                continue;
            };

            // Bridge-preservation invariant (bottom-up pruning):
            // Never delete a subsumed head while any of its own parent_heads still exist on the
            // remote (e.g., pinned by an active mount). Otherwise deleting the intermediate bridge
            // breaks the parent_heads chain and turns the older pinned head into a phantom active tip.
            let has_remaining_parent = candidate_head.parent_heads.iter().any(|p| {
                p != &candidate_id
                    && (remaining.contains(p)
                        || remaining.iter().any(|rid| {
                            rid != &candidate_id
                                && heads_map
                                    .get(rid)
                                    .and_then(|h| h.head_layer_id.as_deref())
                                    == Some(p.as_str())
                        }))
            });
            if has_remaining_parent {
                continue;
            }

            let retained_tip_opt = if candidate_head.head_layer_id.is_none() {
                primary_non_empty_tip.clone()
            } else {
                active_tips.iter().find_map(|(tip_id, _)| {
                    let mut visited = HashSet::new();
                    let mut queue = vec![tip_id.clone()];
                    while let Some(curr) = queue.pop() {
                        if let Some(h) = heads_map.get(&curr) {
                            for p in &h.parent_heads {
                                if p == &candidate_id
                                    || candidate_head.head_layer_id.as_deref() == Some(p.as_str())
                                {
                                    return Some(tip_id.clone());
                                }
                                if visited.insert(p.clone()) {
                                    queue.push(p.clone());
                                }
                            }
                        }
                    }
                    None
                })
            };

            if let Some(retained_tip_id) = retained_tip_opt {
                let proof = crate::provider::SubsumptionProof::new(
                    view_name,
                    &candidate_id,
                    &retained_tip_id,
                );
                if provider.trim_subsumed_head(view_name, &candidate_id, &retained_tip_id, &proof)? {
                    remaining.remove(&candidate_id);
                    pruned += 1;
                    made_progress = true;
                }
            }
        }
        if !made_progress {
            break;
        }
    }
    Ok(pruned)
}

pub(crate) fn verify_view_in_sync(
    vault_dir: &Path,
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
) -> Result<()> {
    validate_id("view name", view_name)?;
    let head_path = vault_dir.join("heads").join(format!("{view_name}.head.enc"));
    let local_hid = if head_path.exists() {
        ViewHead::load(vault_dir, view_name, master_key)?.head_layer_id
    } else {
        None
    };

    let remote_tips = discover_remote_view_tips_with_key(master_key, view_name, provider)
        .with_context(|| {
            format!(
                "Cannot verify remote sync status for view '{view_name}': remote provider unreachable or unreadable"
            )
        })?;

    if remote_tips.len() > 1 {
        let tip_ids: Vec<&str> = remote_tips.iter().map(|(id, _)| id.as_str()).collect();
        return Err(anyhow!(
            "View '{view_name}' is out of sync: remote has {} diverged active tips {:?}; resolve or re-pull before continuing",
            remote_tips.len(),
            tip_ids
        ));
    }

    let remote_hid = remote_tips
        .first()
        .and_then(|(_, vh)| vh.head_layer_id.clone());

    if local_hid != remote_hid {
        return Err(anyhow!(
            "View '{view_name}' is out of sync with remote (local head: {:?}, remote head: {:?}); sync or re-pull from cloud before continuing",
            local_hid,
            remote_hid
        ));
    }
    Ok(())
}

pub(crate) fn verify_view_in_sync_for_snapshot(
    vault_dir: &Path,
    master_key: &MasterKey,
    view_name: &str,
    provider: &dyn crate::provider::RemoteStorageProvider,
    pending_merge_parent: Option<&str>,
) -> Result<()> {
    validate_id("view name", view_name)?;
    let head_path = vault_dir.join("heads").join(format!("{view_name}.head.enc"));
    let local_hid = if head_path.exists() {
        ViewHead::load(vault_dir, view_name, master_key)?.head_layer_id
    } else {
        None
    };

    let remote_tips = discover_remote_view_tips_with_key(master_key, view_name, provider)
        .with_context(|| {
            format!(
                "Cannot verify remote sync status for view '{view_name}': remote provider unreachable or unreadable"
            )
        })?;

    if remote_tips.len() > 1 {
        // Allow committing a merge snapshot that resolves one of the remote tips.
        if let Some(mp) = pending_merge_parent {
            if remote_tips
                .iter()
                .any(|(tid, vh)| tid == mp || vh.head_layer_id.as_deref() == Some(mp))
            {
                return Ok(());
            }
        }
        let tip_ids: Vec<&str> = remote_tips.iter().map(|(id, _)| id.as_str()).collect();
        return Err(anyhow!(
            "View '{view_name}' is out of sync: remote has {} diverged active tips {:?}; merge or re-pull before snapshotting",
            remote_tips.len(),
            tip_ids
        ));
    }

    let remote_hid = remote_tips
        .first()
        .and_then(|(_, vh)| vh.head_layer_id.clone());

    if local_hid != remote_hid {
        if let (Some(mp), Some(ref rh)) = (pending_merge_parent, &remote_hid) {
            if mp == rh {
                return Ok(());
            }
        }
        return Err(anyhow!(
            "View '{view_name}' is out of sync with remote (local head: {:?}, remote head: {:?}); merge, save as a new view, or re-pull from cloud before snapshotting",
            local_hid,
            remote_hid
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn upload_missing_local_dag_layers_with_progress(
    vault_dir: &Path,
    master_key: &MasterKey,
    view_name: &str,
    head_id: &str,
    layer_cache: Option<&tarfs_tar::LayerCache>,
    provider: &dyn crate::provider::RemoteStorageProvider,
    progress: Option<&crate::provider::TaskProgress>,
    start_pct: u8,
    end_pct: u8,
) -> Result<()> {
    let dag = LayerDag::load_reachable_with_cache(vault_dir, master_key, &[head_id.to_string()], layer_cache)?;
    let layers_dir = vault_dir.join("layers");
    let order = dag.topological_order(head_id)?;
    let total = order.len().max(1);
    let span = end_pct.saturating_sub(start_pct) as usize;
    for (i, lid) in order.into_iter().enumerate() {
        if let Some(p) = progress {
            p.check_cancelled("Layer upload")?;
        }
        if provider.verify_remote_durability(&lid)? {
            continue;
        }
        let tar_path = layers_dir.join(format!("{lid}.tar"));
        let idx_path = layers_dir.join(format!("{lid}.idx.enc"));
        if tar_path.is_file() && idx_path.is_file() {
            let layer_start = start_pct.saturating_add(((i * span) / total) as u8);
            let layer_end = start_pct.saturating_add((((i + 1) * span) / total) as u8);
            let tp = progress.map(|p| p.transfer_progress(layer_start, layer_end, "Uploading layers"));
            provider.upload_layer_file_with_progress(&lid, &tar_path, &idx_path, tp.as_ref())?;
            if let Some(p) = progress {
                p.check_cancelled("Layer upload")?;
            }
            if !provider.verify_remote_durability(&lid)? {
                return Err(anyhow!(
                    "Remote provider '{}' failed to confirm durable persistence of layer {lid}",
                    provider.provider_name()
                ));
            }
            if provider.confirms_cloud_durability() {
                if let Some(cache) = layer_cache {
                    cache.mark_remotely_durable(&lid)?;
                }
            }
        } else {
            return Err(anyhow!(
                "Cannot sync local layer '{lid}' for view '{view_name}': local layer files are missing"
            ));
        }
    }
    Ok(())
}
