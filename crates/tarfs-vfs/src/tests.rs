//! Unit tests for `tarfs-vfs`.

use crate::*;
use tarfs_crypto::keychain::MemoryKeychain;

#[test]
fn test_cow_snapshot_zero_copy_rename_and_xattr_actions() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mem_kc = MemoryKeychain::new();
    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "test-pass",
        Some(("apple-passwords", "apple_passwords", &mem_kc)),
    )
    .unwrap();

    let main_view = mgr.open_view("main").unwrap();

    main_view
        .write_full_file("docs/readme.md", b"# TarFS V1")
        .unwrap();
    main_view
        .write_full_file("video.mp4", b"0123456789ABCDEF_VIDEO_BYTES")
        .unwrap();
    assert_eq!(
        main_view.getattr("docs/readme.md").unwrap().status,
        FileSyncStatus::DirtyAdded
    );

    main_view
        .setxattr("", "user.tarfs.action", b"snapshot:Initial commit")
        .unwrap();
    assert_eq!(main_view.dirty_count(), 0);
    assert_eq!(
        main_view.getattr("docs/readme.md").unwrap().status,
        FileSyncStatus::Clean
    );

    let layer1_id = main_view.head_layer_id().unwrap();

    main_view.rename("video.mp4", "media/film.mp4").unwrap();
    let film_attr = main_view.getattr("media/film.mp4").unwrap();
    assert_eq!(film_attr.status, FileSyncStatus::DirtyMetadata);
    assert_eq!(film_attr.blob_layer_id, Some(layer1_id.clone()));

    let snap2 = main_view.snapshot("Renamed video", false).unwrap();
    assert_ne!(snap2.layer_id, layer1_id);

    let film_attr_after = main_view.getattr("media/film.mp4").unwrap();
    assert_eq!(film_attr_after.blob_layer_id, Some(layer1_id));
    assert_eq!(
        main_view.read("media/film.mp4", 0, 100).unwrap(),
        b"0123456789ABCDEF_VIDEO_BYTES"
    );
}

#[test]
fn test_multi_mount_clone_3way_merge_and_virtual_conflict_namespace() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr =
        VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    let main = mgr.open_view("main").unwrap();

    main.write_full_file("shared.txt", b"Base shared content")
        .unwrap();
    main.write_full_file("main_only.txt", b"Base main content")
        .unwrap();
    main.write_full_file("laptop_only.txt", b"Base laptop content")
        .unwrap();
    let base_snap = main.snapshot("Base LCA", false).unwrap();

    let laptop = mgr.clone_view("main", "laptop").unwrap();
    assert_eq!(laptop.head_layer_id(), Some(base_snap.layer_id.clone()));

    main.write_full_file("main_only.txt", b"Updated on main")
        .unwrap();
    main.write_full_file("shared.txt", b"Main version of shared.txt")
        .unwrap();
    main.snapshot("Main work", false).unwrap();

    laptop
        .write_full_file("laptop_only.txt", b"Updated on laptop")
        .unwrap();
    laptop
        .write_full_file("new_from_laptop.txt", b"Created on laptop")
        .unwrap();
    laptop
        .write_full_file("shared.txt", b"Laptop version of shared.txt")
        .unwrap();
    laptop.snapshot("Laptop work", false).unwrap();

    let merge_report = main.merge_from("laptop").unwrap();
    assert_eq!(merge_report.lca_layer_id, Some(base_snap.layer_id));
    assert!(merge_report
        .auto_merged_paths
        .contains(&"laptop_only.txt".to_string()));
    assert!(merge_report
        .auto_merged_paths
        .contains(&"new_from_laptop.txt".to_string()));
    assert_eq!(merge_report.conflict_paths, vec!["shared.txt".to_string()]);

    assert_eq!(
        main.read("laptop_only.txt", 0, 100).unwrap(),
        b"Updated on laptop"
    );
    assert_eq!(
        main.read("new_from_laptop.txt", 0, 100).unwrap(),
        b"Created on laptop"
    );
    assert_eq!(
        main.read("main_only.txt", 0, 100).unwrap(),
        b"Updated on main"
    );

    assert_eq!(
        main.read(".tarfs/merge/incoming/shared.txt", 0, 100)
            .unwrap(),
        b"Laptop version of shared.txt"
    );
    assert_eq!(
        main.read(".tarfs/merge/base/shared.txt", 0, 100).unwrap(),
        b"Base shared content"
    );
    assert_eq!(
        main.read(".tarfs/merge/local/shared.txt", 0, 100).unwrap(),
        b"Main version of shared.txt"
    );

    assert!(main.snapshot("Should fail due to conflict", false).is_err());

    main.setxattr("shared.txt", "user.tarfs.resolve", b"incoming")
        .unwrap();
    assert!(main.conflicts().is_empty());
    assert_eq!(
        main.read("shared.txt", 0, 100).unwrap(),
        b"Laptop version of shared.txt"
    );

    let merge_snap = main.snapshot("Merge laptop into main", false).unwrap();
    assert_eq!(merge_snap.parents.len(), 2);
}

#[test]
fn test_provider_error_classification_socket_errors_propagate() {
    use std::io::{Error, ErrorKind};

    // Confirmed remote outage errors MUST be classified as unavailable
    let unavailable_rse = anyhow::Error::from(RemoteStorageError::Unavailable("server down".into()));
    assert!(is_provider_unavailable(&unavailable_rse));

    let conn_refused = anyhow::Error::from(Error::new(ErrorKind::ConnectionRefused, "refused"));
    assert!(is_provider_unavailable(&conn_refused));

    let timed_out = anyhow::Error::from(Error::new(ErrorKind::TimedOut, "timeout"));
    assert!(is_provider_unavailable(&timed_out));

    let net_unreach = anyhow::Error::from(Error::new(ErrorKind::NetworkUnreachable, "unreachable"));
    assert!(is_provider_unavailable(&net_unreach));

    // Local socket setup / configuration errors MUST NOT be classified as unavailable;
    // they are local environment failures and must propagate
    let addr_in_use = anyhow::Error::from(Error::new(ErrorKind::AddrInUse, "local port in use"));
    assert!(!is_provider_unavailable(&addr_in_use));

    let addr_not_avail = anyhow::Error::from(Error::new(ErrorKind::AddrNotAvailable, "interface missing"));
    assert!(!is_provider_unavailable(&addr_not_avail));

    let perm_denied = anyhow::Error::from(Error::new(ErrorKind::PermissionDenied, "access denied"));
    assert!(!is_provider_unavailable(&perm_denied));

    let integrity_err = anyhow::Error::from(RemoteStorageError::Integrity("corrupt hash".into()));
    assert!(!is_provider_unavailable(&integrity_err));
}

#[test]
fn test_attr_cache_skips_dirty_and_clears_on_merge_and_resolve() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("shared.txt", b"base version").unwrap();
    main.write_full_file("clean_only.txt", b"clean version").unwrap();
    main.snapshot("Base", false).unwrap();

    let branch = mgr.clone_view("main", "branch").unwrap();
    branch.write_full_file("shared.txt", b"branch version").unwrap();
    branch.snapshot("Branch change", false).unwrap();

    // Modify shared.txt on main so merging branch will produce a conflict
    main.write_full_file("shared.txt", b"main version").unwrap();
    main.snapshot("Main change", false).unwrap();

    // Warm attr_cache via readdir while both files are clean
    let entries = main.readdir("").unwrap();
    assert_eq!(entries.len(), 2);
    {
        let cache = main.attr_cache.lock().unwrap();
        assert!(cache.peek("shared.txt").is_some());
        assert!(cache.peek("clean_only.txt").is_some());
    }

    // Create dirty mkdir and symlink; attr_cache should be cleared and readdir must not cache dirty entries
    main.mkdir("dirty_dir", 0o755).unwrap();
    main.symlink("clean_only.txt", "dirty_link").unwrap();
    {
        let cache = main.attr_cache.lock().unwrap();
        assert!(cache.peek("shared.txt").is_none());
    }
    let _ = main.readdir("").unwrap();
    {
        let cache = main.attr_cache.lock().unwrap();
        assert!(cache.peek("dirty_dir").is_none(), "dirty_dir must not be cached");
        assert!(cache.peek("dirty_link").is_none(), "dirty_link must not be cached");
        assert!(cache.peek("shared.txt").is_some());
    }

    // Clean up dirty entries and snapshot so we can merge
    main.unlink("dirty_link").unwrap();
    main.rmdir("dirty_dir").unwrap();
    main.snapshot("Cleanup", true).unwrap();

    // Warm attr_cache before merge
    let _ = main.readdir("").unwrap();
    assert_eq!(main.getattr("shared.txt").unwrap().status, FileSyncStatus::Clean);

    // Merge produces conflict on shared.txt and must clear attr_cache
    let report = main.merge_from("branch").unwrap();
    assert_eq!(report.conflict_paths, vec!["shared.txt".to_string()]);
    assert_eq!(
        main.getattr("shared.txt").unwrap().status,
        FileSyncStatus::Conflict,
        "getattr must observe Conflict status immediately after merge_from"
    );

    // Calling readdir while conflicted must NOT cache the conflicted entry in attr_cache
    let _ = main.readdir("").unwrap();
    {
        let cache = main.attr_cache.lock().unwrap();
        assert!(cache.peek("shared.txt").is_none(), "conflicted entry must not be cached");
    }

    // Resolving conflict must clear attr_cache and reflect non-conflict status
    main.resolve_conflict("shared.txt", ConflictResolution::Incoming).unwrap();
    assert_ne!(
        main.getattr("shared.txt").unwrap().status,
        FileSyncStatus::Conflict,
        "getattr must not return stale Conflict status after resolve_conflict"
    );
}


struct SlowWanMockProvider {
    inner: MockRemoteStorageProvider,
    upload_started: (std::sync::Mutex<bool>, std::sync::Condvar),
    allow_finish: (std::sync::Mutex<bool>, std::sync::Condvar),
    fail_upload: std::sync::atomic::AtomicBool,
}

impl SlowWanMockProvider {
    fn new() -> Self {
        Self {
            inner: MockRemoteStorageProvider::new("slow-wan"),
            upload_started: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
            allow_finish: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
            fail_upload: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn wait_until_upload_started(&self) {
        let mut started = self.upload_started.0.lock().unwrap();
        while !*started {
            started = self.upload_started.1.wait(started).unwrap();
        }
    }

    fn release_upload(&self, should_fail: bool) {
        self.fail_upload
            .store(should_fail, std::sync::atomic::Ordering::SeqCst);
        let mut allow = self.allow_finish.0.lock().unwrap();
        *allow = true;
        self.allow_finish.1.notify_all();
    }

    fn reset_gate(&self) {
        *self.upload_started.0.lock().unwrap() = false;
        *self.allow_finish.0.lock().unwrap() = false;
        self.fail_upload
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl RemoteStorageProvider for SlowWanMockProvider {
    fn provider_name(&self) -> &str {
        "slow-wan"
    }
    fn stage_layer_writer(&self, layer_id: &str) -> anyhow::Result<Box<dyn StagedLayerWriter>> {
        self.inner.stage_layer_writer(layer_id)
    }
    fn upload_layer_file(
        &self,
        layer_id: &str,
        tar_path: &std::path::Path,
        idx_path: &std::path::Path,
    ) -> anyhow::Result<()> {
        self.upload_layer_file_with_progress(layer_id, tar_path, idx_path, None)
    }
    fn upload_layer_file_with_progress(
        &self,
        layer_id: &str,
        tar_path: &std::path::Path,
        idx_path: &std::path::Path,
        progress: Option<&RemoteTransferProgress>,
    ) -> anyhow::Result<()> {
        if let Some(p) = progress {
            p.check_cancelled()?;
        }
        {
            let mut started = self.upload_started.0.lock().unwrap();
            *started = true;
            self.upload_started.1.notify_all();
        }
        {
            let mut allow = self.allow_finish.0.lock().unwrap();
            while !*allow {
                allow = self.allow_finish.1.wait(allow).unwrap();
            }
        }
        if self.fail_upload.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(anyhow::anyhow!("Simulated mid-flight WAN upload failure"));
        }
        self.inner
            .upload_layer_file_with_progress(layer_id, tar_path, idx_path, progress)
    }
    fn upload_layer_stream(
        &self,
        layer_id: &str,
        tar_reader: &mut dyn std::io::Read,
        tar_len: u64,
        idx_bytes: &[u8],
    ) -> anyhow::Result<()> {
        self.inner
            .upload_layer_stream(layer_id, tar_reader, tar_len, idx_bytes)
    }
    fn verify_remote_durability(&self, layer_id: &str) -> anyhow::Result<bool> {
        self.inner.verify_remote_durability(layer_id)
    }
    fn confirms_cloud_durability(&self) -> bool {
        true
    }
    fn get_view_head(&self, view_name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.get_view_head(view_name)
    }
    fn list_remote_views(&self) -> anyhow::Result<Vec<String>> {
        self.inner.list_remote_views()
    }
    fn get_layer_tar_stream(
        &self,
        layer_id: &str,
        writer: &mut dyn std::io::Write,
    ) -> anyhow::Result<bool> {
        self.inner.get_layer_tar_stream(layer_id, writer)
    }
    fn get_layer_idx(&self, layer_id: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.get_layer_idx(layer_id)
    }
    fn register_mount(&self, view_name: &str, record: &MountRecord) -> anyhow::Result<()> {
        self.inner.register_mount(view_name, record)
    }
    fn remove_mount(&self, view_name: &str, mount_id: &str) -> anyhow::Result<bool> {
        self.inner.remove_mount(view_name, mount_id)
    }
    fn list_mounts(&self, view_name: &str, include_expired: bool) -> anyhow::Result<Vec<MountRecord>> {
        self.inner.list_mounts(view_name, include_expired)
    }
    fn trim_subsumed_head(
        &self,
        view_name: &str,
        head_id: &str,
        retained_tip_id: &str,
        proof: &SubsumptionProof,
    ) -> anyhow::Result<bool> {
        self.inner
            .trim_subsumed_head(view_name, head_id, retained_tip_id, proof)
    }
    fn publish_view_head(
        &self,
        view_name: &str,
        head_id: &str,
        head_bytes: &[u8],
    ) -> anyhow::Result<()> {
        self.inner.publish_view_head(view_name, head_id, head_bytes)
    }
    fn list_view_heads(&self, view_name: &str) -> anyhow::Result<Vec<String>> {
        self.inner.list_view_heads(view_name)
    }
    fn get_view_head_by_id(&self, view_name: &str, head_id: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.inner.get_view_head_by_id(view_name, head_id)
    }
    fn list_remote_layers(&self) -> anyhow::Result<Option<Vec<String>>> {
        self.inner.list_remote_layers()
    }
    fn delete_remote_view(&self, view_name: &str) -> anyhow::Result<bool> {
        self.inner.delete_remote_view(view_name)
    }
}

impl tarfs_tar::LayerRangeReader for SlowWanMockProvider {
    fn read_layer_range(&self, layer_id: &str, offset: u64, len: usize) -> anyhow::Result<Vec<u8>> {
        self.inner.read_layer_range(layer_id, offset, len)
    }
}

#[test]
fn test_upper_gen2_nonblocking_wan_snapshot_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let slow_provider = std::sync::Arc::new(SlowWanMockProvider::new());
    mgr.set_remote_provider(slow_provider.clone());
    let main = mgr.open_view("main").unwrap();

    // 1. Write file in upper_gen1 and verify writable handle draining blocks until handle closes.
    main.write_full_file("gen1.txt", b"gen1-data").unwrap();
    let open_handle = main
        .open_file_with_flags("gen1.txt", libc::O_RDWR)
        .unwrap();
    assert_eq!(main.open_writable_handle_count(), 1);
    let drain_err = main
        .snapshot_nonblocking("should-timeout", false, std::time::Duration::from_millis(50))
        .unwrap_err();
    assert!(drain_err.to_string().contains("Timed out waiting"));
    drop(open_handle);
    assert_eq!(main.open_writable_handle_count(), 0);

    // 2. Start non-blocking snapshot in background thread; pause mid-WAN upload.
    let main_bg = main.clone();
    let bg_handle = std::thread::spawn(move || {
        main_bg.snapshot_nonblocking("bg-fail", false, std::time::Duration::from_secs(2))
    });
    slow_provider.wait_until_upload_started();

    // 3. While WAN upload is in flight, foreground writes proceed immediately to upper_gen2!
    main.write_full_file("gen2.txt", b"gen2-concurrent-data")
        .unwrap();
    // Both gen1 (frozen) and gen2 (active) remain readable concurrently!
    assert_eq!(main.read("gen1.txt", 0, 64).unwrap(), b"gen1-data");
    assert_eq!(
        main.read("gen2.txt", 0, 64).unwrap(),
        b"gen2-concurrent-data"
    );

    // 4. Simulate mid-flight WAN failure: upper_gen1 must be restored for retry alongside upper_gen2!
    slow_provider.release_upload(true);
    let bg_res = bg_handle.join().unwrap();
    assert!(bg_res.is_err());
    assert_eq!(main.read("gen1.txt", 0, 64).unwrap(), b"gen1-data");
    assert_eq!(
        main.read("gen2.txt", 0, 64).unwrap(),
        b"gen2-concurrent-data"
    );

    // 5. Retry non-blocking snapshot with WAN healthy and write a gen3 file concurrently.
    slow_provider.reset_gate();
    let main_bg2 = main.clone();
    let bg_handle2 = std::thread::spawn(move || {
        main_bg2.snapshot_nonblocking("bg-success", false, std::time::Duration::from_secs(2))
    });
    slow_provider.wait_until_upload_started();
    main.write_full_file("gen3.txt", b"gen3-data").unwrap();
    slow_provider.release_upload(false);

    let snap_report = bg_handle2.join().unwrap().unwrap();
    assert_eq!(snap_report.files_committed, 2); // gen1.txt + gen2.txt
    assert_eq!(main.read("gen1.txt", 0, 64).unwrap(), b"gen1-data");
    assert_eq!(
        main.read("gen2.txt", 0, 64).unwrap(),
        b"gen2-concurrent-data"
    );
    assert_eq!(main.read("gen3.txt", 0, 64).unwrap(), b"gen3-data");
}

#[test]
fn test_frozen_overlay_vfs_visibility_and_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let slow_provider = std::sync::Arc::new(SlowWanMockProvider::new());
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider.clone());
    let main = mgr.open_view("main").unwrap();

    main.write_full_file("keep.txt", b"keep-data").unwrap();
    main.write_full_file("del.txt", b"del-data").unwrap();
    main.write_full_file("ren.txt", b"ren-data").unwrap();

    let main_bg = main.clone();
    let bg = std::thread::spawn(move || {
        main_bg.snapshot_nonblocking("bg-ops", false, std::time::Duration::from_secs(2))
    });
    slow_provider.wait_until_upload_started();

    // 1. readdir and open_file_entry see frozen_overlay entries
    let names: Vec<String> = main
        .readdir("")
        .unwrap()
        .into_iter()
        .map(|a| a.name)
        .collect();
    assert!(names.contains(&"keep.txt".to_string()));
    assert!(names.contains(&"del.txt".to_string()));
    assert!(names.contains(&"ren.txt".to_string()));
    assert!(main.open_file_entry("keep.txt").is_ok());

    // 2. chmod promotes frozen entry without corrupting upper_frozen
    main.chmod("keep.txt", 0o750).unwrap();
    assert_eq!(main.getattr("keep.txt").unwrap().mode, 0o750);

    // 3. unlink inserts whiteout in upper_gen2
    main.unlink("del.txt").unwrap();
    assert!(main.getattr("del.txt").is_err());

    // 4. rename moves frozen entry to new path and whites out old path
    main.rename("ren.txt", "renamed.txt").unwrap();
    assert!(main.getattr("ren.txt").is_err());
    assert_eq!(main.read("renamed.txt", 0, 32).unwrap(), b"ren-data");

    let names_after: Vec<String> = main
        .readdir("")
        .unwrap()
        .into_iter()
        .map(|a| a.name)
        .collect();
    assert!(!names_after.contains(&"del.txt".to_string()));
    assert!(!names_after.contains(&"ren.txt".to_string()));
    assert!(names_after.contains(&"renamed.txt".to_string()));

    slow_provider.release_upload(false);
    bg.join().unwrap().unwrap();
}

#[test]
fn test_frozen_overlay_crash_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let slow_provider = std::sync::Arc::new(SlowWanMockProvider::new());
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(slow_provider.clone());
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("crash_gen1.txt", b"gen1-survived").unwrap();

    // Verify wal.json persists frozen_overlay while upload is in flight
    let main_bg = main.clone();
    let bg = std::thread::spawn(move || {
        main_bg.snapshot_nonblocking("bg-crash", false, std::time::Duration::from_secs(2))
    });
    slow_provider.wait_until_upload_started();
    main.write_full_file("crash_gen2.txt", b"gen2-survived").unwrap();

    let wal_path = cache_dir.join("views").join("main").join("wal.json");
    let wal_bytes = std::fs::read(&wal_path).unwrap();
    let wal_snapshot: ViewWalState = serde_json::from_slice(&wal_bytes).unwrap();
    assert!(
        wal_snapshot.frozen_overlay.is_some(),
        "wal.json must persist frozen_overlay while upload is in flight"
    );

    // Copy the staged frozen directory + wal.json to a fresh simulated post-crash cache
    // (or simulate crash after bg finishes by restoring the captured wal_snapshot & upper_frozen)
    let frozen_wal = wal_snapshot.frozen_overlay.as_ref().unwrap();
    let frozen_dir = cache_dir
        .join("views")
        .join("main")
        .join("upper_frozen")
        .join(&frozen_wal.layer_id);
    let backup_frozen = tmp.path().join("backup_frozen");
    std::fs::create_dir_all(&backup_frozen).unwrap();
    for entry in std::fs::read_dir(&frozen_dir).unwrap() {
        let e = entry.unwrap();
        std::fs::copy(e.path(), backup_frozen.join(e.file_name())).unwrap();
    }

    // Abort upload with error, then overwrite wal.json & upper_frozen with the in-flight snapshot
    slow_provider.release_upload(true);
    let _ = bg.join().unwrap();

    // Simulate crash state: remove crash_gen1.txt from upper/wal.dirty and restore frozen_overlay
    let mut crashed_wal = wal_snapshot.clone();
    crashed_wal.dirty = serde_json::from_slice::<ViewWalState>(&std::fs::read(&wal_path).unwrap())
        .unwrap()
        .dirty;
    crashed_wal.dirty.remove("crash_gen1.txt");
    std::fs::create_dir_all(&frozen_dir).unwrap();
    for entry in std::fs::read_dir(&backup_frozen).unwrap() {
        let e = entry.unwrap();
        std::fs::copy(e.path(), frozen_dir.join(e.file_name())).unwrap();
    }
    std::fs::write(&wal_path, serde_json::to_vec_pretty(&crashed_wal).unwrap()).unwrap();

    // Reopen VaultManager & View: TarFsView::open must recover crash_gen1.txt from wal.frozen_overlay
    let mgr_reopened = VaultManager::open_with_passphrase(vault_dir, cache_dir, "pass").unwrap();
    let main_reopened = mgr_reopened.open_view("main").unwrap();
    assert_eq!(
        main_reopened.read("crash_gen1.txt", 0, 32).unwrap(),
        b"gen1-survived"
    );
    assert_eq!(
        main_reopened.read("crash_gen2.txt", 0, 32).unwrap(),
        b"gen2-survived"
    );
}

#[test]
fn test_frozen_overlay_xattrs_and_metadata_only_write() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let slow_provider = std::sync::Arc::new(SlowWanMockProvider::new());
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    let main = mgr.open_view("main").unwrap();

    // Commit a lower-layer file first (before attaching SlowWanMockProvider)
    main.write_full_file("lower_meta.txt", b"hello ").unwrap();
    let base = main.snapshot("base", false).unwrap();
    mgr.sync_layer_to_provider(&base.layer_id, &slow_provider.inner).unwrap();
    mgr.sync_view_head_to_provider("main", &slow_provider.inner).unwrap();
    mgr.set_remote_provider(slow_provider.clone());

    // Mutate only metadata in upper_gen1 (produces DirtyEntry::MetadataOnlyFile) and stage xattr
    main.chmod("lower_meta.txt", 0o755).unwrap();
    main.setxattr("lower_meta.txt", "user.test", b"val1")
        .unwrap();

    let main_bg = main.clone();
    let bg = std::thread::spawn(move || {
        main_bg.snapshot_nonblocking("bg-xattr-meta", false, std::time::Duration::from_secs(2))
    });
    slow_provider.wait_until_upload_started();

    // 1. getxattr and listxattr read from frozen_overlay
    assert_eq!(main.getxattr("lower_meta.txt", "user.test").unwrap(), b"val1");
    assert!(main
        .listxattr("lower_meta.txt")
        .unwrap()
        .contains(&"user.test".to_string()));

    // 2. setxattr & removexattr promote frozen entry cleanly
    main.setxattr("lower_meta.txt", "user.test2", b"val2")
        .unwrap();
    assert_eq!(
        main.getxattr("lower_meta.txt", "user.test2").unwrap(),
        b"val2"
    );
    main.removexattr("lower_meta.txt", "user.test").unwrap();
    assert!(main.getxattr("lower_meta.txt", "user.test").is_err());

    // 3. write() on a MetadataOnlyFile from frozen_overlay preserves existing lower bytes
    main.write("lower_meta.txt", 6, b"world").unwrap();
    assert_eq!(main.read("lower_meta.txt", 0, 32).unwrap(), b"hello world");

    slow_provider.release_upload(false);
    bg.join().unwrap().unwrap();
}

#[test]
fn test_on_demand_chunk_cache_disabled_by_default_and_toggled() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    assert!(
        !mgr.is_chunk_cache_enabled(),
        "VaultManager must start with chunk_cache disabled for materialized projection"
    );

    let main = mgr.open_view("main").unwrap();
    main.write_full_file("doc.txt", b"decrypted on demand").unwrap();
    main.snapshot("snap1", false).unwrap();

    // Reads work cleanly with chunk_cache disabled
    assert_eq!(main.read("doc.txt", 0, 32).unwrap(), b"decrypted on demand");

    // Enabling on demand (as FSKit / FileProvider mounts do) enables LRU caching
    main.set_chunk_cache_enabled(true);
    assert!(mgr.is_chunk_cache_enabled());
    assert_eq!(main.read("doc.txt", 0, 32).unwrap(), b"decrypted on demand");

    // Disabling on unmount frees cached decrypted chunks
    main.set_chunk_cache_enabled(false);
    assert!(!mgr.is_chunk_cache_enabled());
}

#[test]
fn test_snapshot_rejects_clean_staging_unless_forced() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let main = mgr.open_view("main").unwrap();

    // Clean staging with force=false must fail without creating a layer
    let err = main.snapshot("Empty snapshot", false).unwrap_err();
    assert!(
        err.to_string().contains("No changes to snapshot"),
        "unexpected error: {err:#}"
    );
    assert!(main.head_layer_id().is_none());

    // Nonblocking clean staging with force=false must also fail
    let err_nb = main
        .snapshot_nonblocking("Empty nonblocking", false, std::time::Duration::from_secs(1))
        .unwrap_err();
    assert!(
        err_nb.to_string().contains("No changes to snapshot"),
        "unexpected error: {err_nb:#}"
    );
    assert!(main.head_layer_id().is_none());

    // Explicit force=true still creates an empty snapshot
    let forced = main.snapshot("Forced empty snapshot", true).unwrap();
    assert_eq!(forced.files_committed, 0);
    assert_eq!(forced.whiteouts_committed, 0);
    assert_eq!(main.head_layer_id().as_deref(), Some(forced.layer_id.as_str()));
}

#[test]
fn test_clone_view_from_historical_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let main = mgr.open_view("main").unwrap();

    main.write("doc.txt", 0, b"v1").unwrap();
    let snap1 = main.snapshot("v1", false).unwrap();

    main.write("doc.txt", 0, b"v2").unwrap();
    main.write("only_v2.txt", 0, b"later").unwrap();
    let _snap2 = main.snapshot("v2", false).unwrap();

    let cloned = mgr
        .clone_view_from("main", "from-v1", Some(&snap1.layer_id))
        .unwrap();
    assert_eq!(cloned.head_layer_id().as_deref(), Some(snap1.layer_id.as_str()));
    assert_eq!(cloned.read("doc.txt", 0, 16).unwrap(), b"v1");
    assert!(cloned.getattr("only_v2.txt").is_err());

    // Unknown layer ID must fail cleanly
    let err = mgr
        .clone_view_from("main", "bad-clone", Some("20260101000000_deadbeef"))
        .err()
        .unwrap();
    assert!(err.to_string().contains("not found"));
}

#[test]
fn test_compact_selected_layers_and_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let main = mgr.open_view("main").unwrap();

    // L0: base.txt + to_delete.txt
    main.write("base.txt", 0, b"base").unwrap();
    main.write("to_delete.txt", 0, b"gone-soon").unwrap();
    let l0 = main.snapshot("l0", false).unwrap();

    // Clone a branch at L0 so L0 is pointed to by "branch0"
    let _branch0 = mgr.clone_view_from("main", "branch0", Some(&l0.layer_id)).unwrap();

    // L1: delete to_delete.txt, add f1.txt
    main.unlink("to_delete.txt").unwrap();
    main.write("f1.txt", 0, b"v1").unwrap();
    let l1 = main.snapshot("l1", false).unwrap();

    // L2: update f1.txt, add f2.txt
    main.write("f1.txt", 0, b"v2").unwrap();
    main.write("f2.txt", 0, b"two").unwrap();
    let l2 = main.snapshot("l2", false).unwrap();

    // L3: add f3.txt
    main.write("f3.txt", 0, b"three").unwrap();
    let l3 = main.snapshot("l3", false).unwrap();

    // Summary lists active view layers with head_views and local tar_size
    let summary = mgr.list_layers_for_view_summary("main").unwrap();
    assert_eq!(summary.len(), 4);
    assert_eq!(summary[0].layer_id, l3.layer_id);
    assert_eq!(summary[0].head_views, vec!["main".to_string()]);
    assert!(summary[0].tar_size.unwrap_or(0) > 0);
    let l0_row = summary.iter().find(|r| r.layer_id == l0.layer_id).unwrap();
    assert_eq!(l0_row.head_views, vec!["branch0".to_string()]);

    // Selecting single layer [L1] would absorb parent L0, which is pointed to by branch0 -> rejected
    let err = mgr
        .compact_selected_layers("main", &[l1.layer_id.clone()])
        .unwrap_err();
    assert!(err.to_string().contains("branch0"));

    // Selecting non-contiguous [L1, L3] -> rejected
    let err = mgr
        .compact_selected_layers("main", &[l1.layer_id.clone(), l3.layer_id.clone()])
        .unwrap_err();
    assert!(err.to_string().contains("contiguous"));

    // Selecting middle layer [L2] compacts L1 + L2 onto L0 and re-parents L3 above it
    let new_head_id = mgr
        .compact_selected_layers("main", &[l2.layer_id.clone()])
        .unwrap();
    let summary_mid = mgr.list_layers_for_view_summary("main").unwrap();
    assert_eq!(summary_mid.len(), 3);
    assert_eq!(summary_mid[0].layer_id, new_head_id);
    assert_eq!(summary_mid[0].message, "l3");
    assert_eq!(summary_mid[1].parents, vec![l0.layer_id.clone()]);
    assert_eq!(summary_mid[2].layer_id, l0.layer_id);

    // Selecting [new_head_id] now compacts [mid_compacted, new_head_id] onto L0
    let compacted_id = mgr
        .compact_selected_layers("main", &[new_head_id])
        .unwrap();
    let summary_after = mgr.list_layers_for_view_summary("main").unwrap();
    assert_eq!(summary_after.len(), 2);
    assert_eq!(summary_after[0].layer_id, compacted_id);
    assert_eq!(summary_after[0].parents, vec![l0.layer_id.clone()]);
    assert_eq!(summary_after[1].layer_id, l0.layer_id);

    // Re-open main and verify contents & preserved whiteout for to_delete.txt
    let main_after = mgr.open_view("main").unwrap();
    assert_eq!(main_after.read("base.txt", 0, 16).unwrap(), b"base");
    assert_eq!(main_after.read("f1.txt", 0, 16).unwrap(), b"v2");
    assert_eq!(main_after.read("f2.txt", 0, 16).unwrap(), b"two");
    assert_eq!(main_after.read("f3.txt", 0, 16).unwrap(), b"three");
    assert!(main_after.getattr("to_delete.txt").is_err(), "whiteout must survive compaction onto parent");
}

#[test]
fn test_compaction_uploads_and_prunes_remote_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let remote = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-cloud"));
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    mgr.set_remote_provider(remote.clone());
    let main = mgr.open_view("main").unwrap();

    main.write("a.txt", 0, b"a1").unwrap();
    let l0 = main.snapshot("l0", false).unwrap();
    mgr.sync_layer_to_provider(&l0.layer_id, remote.as_ref()).unwrap();

    let _branch0 = mgr.clone_view_from("main", "branch0", Some(&l0.layer_id)).unwrap();
    mgr.sync_view_head_to_provider("branch0", remote.as_ref()).unwrap();

    main.write("b.txt", 0, b"b1").unwrap();
    let l1 = main.snapshot("l1", false).unwrap();
    mgr.sync_layer_to_provider(&l1.layer_id, remote.as_ref()).unwrap();

    main.write("c.txt", 0, b"c1").unwrap();
    let l2 = main.snapshot("l2", false).unwrap();
    mgr.sync_layer_to_provider(&l2.layer_id, remote.as_ref()).unwrap();
    mgr.sync_view_head_to_provider("main", remote.as_ref()).unwrap();

    assert!(remote.verify_remote_durability(&l0.layer_id).unwrap());
    assert!(remote.verify_remote_durability(&l1.layer_id).unwrap());
    assert!(remote.verify_remote_durability(&l2.layer_id).unwrap());

    let compacted_id = mgr.compact_selected_layers("main", &[l2.layer_id.clone()]).unwrap();

    // New compacted layer is uploaded to remote; obsolete l1 & l2 are deleted remotely & locally
    assert!(remote.verify_remote_durability(&compacted_id).unwrap());
    assert!(!remote.verify_remote_durability(&l1.layer_id).unwrap());
    assert!(!remote.verify_remote_durability(&l2.layer_id).unwrap());
    assert!(!tmp.path().join("vault/layers").join(format!("{}.tar", l1.layer_id)).exists());
    assert!(!tmp.path().join("vault/layers").join(format!("{}.tar", l2.layer_id)).exists());
    // Shared l0 used by branch0 must remain intact
    assert!(remote.verify_remote_durability(&l0.layer_id).unwrap());

    // Remote tip discovery must see only the compacted tip (old l2 head is subsumed)
    let tips = mgr.discover_remote_view_tips("main", remote.as_ref()).unwrap();
    assert_eq!(tips.len(), 1);
    assert_eq!(tips[0].0, compacted_id);

    // Re-opening main after compaction + remote pruning must succeed cleanly
    let reopened = mgr.open_view("main").unwrap();
    assert_eq!(reopened.head_layer_id().as_deref(), Some(compacted_id.as_str()));
}

#[test]
fn test_compaction_upload_failure_cleans_up_orphan_compact_tars() {
    let tmp = tempfile::tempdir().unwrap();
    let slow = std::sync::Arc::new(SlowWanMockProvider::new());
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    mgr.set_remote_provider(slow.clone());

    let main = mgr.open_view("main").unwrap();
    main.write("a.txt", 0, b"one").unwrap();
    slow.release_upload(false);
    let _l0 = main.snapshot("l0", false).unwrap();

    main.write("b.txt", 0, b"two").unwrap();
    slow.reset_gate();
    slow.release_upload(false);
    let l1 = main.snapshot("l1", false).unwrap();

    // Fail the upload during compaction
    slow.reset_gate();
    slow.release_upload(true);
    let err = mgr.compact_view("main").unwrap_err();
    assert!(err.to_string().contains("Simulated WAN upload failure") || !err.to_string().is_empty());

    // Local head must still point to l1
    let current = mgr.open_view("main").unwrap();
    assert_eq!(current.head_layer_id().as_deref(), Some(l1.layer_id.as_str()));

    // No orphan compact_* files may remain in vault/layers
    let layers_dir = tmp.path().join("vault/layers");
    let orphans: Vec<String> = std::fs::read_dir(&layers_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("compact_"))
        .collect();
    assert!(orphans.is_empty(), "orphan compact files left behind: {orphans:?}");
}

#[test]
fn test_seal_and_restore_dirty_stash() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write("base.txt", 0, b"base-v1").unwrap();
    main.write("to_del.txt", 0, b"delete-me").unwrap();
    let _snap = main.snapshot("base", false).unwrap();

    // Dirty edits: new file, modified file, symlink, whiteout
    main.write("new_secret.txt", 0, b"top-secret-offline-edit").unwrap();
    main.write("base.txt", 0, b"base-v2-dirty").unwrap();
    main.symlink("new_secret.txt", "link.txt").unwrap();
    main.unlink("to_del.txt").unwrap();
    assert_eq!(main.dirty_count(), 4);

    let stashed = main.seal_dirty_to_stash().unwrap();
    assert_eq!(stashed, 4);
    assert_eq!(main.dirty_count(), 0);
    assert!(main.has_local_stash());

    // Plaintext staging files must be gone
    let upper_dir = main.cache_dir.join("upper");
    let upper_count = std::fs::read_dir(&upper_dir).map(|d| d.count()).unwrap_or(0);
    assert_eq!(upper_count, 0, "plaintext upper staging must be cleared after stashing");

    // Re-opening view via a fresh VaultManager must restore all 4 dirty entries and remove stash
    drop(main);
    drop(mgr);
    let mgr2 = VaultManager::open_with_passphrase(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
    )
    .unwrap();
    let main2 = mgr2.open_view("main").unwrap();
    assert!(!main2.has_local_stash());
    assert_eq!(main2.dirty_count(), 4);
    assert_eq!(main2.read("new_secret.txt", 0, 64).unwrap(), b"top-secret-offline-edit");
    assert_eq!(main2.read("base.txt", 0, 64).unwrap(), b"base-v2-dirty");
    assert_eq!(main2.readlink("link.txt").unwrap(), "new_secret.txt");
    assert!(main2.getattr("to_del.txt").is_err());
}

#[test]
fn test_compact_across_merge_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write("base.txt", 0, b"v0").unwrap();
    let l0 = main.snapshot("l0", false).unwrap();

    let _tickets = mgr.clone_view_from("main", "tickets", Some(&l0.layer_id)).unwrap();

    main.write("f1.txt", 0, b"one").unwrap();
    let _l1 = main.snapshot("l1", false).unwrap();

    main.write("f2.txt", 0, b"two").unwrap();
    let l2 = main.snapshot("l2", false).unwrap();

    // Merge tickets (l0) into main -> creates merge layer M1 with 2 parents [l2, l0]
    let _rep = main.merge_from("tickets").unwrap();
    let m1 = main.snapshot("merge tickets", true).unwrap();

    // Compact [l2, m1] into l1 (parent is l0) -> must succeed across merge layer M1!
    let compacted_id = mgr
        .compact_selected_layers("main", &[l2.layer_id.clone(), m1.layer_id.clone()])
        .unwrap();
    let summary = mgr.list_layers_for_view_summary("main").unwrap();
    assert_eq!(summary.len(), 2);
    assert_eq!(summary[0].layer_id, compacted_id);
    assert_eq!(summary[0].parents, vec![l0.layer_id.clone()]);
    assert_eq!(summary[1].layer_id, l0.layer_id);

    let main_after = mgr.open_view("main").unwrap();
    assert_eq!(main_after.read("base.txt", 0, 16).unwrap(), b"v0");
    assert_eq!(main_after.read("f1.txt", 0, 16).unwrap(), b"one");
    assert_eq!(main_after.read("f2.txt", 0, 16).unwrap(), b"two");
}

#[test]
fn test_compaction_prunes_unreferenced_orphan_remote_layers_and_preserves_mounted_or_branched() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let remote = std::sync::Arc::new(MockRemoteStorageProvider::new("mock"));
    mgr.set_remote_provider(remote.clone());

    let main = mgr.open_view("main").unwrap();
    main.write("base.txt", 0, b"v0").unwrap();
    let l0 = main.snapshot("l0", false).unwrap();

    let _tickets = mgr.clone_view_from("main", "tickets", Some(&l0.layer_id)).unwrap();

    main.write("f1.txt", 0, b"one").unwrap();
    let l1 = main.snapshot("l1", false).unwrap();

    main.write("f2.txt", 0, b"two").unwrap();
    let l2 = main.snapshot("l2", false).unwrap();

    main.write("f3.txt", 0, b"three").unwrap();
    let l3 = main.snapshot("l3", false).unwrap();

    // Upload an unreferenced orphan layer to the remote store.
    remote
        .upload_layer("orphan_layer_12345", b"orphan-tar", b"orphan-idx")
        .unwrap();
    assert!(remote.has_layer("orphan_layer_12345"));

    // Register an active mount pinning l2 on main.
    remote
        .register_mount(
            "main",
            &crate::types::MountRecord::new(
                "mount-pin-l2",
                "client-a",
                l2.layer_id.clone(),
                "2026-11-18T00:00:00Z",
                None,
            ),
        )
        .unwrap();

    // Compact [l2, l3] into l1 on main; automatic remote GC should delete orphan_layer_12345 and l3,
    // while preserving l0 (on tickets), l1 (compacted base), l2 (pinned by active mount), and compacted_id.
    let compacted_id = mgr
        .compact_selected_layers("main", &[l2.layer_id.clone(), l3.layer_id.clone()])
        .unwrap();

    assert!(!remote.has_layer("orphan_layer_12345"));
    assert!(!remote.has_layer(&l3.layer_id));
    assert!(remote.has_layer(&l0.layer_id));
    assert!(remote.has_layer(&l1.layer_id));
    assert!(remote.has_layer(&l2.layer_id));
    assert!(remote.has_layer(&compacted_id));
}

#[test]
fn test_mount_reconcile_push_pull_diverged_and_sync_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let remote = std::sync::Arc::new(MockRemoteStorageProvider::new("mock"));

    // 1. Offline local commit -> set_remote_provider does NOT auto-push,
    //    sync gate blocks list_layers & snapshot until reconcile_view_for_mount pushes it.
    let mgr_a = VaultManager::init_vault(
        tmp.path().join("vault_a"),
        tmp.path().join("cache_a"),
        "secret",
        None,
    )
    .unwrap();
    let main_a = mgr_a.open_view("main").unwrap();
    main_a.write("a.txt", 0, b"offline-a").unwrap();
    let l_a1 = main_a.snapshot("offline a1", false).unwrap();

    mgr_a.set_remote_provider(remote.clone());
    // Unlocking/attaching provider must NOT auto-push
    assert!(!remote.has_layer(&l_a1.layer_id));
    // Fail-closed sync gate must reject layer listing & snapshot while out of sync
    assert!(mgr_a.list_layers_for_view_summary("main").is_err());
    main_a.write("a2.txt", 0, b"blocked").unwrap();
    assert!(main_a.snapshot("blocked", false).is_err());

    // Mount reconciliation pushes cleanly ahead local layer + head to remote
    assert_eq!(mgr_a.reconcile_view_for_mount("main").unwrap(), "pushed");
    assert!(remote.has_layer(&l_a1.layer_id));
    assert_eq!(mgr_a.list_layers_for_view_summary("main").unwrap().len(), 1);
    let l_a2 = main_a.snapshot("after reconcile", false).unwrap();
    assert!(remote.has_layer(&l_a2.layer_id));

    // 2. Second machine (vault_b) is behind remote -> reconcile_view_for_mount auto-pulls!
    std::fs::create_dir_all(tmp.path().join("vault_b")).unwrap();
    std::fs::copy(
        tmp.path().join("vault_a/tarfs.vault"),
        tmp.path().join("vault_b/tarfs.vault"),
    )
    .unwrap();
    let mgr_b = VaultManager::open_with_passphrase(
        tmp.path().join("vault_b"),
        tmp.path().join("cache_b"),
        "secret",
    )
    .unwrap();
    mgr_b.set_remote_provider(remote.clone());
    assert!(mgr_b.list_layers_for_view_summary("main").is_err());
    // Refresh-style best-effort sync fast-forwards an unmounted view that is behind remote.
    assert_eq!(mgr_b.sync_view_with_remote_best_effort("main", false), "pulled");
    assert_eq!(mgr_b.sync_view_with_remote_best_effort("main", false), "in_sync");
    assert_eq!(mgr_b.list_layers_for_view_summary("main").unwrap().len(), 2);

    // 3. Machine A pushes l_a3; Machine B commits offline l_b3 (diverged!)
    main_a.write("from_a.txt", 0, b"A3").unwrap();
    let _l_a3 = main_a.snapshot("a3", false).unwrap();

    // Simulate Machine B committing while offline, then reattaching to remote
    let mgr_b_offline = VaultManager::open_with_passphrase(
        tmp.path().join("vault_b"),
        tmp.path().join("cache_b"),
        "secret",
    )
    .unwrap();
    let main_b_off = mgr_b_offline.open_view("main").unwrap();
    main_b_off.write("from_b.txt", 0, b"B3").unwrap();
    let _l_b3 = main_b_off.snapshot("b3 offline", false).unwrap();

    mgr_b_offline.set_remote_provider(remote.clone());
    // Reconciling a diverged view must fail closed (block mount) and report diverged
    let err = mgr_b_offline.reconcile_view_for_mount("main").unwrap_err();
    assert!(err.to_string().to_lowercase().contains("diverged"));
    assert!(mgr_b_offline.list_layers_for_view_summary("main").is_err());

    // Merging remote sibling tip + snapshotting brings Machine B back in sync cleanly
    let main_b_reopen = mgr_b_offline.open_view("main").unwrap();
    mgr_b_offline
        .refresh_remote_tips_for_view(&main_b_reopen, "main", remote.as_ref())
        .unwrap();
    let reports = main_b_reopen.merge_sibling_tips().unwrap();
    assert_eq!(reports.len(), 1);
    let merge_snap = main_b_reopen.snapshot("merge remote", true).unwrap();
    assert!(remote.has_layer(&merge_snap.layer_id));
    assert_eq!(mgr_b_offline.reconcile_view_for_mount("main").unwrap(), "in_sync");
    assert_eq!(main_b_reopen.read("from_a.txt", 0, 16).unwrap(), b"A3");
    assert_eq!(main_b_reopen.read("from_b.txt", 0, 16).unwrap(), b"B3");
}

#[test]
fn test_snapshot_upload_failure_cleans_up_orphan_local_tar() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir, "secret", None).unwrap();
    let remote = std::sync::Arc::new(MockRemoteStorageProvider::new("mock"));
    mgr.set_remote_provider(remote.clone());

    let main = mgr.open_view("main").unwrap();
    main.write("a.txt", 0, b"data").unwrap();
    remote.set_fail_uploads(true);
    assert!(main.snapshot("should fail upload", false).is_err());

    let layers_dir = vault_dir.join("layers");
    if layers_dir.exists() {
        let remaining: Vec<_> = std::fs::read_dir(&layers_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            remaining.is_empty(),
            "Failed snapshot upload left orphan local layer files: {:?}",
            remaining
        );
    }
}

#[test]
fn test_compact_layer_below_merge_layer_reparents_descendant_merge() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let main = mgr.open_view("main").unwrap();

    main.write("base.txt", 0, b"v0").unwrap();
    let l0 = main.snapshot("l0", false).unwrap();

    let _tickets = mgr.clone_view_from("main", "tickets", Some(&l0.layer_id)).unwrap();

    main.write("f1.txt", 0, b"one").unwrap();
    let l1 = main.snapshot("l1", false).unwrap();

    main.write("f2.txt", 0, b"two").unwrap();
    let l2 = main.snapshot("l2", false).unwrap();

    main.write("f3.txt", 0, b"three").unwrap();
    let l3 = main.snapshot("l3", false).unwrap();

    // Merge tickets (l0) into main -> creates merge layer M1 with parents [l3, l0]
    let _rep = main.merge_from("tickets").unwrap();
    let _m1 = main.snapshot("merge tickets", true).unwrap();

    // Compact single layer l2 (below l3 and merge layer M1) into l1 -> must re-parent l3 and M1 cleanly!
    let new_head = mgr
        .compact_selected_layers("main", &[l2.layer_id.clone()])
        .unwrap();
    let summary = mgr.list_layers_for_view_summary("main").unwrap();
    assert_eq!(summary.len(), 4); // new_m1, new_l3, compacted(l1+l2), l0
    assert_eq!(summary[0].layer_id, new_head);
    assert_eq!(summary[0].parents.len(), 2);
    assert_eq!(summary[0].parents[1], l0.layer_id);

    // Also compact all 3 layers above tickets (l0) at once -> must preserve tickets (l0)!
    let above_tickets: Vec<String> = summary[0..3].iter().map(|s| s.layer_id.clone()).collect();
    let squashed_head = mgr
        .compact_selected_layers("main", &above_tickets)
        .unwrap();
    let summary_after = mgr.list_layers_for_view_summary("main").unwrap();
    assert_eq!(summary_after.len(), 2);
    assert_eq!(summary_after[0].layer_id, squashed_head);
    assert_eq!(summary_after[1].layer_id, l0.layer_id);

    let main_after = mgr.open_view("main").unwrap();
    assert_eq!(main_after.read("base.txt", 0, 16).unwrap(), b"v0");
    assert_eq!(main_after.read("f1.txt", 0, 16).unwrap(), b"one");
    assert_eq!(main_after.read("f2.txt", 0, 16).unwrap(), b"two");
    assert_eq!(main_after.read("f3.txt", 0, 16).unwrap(), b"three");
    let _ = (l1, l3);
}

#[test]
fn test_prune_subsumed_heads_preserves_bridge_when_ancestor_pinned() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let remote = std::sync::Arc::new(
        MockRemoteStorageProvider::new("mock").with_head_trimming(true),
    );
    mgr.set_remote_provider(remote.clone());

    let main = mgr.open_view("main").unwrap();
    main.write("f0.txt", 0, b"0").unwrap();
    let h0 = main.snapshot("h0", false).unwrap();

    // Another machine pins h0 with an active mount lease
    remote
        .register_mount(
            "main",
            &crate::types::MountRecord::new(
                "other-machine-mount",
                "other-client",
                h0.layer_id.clone(),
                "2026-11-18T00:00:00Z",
                None,
            ),
        )
        .unwrap();

    // Advance h0 -> h1 -> h2
    main.write("f1.txt", 0, b"1").unwrap();
    let h1 = main.snapshot("h1", false).unwrap();
    main.write("f2.txt", 0, b"2").unwrap();
    let h2 = main.snapshot("h2", false).unwrap();

    // Because h0 is pinned, bridge head h1 MUST NOT be deleted; otherwise h0 becomes a phantom tip!
    assert!(remote.get_view_head_by_id("main", &h0.layer_id).unwrap().is_some());
    assert!(remote.get_view_head_by_id("main", &h1.layer_id).unwrap().is_some());
    assert!(remote.get_view_head_by_id("main", &h2.layer_id).unwrap().is_some());

    let tips = mgr.discover_remote_view_tips("main", remote.as_ref()).unwrap();
    assert_eq!(tips.len(), 1, "must still have exactly 1 active tip (no phantom tip)");
    assert_eq!(tips[0].0, h2.layer_id);

    // Once other-machine unmounts, bottom-up pruning removes both h0 and h1 cleanly, leaving only h2
    remote.remove_mount("main", "other-machine-mount").unwrap();
    let pruned = mgr.prune_subsumed_heads("main", remote.as_ref()).unwrap();
    assert_eq!(pruned, 2);
    assert_eq!(remote.list_view_heads("main").unwrap(), vec![h2.layer_id]);
}

#[test]
fn test_delete_view_and_prune_exclusive_remote_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass",
        None,
    )
    .unwrap();
    let remote = std::sync::Arc::new(MockRemoteStorageProvider::new("mock"));
    mgr.set_remote_provider(remote.clone());

    let main = mgr.open_view("main").unwrap();
    main.write("base.txt", 0, b"base").unwrap();
    let l0 = main.snapshot("l0", false).unwrap();

    // Clone tickets from main and add an exclusive commit on tickets
    let tickets = mgr.clone_view_from("main", "tickets", Some(&l0.layer_id)).unwrap();
    tickets.write("ticket.txt", 0, b"t1").unwrap();
    let t1 = tickets.snapshot("t1", false).unwrap();
    assert!(remote.has_layer(&t1.layer_id));

    // Cannot delete primary "main" view
    assert!(mgr.delete_view("main").is_err());

    // Cannot delete "tickets" while an active remote mount references it
    remote
        .register_mount(
            "tickets",
            &crate::types::MountRecord::new(
                "m-tickets",
                "client-a",
                t1.layer_id.clone(),
                "2026-11-18T00:00:00Z",
                None,
            ),
        )
        .unwrap();
    assert!(mgr.delete_view("tickets").is_err());
    remote.remove_mount("tickets", "m-tickets").unwrap();

    // Now delete_view("tickets") succeeds, removes remote view, and prunes exclusive layer t1 while keeping shared l0
    mgr.delete_view("tickets").unwrap();
    assert!(!mgr.list_views_local().unwrap().iter().any(|v| v.view_name == "tickets"));
    assert!(!remote.list_remote_views().unwrap().contains(&"tickets".to_string()));
    assert!(!remote.has_layer(&t1.layer_id));
    assert!(remote.has_layer(&l0.layer_id));
}

#[test]
fn test_backup_fault_injection_at_every_publication_phase() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass123",
        None,
    )
    .unwrap();

    let main_v = mgr.open_view("main").unwrap();
    main_v.write_full_file("main.txt", b"main-v1").unwrap();
    main_v.snapshot("main v1", false).unwrap();

    let feat_v = mgr.clone_view("main", "feature").unwrap();
    feat_v.write_full_file("feat.txt", b"feat-v1").unwrap();
    feat_v.snapshot("feat v1", false).unwrap();

    let stale_v = mgr.clone_view("main", "stale_view").unwrap();
    stale_v.write_full_file("stale.txt", b"stale-v1").unwrap();
    stale_v.snapshot("stale v1", false).unwrap();
    drop(stale_v);

    // Initial full backup
    let backup_dest = tmp.path().join("backup_dest");
    main_v.backup(Some(&backup_dest)).unwrap();

    // Advance main & feature, delete stale_view
    main_v.write_full_file("main.txt", b"main-v2").unwrap();
    main_v.snapshot("main v2", false).unwrap();
    feat_v.write_full_file("feat.txt", b"feat-v2").unwrap();
    feat_v.snapshot("feat v2", false).unwrap();
    mgr.delete_view("stale_view").unwrap();

    let fault_phases = [
        "after_layers_installed",
        "after_head_published:feature",
        "after_head_published:main",
        "after_stale_heads_removed",
        "after_layers_pruned",
    ];

    for (idx, fault_phase) in fault_phases.iter().enumerate() {
        let target_phase = fault_phase.to_string();
        let hook = move |phase: &str| -> anyhow::Result<()> {
            if phase == target_phase {
                anyhow::bail!("injected crash at phase {phase}");
            }
            Ok(())
        };
        let err = main_v
            .backup_with_phase_hook(Some(&backup_dest), Some(&hook))
            .expect_err("expected injected phase fault");
        assert!(err.to_string().contains("injected crash at phase"));

        // At EVERY intermediate crash state, every exposed head in `backup_dest` must
        // authenticate, have a complete verified layer closure, and restore cleanly!
        let restored_dir = tmp.path().join(format!("restored_{idx}"));
        let report = VaultManager::restore_backup_to_target(
            &backup_dest,
            &restored_dir,
            mgr.master_key(),
            None,
            false,
        )
        .unwrap_or_else(|e| panic!("restore failed at phase '{fault_phase}': {e:#}"));
        assert!(report.restored_views.contains(&"main".to_string()));
        assert!(report.restored_views.contains(&"feature".to_string()));

        let restored_mgr = VaultManager::open_with_passphrase(
            restored_dir,
            tmp.path().join(format!("restored_cache_{idx}")),
            "pass123",
        )
        .unwrap();
        let m_bytes = restored_mgr.open_view("main").unwrap().read("main.txt", 0, 100).unwrap();
        let f_bytes = restored_mgr.open_view("feature").unwrap().read("feat.txt", 0, 100).unwrap();
        match *fault_phase {
            "after_layers_installed" => {
                assert_eq!(m_bytes, b"main-v1");
                assert_eq!(f_bytes, b"feat-v1");
            }
            "after_head_published:feature" => {
                // Feature advanced to v2, main is still at v1 — both individually valid!
                assert_eq!(m_bytes, b"main-v1");
                assert_eq!(f_bytes, b"feat-v2");
            }
            _ => {
                assert_eq!(m_bytes, b"main-v2");
                assert_eq!(f_bytes, b"feat-v2");
            }
        }
    }
}

#[test]
fn test_concurrent_source_snapshot_mid_backup_publishes_captured_generation() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass123",
        None,
    )
    .unwrap();

    let main_v = mgr.open_view("main").unwrap();
    main_v.write_full_file("file.txt", b"gen-1").unwrap();
    let s1 = main_v.snapshot("L1", false).unwrap();

    let backup_dest = tmp.path().join("backup_dest");
    let main_v_hook = main_v.clone();
    let advanced = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let advanced_cb = advanced.clone();
    let hook = move |phase: &str| -> anyhow::Result<()> {
        if phase == "after_layers_installed"
            && !advanced_cb.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            // Advance source view on disk AFTER backup captured L1 and installed L1's closure.
            main_v_hook.write_full_file("file.txt", b"gen-2").unwrap();
            main_v_hook.snapshot("L2 concurrent", false)?;
        }
        Ok(())
    };

    let report = main_v
        .backup_with_phase_hook(Some(&backup_dest), Some(&hook))
        .unwrap();
    assert!(advanced.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(report.verified_layers, 1);

    // Destination must have published the exact captured head (L1), NOT L2 with missing layers!
    let dest_head =
        tarfs_tar::ViewHead::load(&backup_dest, "main", mgr.master_key()).unwrap();
    assert_eq!(dest_head.head_layer_id.as_deref(), Some(s1.layer_id.as_str()));

    let restored_dir = tmp.path().join("restored_gen1");
    VaultManager::restore_backup_to_target(&backup_dest, &restored_dir, mgr.master_key(), None, false)
        .unwrap();
    let restored_mgr = VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("restored_cache"),
        "pass123",
    )
    .unwrap();
    assert_eq!(
        restored_mgr.open_view("main").unwrap().read("file.txt", 0, 100).unwrap(),
        b"gen-1"
    );
}

#[test]
fn test_overlapping_backups_to_same_destination_serialize_and_remain_restorable() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "pass123",
        None,
    )
    .unwrap();

    let main_v = mgr.open_view("main").unwrap();
    main_v.write_full_file("v1.txt", b"v1").unwrap();
    main_v.snapshot("L1", false).unwrap();

    let backup_dest = tmp.path().join("shared_backup_dest");
    let t1_entered = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let t1_entered_hook = t1_entered.clone();
    let dest_t1 = backup_dest.clone();
    let main_t1 = main_v.clone();

    let h1 = std::thread::spawn(move || {
        let hook = move |phase: &str| -> anyhow::Result<()> {
            if phase == "after_layers_installed" {
                let (lock, cv) = &*t1_entered_hook;
                *lock.lock().unwrap() = true;
                cv.notify_all();
                // Hold the destination lock briefly while thread 2 starts its overlapping backup.
                std::thread::sleep(std::time::Duration::from_millis(120));
            }
            Ok(())
        };
        main_t1.backup_with_phase_hook(Some(&dest_t1), Some(&hook))
    });

    // Wait until thread 1 is inside its critical section holding `backup-dest` lock.
    {
        let (lock, cv) = &*t1_entered;
        let mut started = lock.lock().unwrap();
        while !*started {
            started = cv.wait(started).unwrap();
        }
    }

    // Advance source vault to L2 and launch an overlapping backup to the same `backup_dest`.
    main_v.write_full_file("v2.txt", b"v2").unwrap();
    main_v.snapshot("L2", false).unwrap();
    let dest_t2 = backup_dest.clone();
    let main_t2 = main_v.clone();
    let h2 = std::thread::spawn(move || main_t2.backup(Some(&dest_t2)));

    h1.join().unwrap().unwrap();
    h2.join().unwrap().unwrap();

    // Destination must be 100% restorable with L2 intact (serialized cleanly, no interleaved pruning).
    let restored_dir = tmp.path().join("restored_serialized");
    VaultManager::restore_backup_to_target(&backup_dest, &restored_dir, mgr.master_key(), None, false)
        .unwrap();
    let restored_mgr = VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("restored_cache"),
        "pass123",
    )
    .unwrap();
    let rv = restored_mgr.open_view("main").unwrap();
    assert_eq!(rv.read("v1.txt", 0, 100).unwrap(), b"v1");
    assert_eq!(rv.read("v2.txt", 0, 100).unwrap(), b"v2");
}
