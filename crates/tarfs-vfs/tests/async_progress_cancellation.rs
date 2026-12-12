//! verification tests for provider-to-VFS progress reporting and cooperative cancellation
//! (deferred from current finding ):
//! - Provider paths forward byte progress and cancellation (`RemoteStorageError::Cancelled`)
//! - Cancellation is distinguishable from failure via `is_operation_cancelled`
//! - Phase progress across VFS workflows is monotonic (`0..=100`)
//! - Cancelling during upload, compaction, or reconcile leaves committed `ViewHead` and remote DAG
//!   intact with no orphan `.tar` files or lost CoW data.
#![allow(clippy::disallowed_methods)]

use std::sync::atomic::{AtomicBool, Ordering};

/// Root bypasses POSIX permission checks, so tests that rely on chmod to inject
/// failures cannot observe them. Such tests skip when running as root.
fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tarfs_vfs::*;

fn assert_monotonic_0_to_100(events: &[(u8, String)], expect_100: bool) {
    assert!(!events.is_empty(), "Expected at least one progress event");
    let mut prev = 0u8;
    for (pct, _phase) in events {
        assert!(*pct <= 100, "Progress {pct} exceeded 100");
        assert!(
            *pct >= prev,
            "Progress regressed from {prev} to {pct} in {:?}",
            events
        );
        prev = *pct;
    }
    if expect_100 {
        assert_eq!(
            events.last().map(|(p, _)| *p),
            Some(100),
            "Expected final progress to reach 100, got {:?}",
            events
        );
    }
}

fn list_tar_files(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".tar") || name.contains(".tmp") {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

#[test]
fn test_provider_transfer_progress_and_cancellation_filesystem_and_mock() {
    let tmp = tempfile::tempdir().unwrap();
    let fs_root = tmp.path().join("fs_remote");
    let fs_provider = FilesystemRemoteStorageProvider::new(fs_root.clone())
        .with_buffer_size(MIN_STREAM_BUFFER_SIZE);
    let mock_provider = MockRemoteStorageProvider::new("mock-async")
        .with_buffer_size(MIN_STREAM_BUFFER_SIZE);

    let payload = vec![0xABu8; MIN_STREAM_BUFFER_SIZE * 3 + 123];
    let idx_bytes = b"encrypted-idx-stub";

    for (label, provider) in [
        ("filesystem", &fs_provider as &dyn RemoteStorageProvider),
        ("mock", &mock_provider as &dyn RemoteStorageProvider),
    ] {
        // 1. Upload with progress
        let upload_events = Arc::new(Mutex::new(Vec::<(u64, Option<u64>)>::new()));
        let upload_events_cb = upload_events.clone();
        let prog = RemoteTransferProgress {
            cancel: None,
            on_progress: Some(Arc::new(move |done, total| {
                upload_events_cb.lock().unwrap().push((done, total));
            })),
        };
        let mut cursor = std::io::Cursor::new(&payload);
        provider
            .upload_layer_stream_with_progress(
                "layer_ok",
                &mut cursor,
                payload.len() as u64,
                idx_bytes,
                Some(&prog),
            )
            .unwrap_or_else(|e| panic!("{label} upload failed: {e:#}"));
        let ue = upload_events.lock().unwrap();
        assert!(ue.len() >= 3, "{label}: expected chunked upload progress, got {}", ue.len());
        assert_eq!(ue.last().copied(), Some((payload.len() as u64, Some(payload.len() as u64))));

        // 2. Download with progress
        let dl_events = Arc::new(Mutex::new(Vec::<(u64, Option<u64>)>::new()));
        let dl_events_cb = dl_events.clone();
        let dl_prog = RemoteTransferProgress {
            cancel: None,
            on_progress: Some(Arc::new(move |done, total| {
                dl_events_cb.lock().unwrap().push((done, total));
            })),
        };
        let mut out = Vec::new();
        let found = provider
            .get_layer_tar_stream_with_progress("layer_ok", &mut out, Some(&dl_prog))
            .unwrap();
        assert!(found);
        assert_eq!(out, payload);
        let de = dl_events.lock().unwrap();
        assert!(de.len() >= 3, "{label}: expected chunked download progress");
        assert_eq!(de.last().copied(), Some((payload.len() as u64, Some(payload.len() as u64))));

        // 3. Cancel mid-upload: returns RemoteStorageError::Cancelled and leaves no remote layer
        let cancel_up = Arc::new(AtomicBool::new(false));
        let cancel_up_cb = cancel_up.clone();
        let cancel_prog = RemoteTransferProgress {
            cancel: Some(cancel_up.clone()),
            on_progress: Some(Arc::new(move |_done, _total| {
                cancel_up_cb.store(true, Ordering::SeqCst);
            })),
        };
        let mut cursor2 = std::io::Cursor::new(&payload);
        let err = provider
            .upload_layer_stream_with_progress(
                "layer_cancelled",
                &mut cursor2,
                payload.len() as u64,
                idx_bytes,
                Some(&cancel_prog),
            )
            .expect_err("expected upload cancellation error");
        assert!(
            is_operation_cancelled(&err),
            "{label}: expected is_operation_cancelled=true, got: {err:#}"
        );
        assert!(!is_provider_unavailable(&err));
        assert!(!provider.verify_remote_durability("layer_cancelled").unwrap());

        // 4. Cancel mid-download
        let cancel_dl = Arc::new(AtomicBool::new(false));
        let cancel_dl_cb = cancel_dl.clone();
        let cancel_dl_prog = RemoteTransferProgress {
            cancel: Some(cancel_dl.clone()),
            on_progress: Some(Arc::new(move |_done, _total| {
                cancel_dl_cb.store(true, Ordering::SeqCst);
            })),
        };
        let mut out2 = Vec::new();
        let err = provider
            .get_layer_tar_stream_with_progress("layer_ok", &mut out2, Some(&cancel_dl_prog))
            .expect_err("expected download cancellation error");
        assert!(
            is_operation_cancelled(&err),
            "{label}: expected download is_operation_cancelled=true, got: {err:#}"
        );
    }

    // Verify no orphan .tar or .tmp files in filesystem remote layers/
    assert_eq!(
        list_tar_files(&fs_root.join("layers")),
        vec!["layer_ok.tar".to_string()]
    );
}

#[test]
fn test_snapshot_progress_monotonic_and_cancel_during_upload_preserves_head_and_cow() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("base.txt", b"base-data").unwrap();

    // Uncancelled snapshot reports monotonic 0..=100
    let events = Arc::new(Mutex::new(Vec::<(u8, String)>::new()));
    let events_cb = events.clone();
    let prog = TaskProgress::with_callbacks(
        None,
        Some(Arc::new(move |pct, phase| {
            events_cb.lock().unwrap().push((pct, phase.to_string()));
        })),
    );
    let r1 = view.snapshot_with_progress("commit 1", false, Some(&prog)).unwrap();
    assert_monotonic_0_to_100(&events.lock().unwrap(), true);

    // Write large dirty file and cancel during upload phase (40..=80)
    let big_data = vec![0x5Au8; MIN_STREAM_BUFFER_SIZE * 4];
    view.write_full_file("big.bin", &big_data).unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cancel_events = Arc::new(Mutex::new(Vec::<(u8, String)>::new()));
    let cancel_events_cb = cancel_events.clone();
    let cancel_prog = TaskProgress::with_callbacks(
        Some(cancel.clone()),
        Some(Arc::new(move |pct, phase| {
            cancel_events_cb.lock().unwrap().push((pct, phase.to_string()));
            if pct >= 40 && pct < 85 {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
    );

    let err = view
        .snapshot_with_progress("commit 2 cancelled", false, Some(&cancel_prog))
        .expect_err("expected snapshot cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");
    assert_monotonic_0_to_100(&cancel_events.lock().unwrap(), false);

    // Committed head (local and remote) must still be r1.layer_id
    assert_eq!(view.head_layer_id().as_deref(), Some(r1.layer_id.as_str()));
    let remote_heads = provider.list_view_heads("main").unwrap();
    assert_eq!(remote_heads, vec![r1.layer_id.clone()]);

    // No orphan .tar files in local vault or remote layers
    assert_eq!(
        list_tar_files(&vault_dir.join("layers")),
        vec![format!("{}.tar", r1.layer_id)]
    );
    assert_eq!(
        list_tar_files(&remote_dir.join("layers")),
        vec![format!("{}.tar", r1.layer_id)]
    );

    // CoW data is preserved and can be snapshotted cleanly afterward
    assert_eq!(view.read("big.bin", 0, big_data.len()).unwrap(), big_data);
    let r2 = view.snapshot("commit 2 retry", false).unwrap();
    assert_eq!(view.head_layer_id().as_deref(), Some(r2.layer_id.as_str()));
}

#[test]
fn test_snapshot_nonblocking_cancel_during_upload_restores_upper_gen1_and_no_orphans() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("init.txt", b"init").unwrap();
    let r1 = view.snapshot("init", false).unwrap();

    let nb_data = vec![0x33u8; MIN_STREAM_BUFFER_SIZE * 4];
    view.write_full_file("nb.bin", &nb_data).unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cancel_prog = TaskProgress::with_callbacks(
        Some(cancel),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 40 && pct < 85 {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
    );

    let err = view
        .snapshot_nonblocking_with_progress(
            "nb cancelled",
            false,
            Duration::from_secs(2),
            Some(&cancel_prog),
        )
        .expect_err("expected nonblocking snapshot cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");

    // Head and remote DAG intact
    assert_eq!(view.head_layer_id().as_deref(), Some(r1.layer_id.as_str()));
    assert_eq!(provider.list_view_heads("main").unwrap(), vec![r1.layer_id.clone()]);
    assert_eq!(
        list_tar_files(&vault_dir.join("layers")),
        vec![format!("{}.tar", r1.layer_id)]
    );
    assert_eq!(
        list_tar_files(&remote_dir.join("layers")),
        vec![format!("{}.tar", r1.layer_id)]
    );

    // Dirty CoW data restored to WAL and retryable
    assert_eq!(view.read("nb.bin", 0, nb_data.len()).unwrap(), nb_data);
    let r2 = view
        .snapshot_nonblocking("nb retry", false, Duration::from_secs(2))
        .unwrap();
    assert_eq!(view.head_layer_id().as_deref(), Some(r2.layer_id.as_str()));
}

#[test]
fn test_compact_view_and_selected_layers_progress_and_cancel_preserves_dag() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    let payload = vec![0x77u8; MIN_STREAM_BUFFER_SIZE * 2];
    view.write_full_file("a.bin", &payload).unwrap();
    let r1 = view.snapshot("L1", false).unwrap();
    view.write_full_file("b.bin", &payload).unwrap();
    let r2 = view.snapshot("L2", false).unwrap();
    view.write_full_file("c.bin", &payload).unwrap();
    let r3 = view.snapshot("L3", false).unwrap();

    // 1. compact_selected_layers_with_progress succeeds with monotonic 0..=100
    let events = Arc::new(Mutex::new(Vec::<(u8, String)>::new()));
    let events_cb = events.clone();
    let prog = TaskProgress::with_callbacks(
        None,
        Some(Arc::new(move |pct, phase| {
            events_cb.lock().unwrap().push((pct, phase.to_string()));
        })),
    );
    let compacted_head = mgr
        .compact_selected_layers_with_progress("main", &[r1.layer_id, r2.layer_id], Some(&prog))
        .unwrap();
    assert_monotonic_0_to_100(&events.lock().unwrap(), true);
    assert_ne!(compacted_head, r3.layer_id);

    let tar_files_before_cancel = list_tar_files(&vault_dir.join("layers"));
    let remote_tar_files_before_cancel = list_tar_files(&remote_dir.join("layers"));
    let remote_heads_before_cancel = provider.list_view_heads("main").unwrap();

    // 2. Cancel compact_view_with_progress during upload (45..=80)
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cancel_prog = TaskProgress::with_callbacks(
        Some(cancel),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 45 && pct < 82 {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
    );
    let err = mgr
        .compact_view_with_progress("main", Some(&cancel_prog))
        .expect_err("expected compaction cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");

    // Committed head and remote DAG intact; no orphan compact_ layers added
    assert_eq!(
        mgr.open_view("main").unwrap().head_layer_id().as_deref(),
        Some(compacted_head.as_str())
    );
    assert_eq!(provider.list_view_heads("main").unwrap(), remote_heads_before_cancel);
    assert_eq!(list_tar_files(&vault_dir.join("layers")), tar_files_before_cancel);
    assert_eq!(
        list_tar_files(&remote_dir.join("layers")),
        remote_tar_files_before_cancel
    );
}

#[test]
fn test_reconcile_view_for_mount_progress_and_cancel_preserves_head() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );

    // Client A creates an initial committed layer and pushes it
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a.clone(), "pass", None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    let view_a = mgr_a.open_view("main").unwrap();
    view_a.write_full_file("f1.bin", &vec![1u8; MIN_STREAM_BUFFER_SIZE * 3]).unwrap();
    let l1 = view_a.snapshot("L1", false).unwrap();

    // Client B shares the vault header (same master key) with no local head yet
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    std::fs::create_dir_all(&vault_b).unwrap();
    std::fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b.clone(), "pass").unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let events_b = Arc::new(Mutex::new(Vec::<(u8, String)>::new()));
    let events_b_cb = events_b.clone();
    let prog_b = TaskProgress::with_callbacks(
        None,
        Some(Arc::new(move |pct, phase| {
            events_b_cb.lock().unwrap().push((pct, phase.to_string()));
        })),
    );
    assert_eq!(
        mgr_b.reconcile_view_for_mount_with_progress("main", Some(&prog_b)).unwrap(),
        "pulled"
    );
    assert_monotonic_0_to_100(&events_b.lock().unwrap(), true);

    // Client A goes offline, commits L2 locally, then reconnects and cancels reconcile during push
    drop(view_a);
    drop(mgr_a);
    let mgr_a_off = VaultManager::open_with_passphrase(vault_a.clone(), cache_a.clone(), "pass").unwrap();
    let view_a_off = mgr_a_off.open_view("main").unwrap();
    view_a_off.write_full_file("f2.bin", &vec![2u8; MIN_STREAM_BUFFER_SIZE * 3]).unwrap();
    let _l2 = view_a_off.snapshot("L2 offline", false).unwrap();
    mgr_a_off.set_remote_provider(provider.clone());

    let cancel_push = Arc::new(AtomicBool::new(false));
    let cancel_push_cb = cancel_push.clone();
    let prog_push = TaskProgress::with_callbacks(
        Some(cancel_push),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 20 && pct < 85 {
                cancel_push_cb.store(true, Ordering::SeqCst);
            }
        })),
    );
    let err = mgr_a_off
        .reconcile_view_for_mount_with_progress("main", Some(&prog_push))
        .expect_err("expected reconcile push cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");
    assert_eq!(provider.list_view_heads("main").unwrap(), vec![l1.layer_id.clone()]);

    // Now let Client A push L2 cleanly, then Client B cancels during pull
    assert_eq!(mgr_a_off.reconcile_view_for_mount("main").unwrap(), "pushed");
    let cancel_pull = Arc::new(AtomicBool::new(false));
    let cancel_pull_cb = cancel_pull.clone();
    let prog_pull = TaskProgress::with_callbacks(
        Some(cancel_pull),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 20 && pct < 90 {
                cancel_pull_cb.store(true, Ordering::SeqCst);
            }
        })),
    );
    let err = mgr_b
        .reconcile_view_for_mount_with_progress("main", Some(&prog_pull))
        .expect_err("expected reconcile pull cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");
    // Client B's local committed ViewHead must still be L1!
    assert_eq!(
        mgr_b.open_view("main").unwrap().head_layer_id().as_deref(),
        Some(l1.layer_id.as_str())
    );
}

#[test]
fn test_delete_view_and_cleanup_stale_cache_progress_and_cancel() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "pass", None).unwrap();
    mgr.set_remote_provider(provider);

    let main_v = mgr.open_view("main").unwrap();
    main_v.write_full_file("m.txt", b"main").unwrap();
    main_v.snapshot("main L1", false).unwrap();

    let feat_v = mgr.clone_view("main", "feature").unwrap();
    feat_v.write_full_file("f.txt", b"feat").unwrap();
    feat_v.snapshot("feat L1", false).unwrap();

    // Cancel delete_view before it executes
    let cancel_del = Arc::new(AtomicBool::new(true));
    let err = mgr
        .delete_view_with_progress("feature", Some(&TaskProgress::with_cancel(cancel_del)))
        .expect_err("expected delete_view cancellation");
    assert!(is_operation_cancelled(&err));
    assert!(mgr.list_views_local().unwrap().iter().any(|v| v.view_name == "feature"));

    // Complete delete_view with monotonic 0..=100 progress
    let del_events = Arc::new(Mutex::new(Vec::<(u8, String)>::new()));
    let del_events_cb = del_events.clone();
    mgr.delete_view_with_progress(
        "feature",
        Some(&TaskProgress::with_callbacks(
            None,
            Some(Arc::new(move |pct, phase| {
                del_events_cb.lock().unwrap().push((pct, phase.to_string()));
            })),
        )),
    )
    .unwrap();
    assert_monotonic_0_to_100(&del_events.lock().unwrap(), true);

    // Cancel cleanup_stale_cache at phase boundary
    let cancel_gc = Arc::new(AtomicBool::new(true));
    let err = mgr
        .cleanup_stale_cache_with_progress(true, Some(&TaskProgress::with_cancel(cancel_gc)))
        .expect_err("expected cleanup_stale_cache cancellation");
    assert!(is_operation_cancelled(&err));

    // Complete cleanup_stale_cache with monotonic 0..=100 progress
    let gc_events = Arc::new(Mutex::new(Vec::<(u8, String)>::new()));
    let gc_events_cb = gc_events.clone();
    let _evicted = mgr
        .cleanup_stale_cache_with_progress(
            true,
            Some(&TaskProgress::with_callbacks(
                None,
                Some(Arc::new(move |pct, phase| {
                    gc_events_cb.lock().unwrap().push((pct, phase.to_string()));
                })),
            )),
        )
        .unwrap();
    assert_monotonic_0_to_100(&gc_events.lock().unwrap(), true);
}

#[cfg(unix)]
#[test]
fn test_cancellation_propagates_local_cleanup_failure() {
    if running_as_root() {
        eprintln!("skipping {}: root bypasses permission checks", module_path!());
        return;
    }
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider);

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("base.txt", b"base").unwrap();
    view.snapshot("base", false).unwrap();

    let big_data = vec![0x44u8; MIN_STREAM_BUFFER_SIZE * 4];
    view.write_full_file("big.bin", &big_data).unwrap();

    let layers_dir = vault_dir.join("layers");
    let layers_dir_cb = layers_dir.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let locked_once = Arc::new(AtomicBool::new(false));
    let locked_once_cb = locked_once.clone();

    let prog = TaskProgress::with_callbacks(
        Some(cancel),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 40 && pct < 85 && !locked_once_cb.swap(true, Ordering::SeqCst) {
                // Make local vault/layers read-only so rollback removal fails with PermissionDenied
                let _ = std::fs::set_permissions(&layers_dir_cb, std::fs::Permissions::from_mode(0o555));
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
    );

    let err = view
        .snapshot_with_progress("cancel with cleanup failure", false, Some(&prog))
        .expect_err("expected snapshot error");
    // Restore writable permissions immediately so tempdir cleanup succeeds
    let _ = std::fs::set_permissions(&layers_dir, std::fs::Permissions::from_mode(0o755));

    assert!(is_operation_cancelled(&err), "Expected cancelled cause, got: {err:#}");
    let full_msg = format!("{err:#}");
    assert!(
        full_msg.contains("Rollback cleanup also failed"),
        "Expected surfaced cleanup failure, got: {full_msg}"
    );
}

#[test]
fn test_post_upload_cancellation_deletes_unpublished_remote_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("base.txt", b"base").unwrap();
    let r1 = view.snapshot("base", false).unwrap();

    // Standard mode: cancel at pct == 80 (after upload_layer_file_with_progress finishes,
    // before verify_remote_durability / publish_view_head).
    let data = vec![0x99u8; MIN_STREAM_BUFFER_SIZE * 2];
    view.write_full_file("post_upload.bin", &data).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let prog = TaskProgress::with_callbacks(
        Some(cancel),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 80 {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
    );
    let err = view
        .snapshot_with_progress("post upload cancel", false, Some(&prog))
        .expect_err("expected post-upload cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");

    // No orphan .tar files in either local vault or remote layers!
    assert_eq!(
        list_tar_files(&vault_dir.join("layers")),
        vec![format!("{}.tar", r1.layer_id)]
    );
    assert_eq!(
        list_tar_files(&remote_dir.join("layers")),
        vec![format!("{}.tar", r1.layer_id)]
    );
    assert_eq!(view.head_layer_id().as_deref(), Some(r1.layer_id.as_str()));
}

#[test]
fn test_compaction_post_upload_cancellation_deletes_unpublished_remote_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir.clone())
            .with_buffer_size(MIN_STREAM_BUFFER_SIZE),
    );
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    let payload = vec![0x66u8; MIN_STREAM_BUFFER_SIZE * 2];
    view.write_full_file("f1.bin", &payload).unwrap();
    let r1 = view.snapshot("L1", false).unwrap();
    view.write_full_file("f2.bin", &payload).unwrap();
    let r2 = view.snapshot("L2", false).unwrap();

    // Cancel at pct == 80 (when upload_layer_file_with_progress completes, so
    // sync_layer_to_provider_with_progress fails at its post-upload check_cancelled()?
    // before returning to commit_and_prune_compacted_view_with_progress).
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let prog = TaskProgress::with_callbacks(
        Some(cancel),
        Some(Arc::new(move |pct, _phase| {
            if pct >= 80 {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
    );
    let err = mgr
        .compact_view_with_progress("main", Some(&prog))
        .expect_err("expected post-upload compaction cancellation");
    assert!(is_operation_cancelled(&err), "Expected cancelled error, got: {err:#}");

    let expected_tars = {
        let mut v = vec![format!("{}.tar", r1.layer_id), format!("{}.tar", r2.layer_id)];
        v.sort();
        v
    };
    assert_eq!(list_tar_files(&vault_dir.join("layers")), expected_tars);
    assert_eq!(list_tar_files(&remote_dir.join("layers")), expected_tars);
    assert_eq!(
        mgr.open_view("main").unwrap().head_layer_id().as_deref(),
        Some(r2.layer_id.as_str())
    );
}

#[test]
fn test_compaction_head_publish_error_after_commit_retains_layers() {
    struct FailAfterHeadCommitProvider {
        inner: Arc<FilesystemRemoteStorageProvider>,
        arm: AtomicBool,
    }

    impl tarfs_tar::LayerRangeReader for FailAfterHeadCommitProvider {
        fn read_layer_range(
            &self,
            layer_id: &str,
            offset: u64,
            len: usize,
        ) -> anyhow::Result<Vec<u8>> {
            self.inner.read_layer_range(layer_id, offset, len)
        }
    }

    impl RemoteStorageProvider for FailAfterHeadCommitProvider {
        fn provider_name(&self) -> &str {
            self.inner.provider_name()
        }
        fn stage_layer_writer(&self, layer_id: &str) -> anyhow::Result<Box<dyn StagedLayerWriter>> {
            self.inner.stage_layer_writer(layer_id)
        }
        fn upload_layer_stream(
            &self,
            layer_id: &str,
            tar_reader: &mut dyn std::io::Read,
            tar_len: u64,
            idx_bytes: &[u8],
        ) -> anyhow::Result<()> {
            self.inner.upload_layer_stream(layer_id, tar_reader, tar_len, idx_bytes)
        }
        fn verify_remote_durability(&self, layer_id: &str) -> anyhow::Result<bool> {
            self.inner.verify_remote_durability(layer_id)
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
        fn delete_layer(&self, layer_id: &str) -> anyhow::Result<bool> {
            self.inner.delete_layer(layer_id)
        }
        fn list_mounts(
            &self,
            view_name: &str,
            include_expired: bool,
        ) -> anyhow::Result<Vec<MountRecord>> {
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
            self.inner.publish_view_head(view_name, head_id, head_bytes)?;
            if self.arm.swap(false, Ordering::SeqCst) {
                return Err(anyhow::anyhow!("simulated sync_dir failure after head commit"));
            }
            Ok(())
        }
        fn list_view_heads(&self, view_name: &str) -> anyhow::Result<Vec<String>> {
            self.inner.list_view_heads(view_name)
        }
        fn get_view_head_by_id(
            &self,
            view_name: &str,
            head_id: &str,
        ) -> anyhow::Result<Option<Vec<u8>>> {
            self.inner.get_view_head_by_id(view_name, head_id)
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let inner = Arc::new(FilesystemRemoteStorageProvider::new(remote_dir.clone()));
    let provider = Arc::new(FailAfterHeadCommitProvider {
        inner: inner.clone(),
        arm: AtomicBool::new(false),
    });

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("f1.txt", b"hello").unwrap();
    view.snapshot("L1", false).unwrap();
    view.write_full_file("f2.txt", b"world").unwrap();
    view.snapshot("L2", false).unwrap();

    provider.arm.store(true, Ordering::SeqCst);
    let err = mgr
        .compact_view("main")
        .expect_err("expected simulated head publish error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("Remote compacted view head was published before error"),
        "Unexpected error: {msg}"
    );

    // Remote head was published and its compact_ layer must still exist remotely and locally!
    let remote_heads = inner.list_view_heads("main").unwrap();
    let compact_head = remote_heads
        .iter()
        .find(|h| h.starts_with("compact_"))
        .expect("compacted head must be present on remote");
    assert!(inner.verify_remote_durability(compact_head).unwrap());
    assert!(vault_dir
        .join("layers")
        .join(format!("{compact_head}.tar"))
        .is_file());

    // Same manager and existing view handle must immediately reflect the recovered compacted head
    assert_eq!(view.head_layer_id().as_deref(), Some(compact_head.as_str()));
    assert_eq!(
        mgr.open_view("main").unwrap().head_layer_id().as_deref(),
        Some(compact_head.as_str())
    );

    // Subsequent snapshot on the same manager succeeds against the recovered compacted head
    view.write_full_file("f3.txt", b"after-recovery").unwrap();
    let r3 = view.snapshot("L3 after recovery", false).unwrap();
    assert_eq!(r3.parents, vec![compact_head.clone()]);

    // Reopening vault and reading files succeeds with zero data loss
    let mgr2 = VaultManager::open_with_passphrase(vault_dir, cache_dir, "pass").unwrap();
    mgr2.set_remote_provider(inner);
    let view2 = mgr2.open_view("main").unwrap();
    assert_eq!(view2.read("f1.txt", 0, 5).unwrap(), b"hello");
    assert_eq!(view2.read("f2.txt", 0, 5).unwrap(), b"world");
    assert_eq!(view2.read("f3.txt", 0, 14).unwrap(), b"after-recovery");
}
