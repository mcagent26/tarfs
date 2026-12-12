//! Integration tests for active mount registrations, lease expiration,
//! self-cleanup, and active-mount-guarded head trimming.
#![allow(clippy::disallowed_methods)]

use std::os::unix::fs::PermissionsExt;
use tarfs_vfs::{
    FilesystemRemoteStorageProvider,
    MockRemoteStorageProvider,
    MountRecord,
    RemoteStorageProvider,
    SubsumptionProof,
};

fn get_test_proof(view: &str, candidate: &str, retained: &str) -> SubsumptionProof {
    SubsumptionProof::new(view, candidate, retained)
}

#[test]
fn test_filesystem_mount_registration_lifecycle_and_expiration() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    let m1 = MountRecord::new(
        "20261110_m1",
        "laptop_a",
        "20261107_head0",
        "2026-11-10T08:00:00Z",
        None, // forever
    );
    provider.register_mount("main", &m1).unwrap();

    // Verify 0o600 file and 0o700 directory permissions
    let mount_file = tmp.path().join("mounts/main/20261110_m1.mount");
    let file_mode = std::fs::metadata(&mount_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600, "mount record file must be 0o600");

    let dir_mode = std::fs::metadata(tmp.path().join("mounts/main"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "mounts/main directory must be 0o700");

    // List active mounts (include_expired = false)
    let active = provider.list_mounts("main", false).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0], m1);

    // Register an expired mount
    let m2_expired = MountRecord::new(
        "20261110_m2",
        "laptop_b",
        "20261107_head0",
        "2026-11-09T08:00:00Z",
        Some("2020-01-01T00:00:00Z".to_string()), // expired in past
    );
    provider.register_mount("main", &m2_expired).unwrap();

    // include_expired = false excludes m2
    let active_only = provider.list_mounts("main", false).unwrap();
    assert_eq!(active_only.len(), 1);
    assert_eq!(active_only[0], m1);

    // include_expired = true includes both
    let all = provider.list_mounts("main", true).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].mount_id, "20261110_m1");
    assert_eq!(all[1].mount_id, "20261110_m2");

    // Clean unmount m1
    assert!(provider.remove_mount("main", "20261110_m1").unwrap());
    assert!(!provider.remove_mount("main", "20261110_m1").unwrap()); // idempotency: returns false

    let remaining = provider.list_mounts("main", false).unwrap();
    assert!(remaining.is_empty());
}

#[test]
fn test_filesystem_mount_self_cleanup_by_client_id() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    let m1 = MountRecord::new("m_1", "macbook_work", "head0", "2026-11-10T08:00:00Z", None);
    let m2 = MountRecord::new("m_2", "macbook_work", "head0", "2026-11-10T09:00:00Z", None);
    let m3 = MountRecord::new("m_3", "imac_home", "head0", "2026-11-10T09:30:00Z", None);

    provider.register_mount("main", &m1).unwrap();
    provider.register_mount("main", &m2).unwrap();
    provider.register_mount("main", &m3).unwrap();

    assert_eq!(provider.list_mounts("main", true).unwrap().len(), 3);

    // Client 'macbook_work' runs startup self-cleanup
    let cleaned = provider.remove_client_mounts("main", "macbook_work").unwrap();
    assert_eq!(cleaned, 2);

    let remaining = provider.list_mounts("main", true).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].client_id, "imac_home");
}

#[test]
fn test_head_trimming_disabled_and_heads_retained_in_stage_2_3() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    // Publish base head and descendant head
    let head_bytes1 = b"AUTHENTICATED_HEAD_BYTES_1";
    let head_bytes2 = b"AUTHENTICATED_HEAD_BYTES_2";
    provider.publish_view_head("main", "20261110_head1", head_bytes1).unwrap();
    provider.publish_view_head("main", "20261110_head2", head_bytes2).unwrap();

    // Register active mount pointing to base_head_id = 20261110_head1
    let mount = MountRecord::new("m_active", "device_a", "20261110_head1", "2026-11-10T10:00:00Z", None);
    provider.register_mount("main", &mount).unwrap();

    let proof = get_test_proof("main", "20261110_head1", "20261110_head2");

    // In current and current, head deletion is disabled across all configurations
    let trimmed = provider.trim_subsumed_head("main", "20261110_head1", "20261110_head2", &proof).unwrap();
    assert!(!trimmed, "current disables head trimming and retains all heads");
    assert!(provider.get_view_head_by_id("main", "20261110_head1").unwrap().is_some());

    // Unmount
    provider.remove_mount("main", "m_active").unwrap();

    // Even after unmount, trimming returns Ok(false) and retains all immutable heads
    let trimmed_now = provider.trim_subsumed_head("main", "20261110_head1", "20261110_head2", &proof).unwrap();
    assert!(!trimmed_now, "current disables head trimming across all provider configurations");
    assert!(provider.get_view_head_by_id("main", "20261110_head1").unwrap().is_some());
    assert!(provider.get_view_head_by_id("main", "20261110_head2").unwrap().is_some());
}

#[test]
fn test_filesystem_sync_folder_disables_head_trimming_by_default_to_prevent_cross_device_races() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    provider.publish_view_head("main", "head_old", b"OLD").unwrap();
    provider.publish_view_head("main", "head_new", b"NEW").unwrap();

    let proof = get_test_proof("main", "head_old", "head_new");
    let trimmed = provider.trim_subsumed_head("main", "head_old", "head_new", &proof).unwrap();
    assert!(!trimmed, "sync folder provider must disable trimming by default");
    assert!(provider.get_view_head_by_id("main", "head_old").unwrap().is_some(), "head_old must be preserved");
}

#[test]
fn test_stage_2_3_retains_immutable_heads_regardless_of_lease_expiration() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    provider.publish_view_head("main", "20261110_head1", b"HEAD_1").unwrap();
    provider.publish_view_head("main", "20261110_head2", b"HEAD_2").unwrap();

    // Register an expired mount pointing to head1
    let expired_mount = MountRecord::new(
        "m_expired",
        "device_dead",
        "20261110_head1",
        "2026-11-08T00:00:00Z",
        Some("2020-01-01T00:00:00Z".to_string()),
    );
    provider.register_mount("main", &expired_mount).unwrap();

    let proof = get_test_proof("main", "20261110_head1", "20261110_head2");
    let trimmed = provider.trim_subsumed_head("main", "20261110_head1", "20261110_head2", &proof).unwrap();
    assert!(!trimmed, "current retains all heads regardless of expired leases");
    assert!(provider.get_view_head_by_id("main", "20261110_head1").unwrap().is_some());
    assert!(provider.get_view_head_by_id("main", "20261110_head2").unwrap().is_some());
}

#[test]
fn test_append_only_head_publication_and_multi_head_discovery() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    // Publish two concurrent sibling heads
    provider.publish_view_head("main", "20261110_headA", b"HEAD_BYTES_A").unwrap();
    provider.publish_view_head("main", "20261110_headB", b"HEAD_BYTES_B").unwrap();

    let heads = provider.list_view_heads("main").unwrap();
    assert_eq!(heads, vec!["20261110_headA", "20261110_headB"]);

    let views = provider.list_remote_views().unwrap();
    assert_eq!(views, vec!["main"]);

    assert_eq!(
        provider.get_view_head_by_id("main", "20261110_headA").unwrap().unwrap(),
        b"HEAD_BYTES_A"
    );
    assert_eq!(
        provider.get_view_head_by_id("main", "20261110_headB").unwrap().unwrap(),
        b"HEAD_BYTES_B"
    );
}

#[test]
fn test_mock_provider_active_mounts_and_head_retention() {
    let mock = MockRemoteStorageProvider::new("mock-test");

    let m1 = MountRecord::new("m_mock", "client_1", "head_base", "2026-11-10T12:00:00Z", None);
    mock.register_mount("main", &m1).unwrap();
    mock.publish_view_head("main", "head_base", b"BASE_BYTES").unwrap();
    mock.publish_view_head("main", "head_child", b"CHILD_BYTES").unwrap();

    let proof = get_test_proof("main", "head_base", "head_child");

    // In current, trimming returns false and retains all heads
    assert!(!mock.trim_subsumed_head("main", "head_base", "head_child", &proof).unwrap());
    assert!(mock.get_view_head_by_id("main", "head_base").unwrap().is_some());

    // Unmount
    assert!(mock.remove_mount("main", "m_mock").unwrap());

    // Even after unmount, trimming returns false and retains all heads
    assert!(!mock.trim_subsumed_head("main", "head_base", "head_child", &proof).unwrap());
    assert!(mock.get_view_head_by_id("main", "head_base").unwrap().is_some());
    assert!(mock.get_view_head_by_id("main", "head_child").unwrap().is_some());
}

#[test]
fn test_validation_rejects_directory_traversal_and_malformed_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = FilesystemRemoteStorageProvider::new(tmp.path());

    // Traversal view name
    assert!(provider.list_view_heads("../escaped").is_err());
    assert!(provider.list_mounts("../escaped", false).is_err());

    // Traversal mount ID
    let bad_mount = MountRecord::new("../bad", "client", "head", "2026-11-10T12:00:00Z", None);
    assert!(provider.register_mount("main", &bad_mount).is_err());

    // Malformed RFC3339 timestamp
    let bad_time = MountRecord::new("m1", "client", "head", "not-a-timestamp", None);
    assert!(provider.register_mount("main", &bad_time).is_err());

    // Traversal head ID
    let proof = get_test_proof("main", "../escaped", "head2");
    assert!(provider.publish_view_head("main", "../escaped", b"data").is_err());
    assert!(provider.trim_subsumed_head("main", "../escaped", "head2", &proof).is_err());
}

#[test]
fn test_vault_manager_discovers_active_tips_non_lexical_ancestry_and_pruning() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = std::sync::Arc::new(
        MockRemoteStorageProvider::new("mock").with_head_trimming(true),
    );

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    // Construct parent head named "20261110_zzz" (lexically last)
    let parent_head = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("20261110_zzz".to_string()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-10T08:00:00Z".to_string(),
    };
    let parent_bytes = parent_head.encrypt_to_bytes(mgr.master_key()).unwrap();
    provider.publish_view_head("main", "20261110_zzz", &parent_bytes).unwrap();

    // Construct child head named "20261110_aaa" (lexically first, but DAG descendant!)
    let child_head = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("20261110_aaa".to_string()),
        parent_heads: vec!["20261110_zzz".to_string()],
        generation: 2,
        updated_at: "2026-11-10T09:00:00Z".to_string(),
    };
    let child_bytes = child_head.encrypt_to_bytes(mgr.master_key()).unwrap();
    provider.publish_view_head("main", "20261110_aaa", &child_bytes).unwrap();

    // Verify raw list_view_heads sorts lexically: "20261110_aaa", "20261110_zzz"
    let lexical_heads = provider.list_view_heads("main").unwrap();
    assert_eq!(lexical_heads, vec!["20261110_aaa", "20261110_zzz"]);

    // discover_remote_view_tips MUST NOT pick the lexical last ("20261110_zzz").
    // It must evaluate parent ancestry and discover the true DAG tip: "20261110_aaa"!
    let tips = mgr.discover_remote_view_tips("main", provider.as_ref()).unwrap();
    assert_eq!(tips.len(), 1, "exactly one active tip must be discovered");
    assert_eq!(tips[0].0, "20261110_aaa", "child head must be the active tip, not the lexically later parent");

    // Guard parent_head with an active mount
    let mount = MountRecord::new("m_guard", "dev1", "20261110_zzz", "2026-11-10T08:30:00Z", None);
    provider.register_mount("main", &mount).unwrap();

    // Verify cryptographic prove_subsumption:
    // zzz is proven ancestor of aaa:
    let proof_res = mgr.prove_subsumption("main", "20261110_zzz", "20261110_aaa");
    assert!(proof_res.is_ok(), "proven ancestor must successfully produce SubsumptionProof");
    // aaa is NOT an ancestor of zzz:
    assert!(mgr.prove_subsumption("main", "20261110_aaa", "20261110_zzz").is_err());
    // self cannot be an ancestor of self:
    assert!(mgr.prove_subsumption("main", "20261110_aaa", "20261110_aaa").is_err());

    // While m_guard is active on 20261110_zzz, prune_subsumed_heads must protect it
    let pruned = mgr.prune_subsumed_heads("main", provider.as_ref()).unwrap();
    assert_eq!(pruned, 0, "mounted ancestor head must not be pruned");
    assert!(provider.get_view_head_by_id("main", "20261110_zzz").unwrap().is_some());

    // Release mount
    provider.remove_mount("main", "m_guard").unwrap();

    // After releasing mount, subsumed ancestor 20261110_zzz is pruned cleanly
    let pruned_now = mgr.prune_subsumed_heads("main", provider.as_ref()).unwrap();
    assert_eq!(pruned_now, 1, "unpinned subsumed ancestor head must be pruned");
    assert!(provider.get_view_head_by_id("main", "20261110_zzz").unwrap().is_none());

    // Active tip 20261110_aaa is strictly retained and never pruned!
    assert!(provider.get_view_head_by_id("main", "20261110_aaa").unwrap().is_some());
}

#[test]
fn test_vault_manager_sibling_tips_discovery_and_preservation() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = std::sync::Arc::new(
        MockRemoteStorageProvider::new("mock").with_head_trimming(true),
    );

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    // Common ancestor
    let base_head = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("head_root".to_string()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-10T07:00:00Z".to_string(),
    };
    provider.publish_view_head("main", "head_root", &base_head.encrypt_to_bytes(mgr.master_key()).unwrap()).unwrap();

    // Concurrent sibling A
    let head_a = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("head_branch_a".to_string()),
        parent_heads: vec!["head_root".to_string()],
        generation: 2,
        updated_at: "2026-11-10T08:00:00Z".to_string(),
    };
    provider.publish_view_head("main", "head_branch_a", &head_a.encrypt_to_bytes(mgr.master_key()).unwrap()).unwrap();

    // Concurrent sibling B
    let head_b = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("head_branch_b".to_string()),
        parent_heads: vec!["head_root".to_string()],
        generation: 2,
        updated_at: "2026-11-10T08:30:00Z".to_string(),
    };
    provider.publish_view_head("main", "head_branch_b", &head_b.encrypt_to_bytes(mgr.master_key()).unwrap()).unwrap();

    // Discover tips: must discover BOTH sibling tips!
    let tips = mgr.discover_remote_view_tips("main", provider.as_ref()).unwrap();
    assert_eq!(tips.len(), 2, "both sibling tips must be discovered");
    let tip_ids: std::collections::HashSet<_> = tips.iter().map(|(id, _)| id.as_str()).collect();
    assert!(tip_ids.contains("head_branch_a"));
    assert!(tip_ids.contains("head_branch_b"));

    // Prune subsumed ancestor head_root while strictly preserving BOTH active sibling tips
    let pruned = mgr.prune_subsumed_heads("main", provider.as_ref()).unwrap();
    assert_eq!(pruned, 1, "common ancestor head_root should be pruned");
    assert!(provider.get_view_head_by_id("main", "head_root").unwrap().is_none());
    assert!(provider.get_view_head_by_id("main", "head_branch_a").unwrap().is_some());
    assert!(provider.get_view_head_by_id("main", "head_branch_b").unwrap().is_some());
}

#[test]
fn test_client_identity_scoped_cleanup_protects_concurrent_managers_and_same_pid_other_devices() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir_a = tmp.path().join("cache_device_a");
    let cache_dir_b = tmp.path().join("cache_device_b");

    // Device A initializes vault
    let mgr_a1 = tarfs_vfs::VaultManager::init_vault(vault_dir.clone(), cache_dir_a.clone(), "secret", None).unwrap();
    mgr_a1.set_remote_provider(provider.clone());

    // Register active mount for Manager A1 on Device A
    let m_a1 = MountRecord::new_with_identity("m_a1", &mgr_a1.machine_id, &mgr_a1.session_id, "head0", "2026-11-10T08:00:00Z", None);
    provider.register_mount("main", &m_a1).unwrap();

    // Register an unexpired mount for a dead session on Device A (no active lock held)
    let m_a_dead = MountRecord::new_with_identity("m_a_dead", &mgr_a1.machine_id, "sess_dead_999", "head0", "2026-11-10T08:00:00Z", None);
    provider.register_mount("main", &m_a_dead).unwrap();

    // Register an expired mount on Device A
    let m_a_exp = MountRecord::new_with_identity("m_a_exp", &mgr_a1.machine_id, "sess_exp", "head0", "2026-11-10T08:00:00Z", Some("2020-01-01T00:00:00Z".to_string()));
    provider.register_mount("main", &m_a_exp).unwrap();

    // Register an active unexpired mount for Device B (which happens to simulate same PID)
    let m_b = MountRecord::new_with_identity("m_b", "dev_device_b_same_pid", "sess_b_active", "head0", "2026-11-10T08:00:00Z", None);
    provider.register_mount("main", &m_b).unwrap();

    assert_eq!(provider.list_mounts("main", true).unwrap().len(), 4);

    // Device A opens a concurrent Manager A2 sharing Device A's cache root in the same process
    let mgr_a2 = tarfs_vfs::VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir_a.clone(), "secret").unwrap();
    assert_eq!(mgr_a2.machine_id, mgr_a1.machine_id);
    assert_ne!(mgr_a2.session_id, mgr_a1.session_id);

    // Manager A2 sets provider (triggering startup stale mount cleanup)
    mgr_a2.set_remote_provider(provider.clone());

    let remaining_after_a2 = provider.list_mounts("main", true).unwrap();
    let remaining_ids: Vec<&str> = remaining_after_a2.iter().map(|m| m.mount_id.as_str()).collect();

    // 1. Manager A1's live lease MUST be preserved (Manager A2 proves session A1 is alive via flock)
    assert!(remaining_ids.contains(&"m_a1"), "concurrent live manager lease must NOT be removed");

    // 2. Device B's active unexpired lease MUST be preserved
    assert!(remaining_ids.contains(&"m_b"), "unexpired lease from another device must NOT be removed");

    // 3. Dead session on Device A MUST be cleaned up (proved dead via acquired lock)
    assert!(!remaining_ids.contains(&"m_a_dead"), "dead session lease on this device must be cleaned up");

    // 4. Expired lease MUST be cleaned up
    assert!(!remaining_ids.contains(&"m_a_exp"), "expired lease must be cleaned up");

    // Now Device B starts up with its own distinct cache root
    let mgr_b = tarfs_vfs::VaultManager::open_with_passphrase(vault_dir, cache_dir_b, "secret").unwrap();
    assert_ne!(mgr_b.machine_id, mgr_a1.machine_id);
    mgr_b.set_remote_provider(provider.clone());

    let remaining_after_b = provider.list_mounts("main", true).unwrap();
    let final_ids: Vec<&str> = remaining_after_b.iter().map(|m| m.mount_id.as_str()).collect();

    // Device B's startup cleanup must NOT touch Device A's unexpired lease m_a1
    assert!(final_ids.contains(&"m_a1"), "Device B must NOT remove Device A's live lease");
    assert!(final_ids.contains(&"m_b"));
}

#[test]
fn test_tip_discovery_fails_closed_on_missing_head_and_rejects_path_id_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    // 1. Valid head
    let valid_head = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("head_valid".to_string()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-10T08:00:00Z".to_string(),
    };
    provider.publish_view_head("main", "head_valid", &valid_head.encrypt_to_bytes(mgr.master_key()).unwrap()).unwrap();

    // 2. ID Mismatch: published as "head_spoofed", but encrypted content declares "head_actual"
    let mismatched_head = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: Some("head_actual".to_string()),
        parent_heads: Vec::new(),
        generation: 1,
        updated_at: "2026-11-10T08:05:00Z".to_string(),
    };
    provider.publish_view_head("main", "head_spoofed", &mismatched_head.encrypt_to_bytes(mgr.master_key()).unwrap()).unwrap();

    // Discover tips MUST FAIL with ID mismatch error!
    let res = mgr.discover_remote_view_tips("main", provider.as_ref());
    assert!(res.is_err());
    let err_msg = res.err().unwrap().to_string();
    assert!(err_msg.contains("View head ID mismatch"), "must reject path ID mismatch: {err_msg}");

    // Remove the spoofed file
    let spoofed_file = remote_dir.join("heads").join("main").join("head_spoofed.head");
    std::fs::remove_file(spoofed_file).unwrap();

    // 3. Empty genesis head is implicitly subsumed once a non-empty head exists
    let genesis_head = tarfs_tar::ViewHead {
        view_name: "main".to_string(),
        head_layer_id: None,
        parent_heads: Vec::new(),
        generation: 0,
        updated_at: "2026-11-10T07:00:00Z".to_string(),
    };
    provider.publish_view_head("main", "genesis", &genesis_head.encrypt_to_bytes(mgr.master_key()).unwrap()).unwrap();

    // Discovery returns only the non-empty tip (genesis is subsumed)
    let tips = mgr.discover_remote_view_tips("main", provider.as_ref()).unwrap();
    assert_eq!(tips.len(), 1);
    assert_eq!(tips[0].0, "head_valid");
    // Filesystem sync-folder provider keeps heads immutable (0 trimmed); authoritative providers trim genesis.
    assert_eq!(mgr.prune_subsumed_heads("main", provider.as_ref()).unwrap(), 0);
    let auth_provider = std::sync::Arc::new(
        MockRemoteStorageProvider::new("mock").with_head_trimming(true),
    );
    auth_provider
        .publish_view_head("main", "genesis", &genesis_head.encrypt_to_bytes(mgr.master_key()).unwrap())
        .unwrap();
    auth_provider
        .publish_view_head("main", "head_valid", &valid_head.encrypt_to_bytes(mgr.master_key()).unwrap())
        .unwrap();
    assert_eq!(mgr.prune_subsumed_heads("main", auth_provider.as_ref()).unwrap(), 1);
    assert!(auth_provider.get_view_head_by_id("main", "genesis").unwrap().is_none());
}

#[test]
fn test_sibling_tips_workflow_and_merging() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let v = mgr.open_view("main").unwrap();
    v.write_full_file("shared.txt", b"base").unwrap();
    let _snap_base = v.snapshot("base", false).unwrap();

    // Create sibling branch 1
    v.write_full_file("file_a.txt", b"branch_a").unwrap();
    let _snap_a = v.snapshot("branch a", false).unwrap();

    // Clone and create sibling branch 2
    let v_clone = mgr.clone_view("main", "branch_b").unwrap();
    v_clone.write_full_file("file_b.txt", b"branch_b").unwrap();
    let snap_b = v_clone.snapshot("branch b", false).unwrap();

    // Sibling tips on main: set sibling tips to include snap_b.layer_id
    v.set_sibling_tips(vec![snap_b.layer_id.clone()]);
    assert_eq!(v.sibling_tips().len(), 1);

    // Merge all sibling tips
    let reports = v.merge_sibling_tips().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(v.sibling_tips().is_empty(), "sibling tips must be cleared after merge");

    // Verify content from both branches exists in view
    let attr_a = v.getattr("file_a.txt").unwrap();
    let attr_b = v.getattr("file_b.txt").unwrap();
    assert_eq!(attr_a.size, 8);
    assert_eq!(attr_b.size, 8);
}

#[test]
fn test_filesystem_provider_serializes_mount_registration_and_trimming() {
    let tmp = tempfile::tempdir().unwrap();
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(tmp.path()));

    provider.publish_view_head("main", "head_ancestor", b"ANCESTOR").unwrap();
    provider.publish_view_head("main", "head_tip", b"TIP").unwrap();

    let p1 = provider.clone();
    let p2 = provider.clone();

    // Barrier or synchronized execution: Thread 1 registers mount, Thread 2 trims
    let h1 = std::thread::spawn(move || {
        let record = MountRecord::new("m_race", "client1", "head_ancestor", "2026-11-10T08:00:00Z", None);
        p1.register_mount("main", &record).unwrap();
    });

    let h2 = std::thread::spawn(move || {
        // Yield briefly to let h1 start
        std::thread::sleep(std::time::Duration::from_millis(10));
        let proof = get_test_proof("main", "head_ancestor", "head_tip");
        p2.trim_subsumed_head("main", "head_ancestor", "head_tip", &proof)
    });

    h1.join().unwrap();
    let trim_res = h2.join().unwrap();

    // In current, trimming returns false and retains all heads
    assert_eq!(trim_res.unwrap(), false, "trim must be refused and heads retained in current");
    assert!(provider.get_view_head_by_id("main", "head_ancestor").unwrap().is_some());
    assert!(provider.get_view_head_by_id("main", "head_tip").unwrap().is_some());
}

#[test]
fn test_vault_manager_surfaces_single_remote_descendant_without_altering_mounted_image() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    let v = mgr.open_view("main").unwrap();
    v.write("local.txt", 0, b"local version").unwrap();
    let snap1 = v.snapshot("Commit 1", false).unwrap();
    let h1_id = snap1.layer_id.clone();
    assert_eq!(v.head_layer_id(), Some(h1_id.clone()));

    // Remote advances to H2 (a real descendant layer from a second client)
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    std::fs::create_dir_all(&vault_b).unwrap();
    std::fs::copy(tmp.path().join("vault/tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = tarfs_vfs::VaultManager::open_with_passphrase(vault_b, cache_b, "secret").unwrap();
    mgr_b.set_remote_provider(provider.clone());
    let vb = mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();
    vb.write("remote.txt", 0, b"remote version").unwrap();
    let snap2 = vb.snapshot("Commit 2", false).unwrap();
    let h2_id = snap2.layer_id.clone();

    // Call refresh_remote_tips: must surface h2_id as an unmerged incoming tip!
    let unmerged = mgr.refresh_remote_tips("main").unwrap();
    assert_eq!(unmerged, vec![h2_id.clone()]);
    assert_eq!(v.sibling_tips(), vec![h2_id]);

    // Mounted image is NOT silently altered: local head remains h1_id
    assert_eq!(v.head_layer_id(), Some(h1_id));
}

#[test]
fn test_local_view_receives_persistent_client_identity_and_propagates_integrity_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    // 1. Verify open_view attaches persistent machine ID and session ID to local view
    let v = mgr.open_view("main").unwrap();
    let (mid, sid) = v.client_identity();
    assert_eq!(mid, Some(mgr.machine_id.clone()));
    assert_eq!(sid, Some(mgr.session_id.clone()));
    assert!(v.session_lock().is_some(), "view must hold the session liveness lock");

    // Also verify cached view returns the same identity
    let v_cached = mgr.open_view("main").unwrap();
    assert_eq!(v_cached.client_identity(), (Some(mgr.machine_id.clone()), Some(mgr.session_id.clone())));

    // 2. Publish a corrupted head on the provider
    provider.publish_view_head("main", "corrupt_head", b"NOT_VALID_ENCRYPTED_HEAD_BYTES").unwrap();

    // Calling refresh_remote_tips must propagate the authentication/integrity error rather than silently hiding it
    let err = mgr.refresh_remote_tips("main");
    assert!(err.is_err(), "integrity error on remote head must be propagated");

    // Calling open_view on an already-cached view must ALSO propagate the corrupt head integrity error!
    let open_cached_err = mgr.open_view("main");
    assert!(open_cached_err.is_err(), "cached view open must propagate integrity error");
}

#[test]
fn test_storage_permission_denied_propagates_and_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let heads_dir = remote_dir.join("heads").join("main");
    std::fs::create_dir_all(&heads_dir).unwrap();
    let dummy_head = heads_dir.join("dummy.head");
    std::fs::write(&dummy_head, b"dummy").unwrap();

    // Revoke read permission from heads directory
    std::fs::set_permissions(&heads_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    // Storage access failure (PermissionDenied) must propagate error, NOT report empty tips
    let refresh_err = mgr.refresh_remote_tips("main");
    assert!(refresh_err.is_err(), "permission error on remote provider must propagate");

    // Restore permissions for cleanup
    let _ = std::fs::set_permissions(&heads_dir, std::fs::Permissions::from_mode(0o700));
}

#[test]
fn test_mock_provider_offline_returns_empty_tips_for_offline_operation() {
    let tmp = tempfile::tempdir().unwrap();
    let mock = std::sync::Arc::new(MockRemoteStorageProvider::new("mock-offline"));
    mock.publish_view_head("main", "head_mock", b"BYTES").unwrap();

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(mock.clone());

    // Set mock provider offline
    mock.set_offline(true);

    // When provider is genuinely offline, refresh_remote_tips must return Ok(empty) to support offline mode
    let tips = mgr.refresh_remote_tips("main").unwrap();
    assert!(tips.is_empty(), "offline provider must yield empty tips to permit offline operation");
}

#[test]
fn test_metadata_integrity_errors_propagate_independent_of_offline_reader_setting() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote");
    let provider = std::sync::Arc::new(FilesystemRemoteStorageProvider::new(&remote_dir));

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    mgr.set_remote_provider(provider.clone());

    // Set the reader to offline mode
    mgr.tar_reader().set_offline(true);

    // Publish corrupt head on remote
    provider.publish_view_head("main", "corrupt_head", b"CORRUPT_BYTES").unwrap();

    // Even when reader is offline, corrupt remote head metadata MUST propagate error rather than being suppressed
    let refresh_err = mgr.refresh_remote_tips("main");
    assert!(refresh_err.is_err(), "integrity corruption on provider must fail closed even when offline");
}

#[test]
fn test_head_trimming_proof_binding_and_lease_coordination() {
    let mock = MockRemoteStorageProvider::new("authoritative-cloud").with_head_trimming(true);

    mock.publish_view_head("main", "head_ancestor", b"ANCESTOR_BYTES").unwrap();
    mock.publish_view_head("main", "head_active_tip", b"TIP_BYTES").unwrap();

    // 1. Forged / replayed proof with mismatched view name is rejected
    let bad_view_proof = SubsumptionProof::new("other_view", "head_ancestor", "head_active_tip");
    assert!(mock.trim_subsumed_head("main", "head_ancestor", "head_active_tip", &bad_view_proof).is_err());

    // 2. Forged proof with mismatched candidate head is rejected
    let bad_cand_proof = SubsumptionProof::new("main", "different_head", "head_active_tip");
    assert!(mock.trim_subsumed_head("main", "head_ancestor", "head_active_tip", &bad_cand_proof).is_err());

    // 3. Forged proof with mismatched retained tip is rejected
    let bad_tip_proof = SubsumptionProof::new("main", "head_ancestor", "different_tip");
    assert!(mock.trim_subsumed_head("main", "head_ancestor", "head_active_tip", &bad_tip_proof).is_err());

    // 4. Candidate being its own retained tip is rejected
    let self_proof = SubsumptionProof::new("main", "head_active_tip", "head_active_tip");
    assert!(mock.trim_subsumed_head("main", "head_active_tip", "head_active_tip", &self_proof).is_err());

    // 5. Valid proof bound to (main, head_ancestor, head_active_tip)
    let valid_proof = SubsumptionProof::new("main", "head_ancestor", "head_active_tip");

    // 6. Active mount pointing to head_ancestor protects it from deletion
    let active_mount = MountRecord::new("mount_lease_1", "client_A", "head_ancestor", "2026-11-10T12:00:00Z", None);
    mock.register_mount("main", &active_mount).unwrap();

    let trimmed = mock.trim_subsumed_head("main", "head_ancestor", "head_active_tip", &valid_proof).unwrap();
    assert!(!trimmed, "candidate head must not be trimmed while an active mount lease references it");
    assert!(mock.get_view_head_by_id("main", "head_ancestor").unwrap().is_some());

    // 7. After unmounting, trimming succeeds authoritatively
    assert!(mock.remove_mount("main", "mount_lease_1").unwrap());
    let trimmed_success = mock.trim_subsumed_head("main", "head_ancestor", "head_active_tip", &valid_proof).unwrap();
    assert!(trimmed_success, "candidate head must be trimmed when proof is valid and no active mount leases protect it");
    assert!(mock.get_view_head_by_id("main", "head_ancestor").unwrap().is_none(), "head_ancestor must be removed");
    assert!(mock.get_view_head_by_id("main", "head_active_tip").unwrap().is_some(), "head_active_tip must be preserved");

    // 8. Sole head cannot be trimmed
    let sole_proof = SubsumptionProof::new("main", "head_active_tip", "nonexistent_tip");
    assert!(mock.trim_subsumed_head("main", "head_active_tip", "nonexistent_tip", &sole_proof).is_err());
}

