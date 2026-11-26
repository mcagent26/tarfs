//! Disk full (`ENOSPC`) fail-closed simulation E2E test (`chaos_enospc`).

use std::fs;
use std::sync::Arc;
use tarfs_vfs::{MockRemoteStorageProvider, VaultManager};

#[test]
fn test_chaos_enospc_and_readonly_upper_fails_closed_preserving_committed_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let passphrase = "e2e-enospc-secret";

    let provider = Arc::new(MockRemoteStorageProvider::new("enospc_mock"));
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), passphrase, None)
        .unwrap();
    mgr.set_remote_provider(provider.clone());

    let view = mgr.open_view("main").unwrap();
    view.write_full_file("stable.txt", b"committed-before-enospc\n")
        .unwrap();
    let snap1 = view.snapshot("committed base", false).unwrap();

    // 1. Simulate remote storage exhaustion / write failure during snapshot upload.
    view.write_full_file("new_large.txt", b"should-fail-closed\n")
        .unwrap();
    provider.set_fail_uploads(true);
    let snap2_res = view.snapshot("fail on enospc", false);
    assert!(
        snap2_res.is_err(),
        "snapshot must fail closed when remote layer write fails"
    );

    // 2. Verify clean lower-layer reads still succeed (graceful read-only degradation).
    assert_eq!(
        view.read("stable.txt", 0, 64).unwrap(),
        b"committed-before-enospc\n"
    );
    assert_eq!(
        view.head_layer_id().as_deref(),
        Some(snap1.layer_id.as_str())
    );

    // 3. Simulate local upper/staging directory unwritable (read-only permissions) on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let upper_dir = cache_dir.join("upper/main");
        if upper_dir.exists() {
            let orig_perms = fs::metadata(&upper_dir).unwrap().permissions();
            fs::set_permissions(&upper_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let write_res = view.write_full_file("blocked_write.txt", b"cannot-write");
            // Restore permissions before asserting so TempDir cleanup succeeds.
            fs::set_permissions(&upper_dir, orig_perms).unwrap();
            assert!(
                write_res.is_err(),
                "writing new file into read-only upper directory must fail closed"
            );
        }
    }

    // 4. Pre-existing committed snapshot remains intact on reopen.
    drop(view);
    drop(mgr);
    let mgr2 = VaultManager::open_with_passphrase(vault_dir, cache_dir, passphrase).unwrap();
    let view2 = mgr2.open_view("main").unwrap();
    assert_eq!(
        view2.read("stable.txt", 0, 64).unwrap(),
        b"committed-before-enospc\n"
    );
}
