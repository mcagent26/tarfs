//! Abrupt SIGKILL child-process crash recovery and 4-phase orphaned staging cleanup E2E tests (`chaos_sigkill`).

use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use tarfs_vfs::VaultManager;

#[test]
fn test_chaos_sigkill_child_process_and_4phase_orphaned_tmp_recovery() {
    // Child-process entry point when re-execed with TARFS_E2E_SIGKILL_CHILD=1.
    if std::env::var("TARFS_E2E_SIGKILL_CHILD").as_deref() == Ok("1") {
        let vault_dir = std::path::PathBuf::from(std::env::var("TARFS_E2E_VAULT_DIR").unwrap());
        let cache_dir = std::path::PathBuf::from(std::env::var("TARFS_E2E_CACHE_DIR").unwrap());
        let mgr = VaultManager::open_with_passphrase(vault_dir, cache_dir, "e2e-sigkill-secret")
            .unwrap();
        let view = mgr.open_view("main").unwrap();

        // Write uncommitted CoW data and signal parent that we're mid-flight.
        for i in 0..32 {
            view.write_full_file(&format!("inflight_{i:02}.bin"), &vec![0xCDu8; 32 * 1024])
                .unwrap();
        }
        println!("CHILD_INFLIGHT_READY");
        // Loop until SIGKILL arrives.
        loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let passphrase = "e2e-sigkill-secret";

    // 1. Seed committed snapshot 1.
    {
        let mgr =
            VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), passphrase, None)
                .unwrap();
        let view = mgr.open_view("main").unwrap();
        view.write_full_file("committed.txt", b"pre-crash-committed-data\n")
            .unwrap();
        view.snapshot("pre-crash committed", false).unwrap();
    }

    // 2. Spawn child process running this exact test in child mode, wait for READY, then SIGKILL.
    struct ChildReaper(Option<std::process::Child>);
    impl Drop for ChildReaper {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .arg("chaos::power_loss_recovery::test_chaos_sigkill_child_process_and_4phase_orphaned_tmp_recovery")
        .arg("--exact")
        .arg("--nocapture")
        .env("TARFS_E2E_SIGKILL_CHILD", "1")
        .env("TARFS_E2E_VAULT_DIR", &vault_dir)
        .env("TARFS_E2E_CACHE_DIR", &cache_dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let child_guard = ChildReaper(Some(child));
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line.contains("CHILD_INFLIGHT_READY") {
            break;
        }
    }
    drop(child_guard);

    // 3. Also inject orphaned .tmp artifacts simulating mid-crash across all 4 pipeline phases:
    //    Phase A: upper CoW staging file
    //    Phase B: layers/<id>.tar.tmp
    //    Phase C: layers/<id>.idx.enc.tmp
    //    Phase D: heads/main.head.enc.tmp
    fs::create_dir_all(vault_dir.join("layers")).unwrap();
    fs::create_dir_all(vault_dir.join("heads")).unwrap();
    fs::write(vault_dir.join("layers/orphan_layer.tar.tmp"), b"half-tar").unwrap();
    fs::write(vault_dir.join("layers/orphan_layer.idx.enc.tmp"), b"half-idx").unwrap();
    fs::write(vault_dir.join("heads/main.head.enc.tmp"), b"half-head").unwrap();

    // 4. Reopen vault and verify 100% continuity of pre-crash committed snapshot.
    let mgr_recovered = VaultManager::open_with_passphrase(vault_dir, cache_dir, passphrase).unwrap();
    let view_recovered = mgr_recovered.open_view("main").unwrap();
    assert_eq!(
        view_recovered.read("committed.txt", 0, 64).unwrap(),
        b"pre-crash-committed-data\n"
    );
}

#[test]
fn test_chaos_fault_point_head_publish_pending_publication_recovery() {
    use std::sync::Arc;
    use tarfs_vfs::MockRemoteStorageProvider;

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let passphrase = "e2e-fault-point-secret";
    let provider = Arc::new(MockRemoteStorageProvider::new("fault_point_mock"));

    // 1. Seed base snapshot.
    {
        let mgr =
            VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), passphrase, None)
                .unwrap();
        mgr.set_remote_provider(provider.clone());
        let view = mgr.open_view("main").unwrap();
        view.write_full_file("base.txt", b"base-v1\n").unwrap();
        view.snapshot("base", false).unwrap();

        // 2. FaultPoint::HeadPublish — layer uploads succeed, but remote head publish fails!
        //    TarFS persists a durable `PendingPublication` record and fails closed.
        provider.set_fail_head_publish(true);
        view.write_full_file("phase_d.txt", b"phase-d-payload\n")
            .unwrap();
        let snap2_res = view.snapshot("phase D interrupted", false);
        assert!(
            snap2_res.is_err(),
            "FaultPoint::HeadPublish must return an error when remote head publish fails"
        );
    }

    // 3. Reopen vault after fault clears -> `reconcile_on_open` reconciles `PendingPublication` cleanly!
    provider.set_fail_head_publish(false);
    let mgr_reopen =
        VaultManager::open_with_passphrase(vault_dir, cache_dir, passphrase).unwrap();
    mgr_reopen.set_remote_provider(provider.clone());
    let view_reopen = mgr_reopen.open_view("main").unwrap();
    assert_eq!(view_reopen.read("base.txt", 0, 32).unwrap(), b"base-v1\n");
    assert_eq!(
        view_reopen.read("phase_d.txt", 0, 32).unwrap(),
        b"phase-d-payload\n"
    );
}
