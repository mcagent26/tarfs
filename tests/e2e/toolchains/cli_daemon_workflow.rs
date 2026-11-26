//! Full-stack `tarfs` CLI & `tarfsd` daemon subprocess lifecycle E2E tests (`e2e_cli_daemon`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn find_workspace_binary(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let target_dir = exe.parent()?.parent()?; // target/debug/deps -> target/debug
    let candidate = target_dir.join(name);
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

#[test]
fn test_e2e_cli_subprocess_init_snapshot_backup_compact_lifecycle() {
    let Some(tarfs_bin) = find_workspace_binary("tarfs") else {
        eprintln!("Skipping CLI subprocess E2E test: `tarfs` binary not found in target/debug");
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let backup_dir = tmp.path().join("backup");
    let passphrase = "e2e-cli-secret";

    // 1. `tarfs init`
    let init_out = Command::new(&tarfs_bin)
        .args([
            "init",
            "--vault-dir",
            vault_dir.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
        ])
        .env("TARFS_PASSPHRASE", passphrase)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "tarfs init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(vault_dir.join("tarfs.vault").exists());

    // 2. Write via VaultManager, then snapshot, backup, and compact via `tarfs` CLI.
    {
        let mgr =
            tarfs_vfs::VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), passphrase)
                .unwrap();
        let view = mgr.open_view("main").unwrap();
        view.write_full_file("hello_cli.txt", b"cli-lifecycle-payload\n")
            .unwrap();
    }

    let snap_out = Command::new(&tarfs_bin)
        .args([
            "snapshot",
            "--vault-dir",
            vault_dir.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--view",
            "main",
            "--message",
            "cli snapshot 1",
        ])
        .env("TARFS_PASSPHRASE", passphrase)
        .output()
        .unwrap();
    assert!(
        snap_out.status.success(),
        "tarfs snapshot failed: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );

    let backup_out = Command::new(&tarfs_bin)
        .args([
            "backup",
            "--vault-dir",
            vault_dir.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--dest",
            backup_dir.to_str().unwrap(),
        ])
        .env("TARFS_PASSPHRASE", passphrase)
        .output()
        .unwrap();
    assert!(
        backup_out.status.success(),
        "tarfs backup failed: {}",
        String::from_utf8_lossy(&backup_out.stderr)
    );

    let compact_out = Command::new(&tarfs_bin)
        .args([
            "compact",
            "--vault-dir",
            vault_dir.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--view",
            "main",
        ])
        .env("TARFS_PASSPHRASE", passphrase)
        .output()
        .unwrap();
    assert!(
        compact_out.status.success(),
        "tarfs compact failed: {}",
        String::from_utf8_lossy(&compact_out.stderr)
    );
}

struct ChildGuard(Option<std::process::Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
#[ignore = "Live TCP loopback bind/connect requires unsandboxed host permissions"]
fn test_e2e_live_tarfsd_and_cli_full_mount_lifecycle() {
    let Some(tarfsd_bin) = find_workspace_binary("tarfsd") else {
        eprintln!("Skipping live daemon E2E test: `tarfsd` binary not found");
        return;
    };
    let Some(tarfs_bin) = find_workspace_binary("tarfs") else {
        eprintln!("Skipping live daemon E2E test: `tarfs` binary not found");
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");
    let runtime_dir = tmp.path().join("runtime");
    fs::create_dir_all(&runtime_dir).unwrap();
    let passphrase = "e2e-daemon-cli-secret";

    let init_out = Command::new(&tarfs_bin)
        .args([
            "init",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--cache",
            cache_dir.to_str().unwrap(),
        ])
        .env("TARFS_PASSPHRASE", passphrase)
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let daemon = Command::new(&tarfsd_bin)
        .args([
            "--bind",
            "127.0.0.1:18443",
            "--runtime-dir",
            runtime_dir.to_str().unwrap(),
            "--vault",
            vault_dir.to_str().unwrap(),
            "--cache",
            cache_dir.to_str().unwrap(),
        ])
        .env("TARFS_PASSPHRASE", passphrase)
        .spawn()
        .unwrap();
    let _daemon_guard = ChildGuard(Some(daemon));

    std::thread::sleep(std::time::Duration::from_millis(800));
    let daemon_url = "https://127.0.0.1:18443";
    let cert_path = runtime_dir.join("tarfsd.crt");

    let mount_out = Command::new(&tarfs_bin)
        .args([
            "mount",
            "--daemon-url",
            daemon_url,
            "--ca-cert",
            cert_path.to_str().unwrap(),
            "--view",
            "main",
            "--mount-point",
            mount_dir.to_str().unwrap(),
            "--local-only",
        ])
        .output()
        .unwrap();
    assert!(mount_out.status.success());

    fs::write(mount_dir.join("daemon_test.txt"), b"via-live-daemon\n").unwrap();

    let snap_out = Command::new(&tarfs_bin)
        .args([
            "snapshot",
            "--daemon-url",
            daemon_url,
            "--ca-cert",
            cert_path.to_str().unwrap(),
            "--view",
            "main",
            "--message",
            "live daemon snap",
        ])
        .output()
        .unwrap();
    assert!(snap_out.status.success());

    let unmount_out = Command::new(&tarfs_bin)
        .args([
            "unmount",
            "--daemon-url",
            daemon_url,
            "--ca-cert",
            cert_path.to_str().unwrap(),
            "--view",
            "main",
        ])
        .output()
        .unwrap();
    assert!(unmount_out.status.success());
}
