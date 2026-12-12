//! Integration tests for the `tarfs` CLI.
//!
//! Exercises CLI command workflows, detached mounts against a background daemon,
//! and automated conflict strategies.
#![allow(clippy::disallowed_methods)]

use anyhow::Result;
use std::fs;
use std::sync::Arc;
use tarfs_vfs::VaultManager;
use tarfsd::{build_router, DaemonState};

#[tokio::test]
#[ignore = "Live TCP loopback connect requires unsandboxed host permissions"]
async fn test_cli_detached_mount_and_unmount_via_daemon() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");

    // 1. Initialize vault
    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "password123",
        None,
    )?;

    // 2. Start a test daemon HTTPS server
    let runtime_dir = tmp.path().join("runtime");
    fs::create_dir_all(&runtime_dir)?;
    let state = Arc::new(DaemonState::new(runtime_dir.clone(), false));
    state.add_vault(mgr);
    let app = build_router(state.clone());

    let (tls_cfg, tls_info) = tarfsd::load_or_generate_tls_config(&runtime_dir, None, None)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let local_addr = listener.local_addr()?;
    let daemon_url = format!("https://{}", local_addr);

    tokio::spawn(async move {
        let _ = tarfsd::serve_https(listener, tls_cfg, app).await;
    });

    // 3. Request detached mount via daemon over HTTPS
    let cert_pem = fs::read(&tls_info.cert_path)?;
    let cert = reqwest::Certificate::from_pem(&cert_pem)?;
    let client = reqwest::Client::builder()
        .add_root_certificate(cert)
        .build()?;
    let mount_url = format!("{}/api/v1/views/main/mount", daemon_url);
    let resp: serde_json::Value = client
        .post(&mount_url)
        .json(&serde_json::json!({
            "mount_point": mount_dir.to_string_lossy(),
            "local_only": true,
        }))
        .send()
        .await?
        .json()
        .await?;

    assert_eq!(resp["ok"], true);
    assert!(mount_dir.exists());

    // Write a file in the mounted directory
    fs::write(mount_dir.join("test.txt"), b"Written via detached mount")?;

    // 4. Request snapshot via daemon
    let snap_url = format!("{}/api/v1/views/main/snapshot", daemon_url);
    let sresp: serde_json::Value = client
        .post(&snap_url)
        .json(&serde_json::json!({ "message": "detached snapshot" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(sresp["ok"], true);

    // 5. Request unmount via daemon
    let unmount_url = format!("{}/api/v1/views/main/unmount", daemon_url);
    let uresp: serde_json::Value = client
        .post(&unmount_url)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(uresp["ok"], true);
    assert_eq!(uresp["data"]["unmounted"], true);

    Ok(())
}

#[tokio::test]
#[ignore = "Native OS Keychain integration requires live unlocked Keychain session"]
async fn test_cli_keychain_enroll_and_unlock() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    // 1. Initialize vault with passphrase
    tarfs_cli::handlers::vault::handle_init(
        vault_dir.clone(),
        cache_dir.clone(),
        Some("passphrase123".to_string()),
        false,
        None,
        2,
        false,
    )?;

    // 2. Enroll OS keychain slot via CLI handler ()
    let empty_remote = tarfs_cli::handlers::vault::CliRemoteOptions {
        remote_dir: None,
        cloud_cfg: None,
        cloud_secret: None,
        stream_buffer_mb: 2,
        stream_mode: false,
    };
    tarfs_cli::handlers::keychain::handle_keychain(
        tarfs_cli::KeychainSubcommand::Enroll {
            vault_dir: vault_dir.clone(),
            cache_dir: cache_dir.clone(),
            passphrase: Some("passphrase123".to_string()),
        },
        &empty_remote,
    )?;

    // 3. Inspect tarfs.vault header on disk: verify key slot was enrolled
    let header = tarfs_crypto::VaultHeader::load_from_file(&vault_dir.join("tarfs.vault"))?;
    assert!(
        header.slots.iter().any(|s| matches!(s.kind, tarfs_crypto::KeySlotKind::Keychain { .. })),
        "Vault header must contain enrolled Keychain slot"
    );

    // 4. Open vault without passphrase, verifying automatic unlock via Keychain
    let mgr = tarfs_cli::handlers::vault::open_vault(
        vault_dir,
        cache_dir,
        None,
        None,
        2,
        false,
    )?;
    assert_eq!(mgr.header.vault_id, header.vault_id);

    Ok(())
}

#[tokio::test]
async fn test_cli_standalone_unmount_and_cleanups() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");
    let remote_dir = tmp.path().join("remote");

    // Initialize vault with passphrase
    tarfs_cli::handlers::vault::handle_init(
        vault_dir.clone(),
        cache_dir.clone(),
        Some("passphrase123".to_string()),
        false,
        Some(remote_dir.clone()),
        2,
        false,
    )?;

    // Standalone unmount retries pending cleanups and handles explicit mount_point without error
    let remote_opts = tarfs_cli::handlers::vault::CliRemoteOptions {
        remote_dir: Some(remote_dir),
        cloud_cfg: None,
        cloud_secret: None,
        stream_buffer_mb: 2,
        stream_mode: false,
    };
    tarfs_cli::handlers::mount::handle_unmount(
        vault_dir,
        cache_dir,
        Some("passphrase123".to_string()),
        "main".to_string(),
        Some(mount_dir),
        &remote_opts,
        "https://127.0.0.1:9999", // non-running daemon URL falls back cleanly
        None,
    )
    .await?;

    Ok(())
}

#[tokio::test]
async fn test_cli_stream_mode_capabilities_check() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    // 1. Enabling stream_mode without remote provider must be rejected
    let err = tarfs_cli::handlers::vault::handle_init(
        vault_dir.clone(),
        cache_dir.clone(),
        Some("passphrase123".to_string()),
        false,
        None, // no remote provider
        2,
        true, // stream_mode = true
    )
    .unwrap_err();

    assert!(
        err.to_string().contains("requires a configured remote provider with streaming capabilities"),
        "Unexpected error: {:?}",
        err
    );

    // 2. Enabling stream_mode with a configured remote provider in fresh vault must succeed
    let vault_dir2 = tmp.path().join("vault2");
    let cache_dir2 = tmp.path().join("cache2");
    tarfs_cli::handlers::vault::handle_init(
        vault_dir2.clone(),
        cache_dir2.clone(),
        Some("passphrase123".to_string()),
        false,
        Some(remote_dir.clone()),
        2,
        true, // stream_mode = true
    )?;

    // 3. Opening vault in stream_mode with provider succeeds and reflects stream_mode
    let mgr = tarfs_cli::handlers::vault::open_vault(
        vault_dir2.clone(),
        cache_dir2.clone(),
        Some("passphrase123".to_string()),
        Some(remote_dir),
        2,
        true,
    )?;
    assert!(mgr.is_stream_mode());
    assert!(mgr.has_remote_provider());

    // 4. Opening vault in stream_mode WITHOUT provider is rejected
    let open_res = tarfs_cli::handlers::vault::open_vault(
        vault_dir2,
        cache_dir2,
        Some("passphrase123".to_string()),
        None, // no remote provider
        2,
        true, // stream_mode = true
    );
    assert!(open_res.is_err(), "Opening in stream_mode without provider must fail");
    let open_err = match open_res {
        Err(e) => e,
        Ok(_) => panic!("Expected error"),
    };

    assert!(
        open_err.to_string().contains("requires a configured remote provider with streaming capabilities"),
        "Unexpected error: {:?}",
        open_err
    );

    Ok(())
}
