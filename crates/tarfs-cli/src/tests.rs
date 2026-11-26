//! Unit tests for `tarfs-cli` argument parsing and command dispatch.

use clap::Parser;
use std::path::PathBuf;
use tarfs_cli::{Cli, Commands, KeychainSubcommand};

#[test]
fn test_cli_argument_parsing() {
    let cli = Cli::try_parse_from([
        "tarfs",
        "init",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--passphrase",
        "secret123",
        "--save-to-keychain",
    ])
    .unwrap();

    match cli.command {
        Commands::Init {
            vault_dir,
            cache_dir,
            passphrase,
            save_to_keychain,
        } => {
            assert_eq!(vault_dir, PathBuf::from("/tmp/vault"));
            assert_eq!(cache_dir, PathBuf::from("/tmp/cache"));
            assert_eq!(passphrase, Some("secret123".to_string()));
            assert!(save_to_keychain);
        }
        _ => panic!("Expected Init command"),
    }

    let merge_cli = Cli::try_parse_from([
        "tarfs",
        "merge",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--target-view",
        "main",
        "--source-view",
        "laptop",
        "--conflict-strategy",
        "newer",
    ])
    .unwrap();

    match merge_cli.command {
        Commands::Merge {
            target_view,
            source_view,
            conflict_strategy,
            ..
        } => {
            assert_eq!(target_view, "main");
            assert_eq!(source_view, Some("laptop".to_string()));
            assert_eq!(conflict_strategy, "newer");
        }
        _ => panic!("Expected Merge command"),
    }

    let remote_cli = Cli::try_parse_from([
        "tarfs",
        "--remote-dir",
        "/cloud/drive",
        "snapshot",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
    ])
    .unwrap();

    assert_eq!(remote_cli.remote_dir, Some(PathBuf::from("/cloud/drive")));
    assert_eq!(remote_cli.stream_buffer_mb, 2); // default 2 MiB BDP buffer
    assert!(!remote_cli.stream_mode);
    match remote_cli.command {
        Commands::Snapshot { view, .. } => {
            assert_eq!(view, "main");
        }
        _ => panic!("Expected Snapshot command"),
    }

    let custom_bdp_cli = Cli::try_parse_from([
        "tarfs",
        "--remote-dir",
        "/cloud/drive",
        "--stream-buffer-mb",
        "4",
        "--stream-mode",
        "snapshot",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
    ])
    .unwrap();
    assert_eq!(custom_bdp_cli.stream_buffer_mb, 4);
    assert!(custom_bdp_cli.stream_mode);

    let mount_cli = Cli::try_parse_from([
        "tarfs",
        "mount",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
        "--mount-point",
        "/tmp/mnt",
        "--detach",
    ])
    .unwrap();
    match mount_cli.command {
        Commands::Mount {
            vault_dir,
            cache_dir,
            view,
            mount_point,
            passphrase,
            read_only,
            detach,
            mount_backend,
            list,
            prune,
        } => {
            assert_eq!(vault_dir, PathBuf::from("/tmp/vault"));
            assert_eq!(cache_dir, PathBuf::from("/tmp/cache"));
            assert_eq!(view, "main");
            assert_eq!(mount_point, Some(PathBuf::from("/tmp/mnt")));
            assert_eq!(passphrase, None);
            assert!(!read_only);
            assert!(detach);
            assert_eq!(mount_backend, tarfs_cli::commands::MountBackend::Projection);
            assert!(!list);
            assert!(!prune);
        }
        _ => panic!("Expected Mount command"),
    }

    let mount_list_cli = Cli::try_parse_from([
        "tarfs",
        "mount",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
        "--list",
    ])
    .unwrap();
    match mount_list_cli.command {
        Commands::Mount { list, .. } => assert!(list),
        _ => panic!("Expected Mount command with --list"),
    }

    let kc_cli = Cli::try_parse_from([
        "tarfs",
        "keychain",
        "enroll",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--passphrase",
        "my-secret",
    ])
    .unwrap();
    match kc_cli.command {
        Commands::Keychain { action } => match action {
            KeychainSubcommand::Enroll {
                vault_dir,
                cache_dir,
                passphrase,
            } => {
                assert_eq!(vault_dir, PathBuf::from("/tmp/vault"));
                assert_eq!(cache_dir, PathBuf::from("/tmp/cache"));
                assert_eq!(passphrase, Some("my-secret".to_string()));
            }
            _ => panic!("Expected Keychain Enroll subcommand"),
        },
        _ => panic!("Expected Keychain command"),
    }

    let status_cli = Cli::try_parse_from([
        "tarfs",
        "status",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "laptop",
    ])
    .unwrap();
    match status_cli.command {
        Commands::Status { view, .. } => assert_eq!(view, "laptop"),
        _ => panic!("Expected Status command"),
    }

    let conflicts_cli = Cli::try_parse_from([
        "tarfs",
        "conflicts",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
    ])
    .unwrap();
    match conflicts_cli.command {
        Commands::Conflicts { view, .. } => assert_eq!(view, "main"),
        _ => panic!("Expected Conflicts command"),
    }

    // Mount backend flag parsing
    let mount_default = Cli::try_parse_from([
        "tarfs",
        "mount",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
        "--mount-point",
        "/tmp/mnt",
    ])
    .unwrap();
    match mount_default.command {
        Commands::Mount { mount_backend, .. } => {
            assert_eq!(mount_backend, tarfs_cli::commands::MountBackend::Projection);
        }
        _ => panic!("Expected Mount command"),
    }

    let mount_fp = Cli::try_parse_from([
        "tarfs",
        "mount",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
        "--mount-backend",
        "fileprovider",
    ])
    .unwrap();
    match mount_fp.command {
        Commands::Mount { mount_backend, mount_point, .. } => {
            assert_eq!(mount_backend, tarfs_cli::commands::MountBackend::Fileprovider);
            assert!(mount_point.is_none());
        }
        _ => panic!("Expected Mount command"),
    }

    let mount_fskit = Cli::try_parse_from([
        "tarfs",
        "mount",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
        "--view",
        "main",
        "--mount-point",
        "/Volumes/TarFS",
        "--mount-backend",
        "fskit",
    ])
    .unwrap();
    match mount_fskit.command {
        Commands::Mount { mount_backend, mount_point, .. } => {
            assert_eq!(mount_backend, tarfs_cli::commands::MountBackend::Fskit);
            assert_eq!(mount_point, Some(PathBuf::from("/Volumes/TarFS")));
        }
        _ => panic!("Expected Mount command"),
    }

    // HTTPS-only loopback default
    let default_daemon_cli = Cli::try_parse_from(["tarfs", "daemon-status"]).unwrap();
    assert_eq!(default_daemon_cli.daemon_url, "https://127.0.0.1:7860");
    assert!(default_daemon_cli.tls_cert.is_none());

    let custom_cert_cli = Cli::try_parse_from([
        "tarfs",
        "--tls-cert",
        "/tmp/cert.pem",
        "daemon-status",
    ])
    .unwrap();
    assert_eq!(custom_cert_cli.tls_cert, Some(PathBuf::from("/tmp/cert.pem")));
}

#[test]
fn test_build_daemon_client_tls_cert_validation() {
    // Missing explicit cert fails closed
    let missing = PathBuf::from("/nonexistent/tarfsd-cert.pem");
    assert!(tarfs_cli::handlers::client::build_daemon_client(Some(&missing)).is_err());

    // Default client builds cleanly
    assert!(tarfs_cli::handlers::client::build_daemon_client(None).is_ok());
}

#[test]
fn test_cli_cloud_provider_flags() {
    let s3_cli = Cli::try_parse_from([
        "tarfs",
        "--cloud-provider",
        "s3",
        "--cloud-namespace",
        "MyOrg",
        "--cloud-vault",
        "WorkVault",
        "--cloud-keychain-account",
        "s3-work",
        "--s3-bucket",
        "my-bucket",
        "--s3-region",
        "us-west-2",
        "--s3-endpoint",
        "https://r2.example.com",
        "--s3-access-key",
        "AKIA_EXAMPLE",
        "views",
        "--vault-dir",
        "/tmp/vault",
        "--cache-dir",
        "/tmp/cache",
    ])
    .unwrap();

    let cfg = s3_cli.cloud_config().expect("cloud_config should be Some");
    assert_eq!(cfg.provider, Some(tarfs_cloud::CloudProviderKind::S3));
    assert_eq!(cfg.namespace.as_deref(), Some("MyOrg"));
    assert_eq!(cfg.vault_name.as_deref(), Some("WorkVault"));
    assert_eq!(cfg.keychain_account.as_deref(), Some("s3-work"));
    assert_eq!(cfg.s3_bucket.as_deref(), Some("my-bucket"));
    assert_eq!(cfg.s3_region.as_deref(), Some("us-west-2"));
    assert_eq!(cfg.s3_endpoint.as_deref(), Some("https://r2.example.com"));
    assert_eq!(cfg.s3_access_key.as_deref(), Some("AKIA_EXAMPLE"));
}

#[test]
fn test_cloud_remote_options_propagated_to_all_subcommands() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let remote_dir = tmp.path().join("remote");

    let cli = Cli::try_parse_from([
        "tarfs",
        "--cloud-provider",
        "local-sync",
        "--remote-dir",
        remote_dir.to_str().unwrap(),
        "views",
        "--vault-dir",
        vault_dir.to_str().unwrap(),
        "--cache-dir",
        cache_dir.to_str().unwrap(),
        "--passphrase",
        "test-pass",
    ])
    .unwrap();

    let remote = tarfs_cli::handlers::vault::CliRemoteOptions {
        remote_dir: cli.remote_dir.clone(),
        cloud_cfg: cli.cloud_config(),
        cloud_secret: None,
        stream_buffer_mb: cli.stream_buffer_mb,
        stream_mode: cli.stream_mode,
    };

    tarfs_cli::handlers::vault::handle_init_with_remote(
        vault_dir.clone(),
        cache_dir.clone(),
        Some("test-pass".to_string()),
        false,
        &remote,
    )
    .unwrap();

    // Non-init subcommands (`views`, `snapshot`, `status`) must honor `CliRemoteOptions`
    tarfs_cli::handlers::view::handle_views(
        vault_dir.clone(),
        cache_dir.clone(),
        Some("test-pass".to_string()),
        &remote,
    )
    .unwrap();
    tarfs_cli::handlers::ops::handle_snapshot(
        vault_dir.clone(),
        cache_dir.clone(),
        Some("test-pass".to_string()),
        "main".to_string(),
        "cli snapshot".to_string(),
        true,
        &remote,
    )
    .unwrap();
    tarfs_cli::handlers::view::handle_status(
        vault_dir,
        cache_dir,
        Some("test-pass".to_string()),
        "main".to_string(),
        &remote,
    )
    .unwrap();
}

#[test]
fn test_cli_restore_command_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let backup_dir = tmp.path().join("backup");
    let restored_dir = tmp.path().join("restored");

    let mgr =
        tarfs_vfs::VaultManager::init_vault(vault_dir, cache_dir, "cli-restore-pass", None).unwrap();
    let main = mgr.open_view("main").unwrap();
    main.write_full_file("hello.txt", b"restored via cli").unwrap();
    main.backup(Some(&backup_dir)).unwrap();

    let remote = tarfs_cli::handlers::vault::CliRemoteOptions {
        remote_dir: None,
        cloud_cfg: None,
        cloud_secret: None,
        stream_buffer_mb: 2,
        stream_mode: false,
    };
    tarfs_cli::handlers::ops::handle_restore(
        backup_dir,
        restored_dir.clone(),
        Some("cli-restore-pass".to_string()),
        false,
        false,
        false,
        &remote,
    )
    .unwrap();

    let reopened = tarfs_vfs::VaultManager::open_with_passphrase(
        restored_dir,
        tmp.path().join("verify_cache"),
        "cli-restore-pass",
    )
    .unwrap();
    let buf = reopened
        .open_view("main")
        .unwrap()
        .read("hello.txt", 0, 1024)
        .unwrap();
    assert_eq!(buf, b"restored via cli");
}
