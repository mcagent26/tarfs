//! CLI command routing and dispatch handlers.

pub mod client;
pub mod keychain;
pub mod mount;
pub mod ops;
pub mod vault;
pub mod view;

use anyhow::Result;

use crate::commands::{Cli, Commands};

/// Route and execute the parsed CLI command.
pub async fn run(cli: Cli) -> Result<()> {
    let cloud_cfg = cli.cloud_config();
    let cloud_secret = if cli.cloud_secret_stdin {
        Some(vault::read_cloud_secret_stdin()?)
    } else {
        None
    };
    let remote = vault::CliRemoteOptions {
        remote_dir: cli.remote_dir,
        cloud_cfg,
        cloud_secret,
        stream_buffer_mb: cli.stream_buffer_mb,
        stream_mode: cli.stream_mode,
    };

    match cli.command {
        Commands::Init {
            vault_dir,
            cache_dir,
            passphrase,
            save_to_keychain,
        } => {
            vault::handle_init_with_remote(
                vault_dir,
                cache_dir,
                passphrase,
                save_to_keychain,
                &remote,
            )
        }

        Commands::Keychain { action } => {
            keychain::handle_keychain(action, &remote)
        }

        Commands::Views {
            vault_dir,
            cache_dir,
            passphrase,
        } => {
            view::handle_views(vault_dir, cache_dir, passphrase, &remote)
        }

        Commands::Clone {
            vault_dir,
            cache_dir,
            passphrase,
            source_view,
            new_view,
        } => {
            view::handle_clone(vault_dir, cache_dir, passphrase, source_view, new_view, &remote)
        }

        Commands::Mount {
            vault_dir,
            cache_dir,
            passphrase,
            view,
            mount_point,
            read_only,
            detach,
            mount_backend,
            list,
            prune,
        } => {
            mount::handle_mount(
                vault_dir,
                cache_dir,
                passphrase,
                view,
                mount_point,
                read_only,
                detach,
                mount_backend,
                list,
                prune,
                &remote,
                &cli.daemon_url,
                cli.tls_cert,
            )
            .await
        }

        Commands::Unmount {
            vault_dir,
            cache_dir,
            passphrase,
            view,
            mount_point,
        } => {
            mount::handle_unmount(
                vault_dir,
                cache_dir,
                passphrase,
                view,
                mount_point,
                &remote,
                &cli.daemon_url,
                cli.tls_cert,
            )
            .await
        }

        Commands::Sync {
            vault_dir,
            cache_dir,
            passphrase,
            view,
            mount_point,
        } => {
            mount::handle_sync(vault_dir, cache_dir, passphrase, view, mount_point, &remote)
        }

        Commands::Status {
            vault_dir,
            cache_dir,
            passphrase,
            view,
        } => {
            view::handle_status(vault_dir, cache_dir, passphrase, view, &remote)
        }

        Commands::Snapshot {
            vault_dir,
            cache_dir,
            passphrase,
            view,
            message,
            force,
        } => {
            ops::handle_snapshot(vault_dir, cache_dir, passphrase, view, message, force, &remote)
        }

        Commands::Backup {
            vault_dir,
            cache_dir,
            passphrase,
            view,
            dest,
        } => {
            ops::handle_backup(vault_dir, cache_dir, passphrase, view, dest, &remote)
        }

        Commands::Restore {
            backup_dir,
            target_vault_dir,
            passphrase,
            use_keychain,
            overwrite,
            publish_to_remote,
        } => ops::handle_restore(
            backup_dir,
            target_vault_dir,
            passphrase,
            use_keychain,
            overwrite,
            publish_to_remote,
            &remote,
        ),

        Commands::Merge {
            vault_dir,
            cache_dir,
            passphrase,
            target_view,
            source_view,
            head,
            all_siblings,
            conflict_strategy,
        } => {
            ops::handle_merge(
                vault_dir,
                cache_dir,
                passphrase,
                target_view,
                source_view,
                head,
                all_siblings,
                conflict_strategy,
                &remote,
            )
        }

        Commands::Conflicts {
            vault_dir,
            cache_dir,
            passphrase,
            view,
        } => {
            ops::handle_conflicts(vault_dir, cache_dir, passphrase, view, &remote)
        }

        Commands::Resolve {
            vault_dir,
            cache_dir,
            passphrase,
            view,
            path,
            keep,
        } => {
            ops::handle_resolve(vault_dir, cache_dir, passphrase, view, path, keep, &remote)
        }

        Commands::Compact {
            vault_dir,
            cache_dir,
            passphrase,
            view,
        } => {
            ops::handle_compact(vault_dir, cache_dir, passphrase, view, &remote)
        }

        Commands::CacheClean {
            vault_dir,
            cache_dir,
            passphrase,
        } => {
            ops::handle_cache_clean(vault_dir, cache_dir, passphrase, &remote)
        }

        Commands::DaemonStatus => {
            view::handle_daemon_status(&cli.daemon_url, cli.tls_cert).await
        }
    }
}
