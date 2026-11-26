//! Keychain slot enrollment and listing handlers.

use anyhow::Result;
use tarfs_crypto::keychain::SystemKeychain;

use crate::commands::KeychainSubcommand;
use crate::handlers::vault::{open_vault_with_remote, CliRemoteOptions};

pub fn handle_keychain(
    action: KeychainSubcommand,
    remote: &CliRemoteOptions,
) -> Result<()> {
    match action {
        KeychainSubcommand::Enroll {
            vault_dir,
            cache_dir,
            passphrase,
        } => {
            let mgr = open_vault_with_remote(vault_dir.clone(), cache_dir, passphrase, remote)?;
            let sys_kc = SystemKeychain::platform_default();
            let slot_id = format!("device-{}", &uuid::Uuid::new_v4().to_string()[..8]);

            // Atomically enroll keychain slot into vault header and persist to tarfs.vault
            let mut header = mgr.header.clone();
            let vault_file = vault_dir.join("tarfs.vault");
            header.enroll_keychain_slot_crash_safe(
                &vault_file,
                &slot_id,
                "platform_default",
                &sys_kc,
                mgr.master_key(),
            )?;
            if let Some(provider) = mgr.remote_provider() {
                tarfs_cloud::sync_vault_header_to_provider(&vault_dir, provider.as_ref())?;
            }

            println!(
                "Enrolled OS Keychain slot '{}' for vault '{}'",
                slot_id, mgr.header.vault_id
            );
        }
        KeychainSubcommand::List {
            vault_dir,
            cache_dir,
            passphrase,
        } => {
            let mgr = open_vault_with_remote(vault_dir, cache_dir, passphrase, remote)?;
            let slots: Vec<_> = mgr
                .header
                .slots
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "slot_id": s.slot_id,
                        "kind": format!("{:?}", s.kind),
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&slots)?);
        }
    }
    Ok(())
}
