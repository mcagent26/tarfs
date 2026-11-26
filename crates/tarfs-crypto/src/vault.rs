//! MasterKey and multi-slot `tarfs.vault` header (`VaultHeader`, `KeySlot`).

use anyhow::{ anyhow, Context, Result };
use argon2::{ Algorithm, Argon2, Params, Version };
use chacha20poly1305::{
    aead::{ Aead, KeyInit, Payload },
    Key,
    XChaCha20Poly1305,
    XNonce,
};
use chrono::{ SecondsFormat, Utc };
use hkdf::Hkdf;
use rand::RngCore;
use serde::{ Deserialize, Serialize };
use sha2::Sha256;
use std::fmt;
use std::fs::{ File, OpenOptions };
use std::io::Write;
use std::path::Path;
use uuid::Uuid;
use zeroize::{ Zeroize, ZeroizeOnDrop };

use crate::chunk::{ FileId, NONCE_SIZE, TAG_SIZE };
use crate::keychain::{ KeychainError, KeychainProvider, KeychainProviderTier };

/// Current supported `tarfs.vault` format version.
pub const VAULT_HEADER_VERSION: u32 = 1;

/// Minimum required Argon2id salt length in bytes.
pub const MIN_SALT_LEN: usize = 16;
/// Maximum allowed Argon2id salt length in bytes.
pub const MAX_SALT_LEN: usize = 64;

/// Minimum allowed Argon2id memory cost in KiB (8 MiB).
pub const MIN_ARGON2_M_COST_KIB: u32 = 8 * 1024;
/// Default Argon2id memory cost in KiB (19 MiB, OWASP minimum recommendation).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 19 * 1024;
/// Maximum allowed Argon2id memory cost in KiB (256 MiB) to prevent DoS via untrusted headers.
pub const MAX_ARGON2_M_COST_KIB: u32 = 256 * 1024;

/// Minimum allowed Argon2id time cost (iterations).
pub const MIN_ARGON2_T_COST: u32 = 1;
/// Default Argon2id time cost (iterations).
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
/// Maximum allowed Argon2id time cost (iterations) to prevent CPU DoS via untrusted headers.
pub const MAX_ARGON2_T_COST: u32 = 16;

/// Minimum allowed Argon2id parallelism degree (lanes).
pub const MIN_ARGON2_P_COST: u32 = 1;
/// Default Argon2id parallelism degree (lanes).
pub const DEFAULT_ARGON2_P_COST: u32 = 1;
/// Maximum allowed Argon2id parallelism degree (lanes) to prevent resource exhaustion.
pub const MAX_ARGON2_P_COST: u32 = 16;

/// Wrapped 256-bit MasterKey length in bytes (`32B key + 16B Poly1305 tag`).
pub const WRAPPED_MASTER_KEY_LEN: usize = 32 + TAG_SIZE;

/// 256-bit Vault Master Key, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self(key)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a 256-bit subkey using HKDF-SHA256 for a specific domain and context.
    pub fn derive_subkey(&self, domain: &str, context: &[u8]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(domain.as_bytes()), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(context, &mut okm)
            .expect("32-byte HKDF expansion never fails");
        okm
    }

    /// Derive the subkey used to encrypt/decrypt file chunks for a given `FileId`.
    pub fn file_content_key(&self, file_id: &FileId) -> [u8; 32] {
        self.derive_subkey("tarfs.file.content.v1", file_id)
    }

    /// Derive the subkey used to encrypt/decrypt `.idx.enc` and `.tarfs_meta.enc` index blobs.
    pub fn index_key(&self, layer_id: &str) -> [u8; 32] {
        self.derive_subkey("tarfs.layer.index.v1", layer_id.as_bytes())
    }

    /// Derive the subkey used to encrypt/decrypt `heads/<view>.head.enc` files.
    pub fn head_key(&self, view_name: &str) -> [u8; 32] {
        self.derive_subkey("tarfs.view.head.v1", view_name.as_bytes())
    }
}

/// Key slot type inside `tarfs.vault`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "slot_kind", rename_all = "snake_case")]
pub enum KeySlotKind {
    /// Passphrase-derived slot using Argon2id (Slot 0 portable & Passwords.app AutoFill target)
    Passphrase {
        salt_hex: String,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
    /// Keychain / hardware token slot referencing an external 256-bit key in OS Keychain / Password Manager
    Keychain {
        provider_hint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keychain_item_id: Option<String>,
    },
}

/// A single wrapped MasterKey slot in `tarfs.vault`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySlot {
    pub slot_id: String,
    pub kind: KeySlotKind,
    pub nonce_hex: String,
    pub wrapped_master_key_hex: String,
}

impl KeySlot {
    /// Return the keychain lookup slot ID (`keychain_item_id` if present during two-phase commit,
    /// otherwise `slot_id`).
    pub fn keychain_lookup_id(&self) -> &str {
        match &self.kind {
            KeySlotKind::Keychain {
                keychain_item_id: Some(item_id),
                ..
            } => item_id.as_str(),
            _ => self.slot_id.as_str(),
        }
    }
}

/// The `tarfs.vault` header file stored at the root of the cloud-synced vault folder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,
    pub vault_id: String,
    pub created_at: String,
    pub slots: Vec<KeySlot>,
}

impl VaultHeader {
    /// Create a new VaultHeader and fresh `MasterKey` protected by an initial passphrase.
    pub fn create_with_passphrase(passphrase: &str) -> Result<(Self, MasterKey)> {
        let vault_id = Uuid::new_v4().to_string();
        let master_key = MasterKey::generate();
        let created_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut header = Self {
            version: VAULT_HEADER_VERSION,
            vault_id,
            created_at,
            slots: Vec::new(),
        };
        header.add_passphrase_slot("passphrase-default", passphrase, &master_key)?;
        Ok((header, master_key))
    }

    /// Return the canonical `autocomplete="username"` identifier (`tarfs-vault-<vault_id>`)
    /// used by Apple Passwords.app and browser password managers for Slot 0 AutoFill.
    pub fn autofill_username(&self) -> String {
        format!("tarfs-vault-{}", self.vault_id)
    }

    /// Validate header version, `vault_id`, `created_at` timestamp, and structural/resource bounds of all slots.
    pub fn validate(&self) -> Result<()> {
        if self.version != VAULT_HEADER_VERSION {
            return Err(anyhow!(
                "Unsupported vault header version {}: expected {}",
                self.version,
                VAULT_HEADER_VERSION
            ));
        }
        if self.vault_id.trim().is_empty() {
            return Err(anyhow!("Vault header has empty vault_id"));
        }
        chrono::DateTime::parse_from_rfc3339(&self.created_at).with_context(|| {
            format!(
                "Vault header created_at '{}' is not a valid RFC 3339 timestamp",
                self.created_at
            )
        })?;
        for slot in &self.slots {
            validate_slot_structure(slot)?;
        }
        Ok(())
    }

    /// Add or replace a passphrase-protected slot wrapping `master_key`.
    pub fn add_passphrase_slot(
        &mut self,
        slot_id: &str,
        passphrase: &str,
        master_key: &MasterKey,
    ) -> Result<()> {
        if slot_id.trim().is_empty() {
            return Err(anyhow!("Slot identifier cannot be empty"));
        }
        if self.vault_id.trim().is_empty() {
            return Err(anyhow!("Vault identifier cannot be empty"));
        }
        let mut salt = [0u8; MIN_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);

        let m_cost_kib = DEFAULT_ARGON2_M_COST_KIB;
        let t_cost = DEFAULT_ARGON2_T_COST;
        let p_cost = DEFAULT_ARGON2_P_COST;

        let mut kek = derive_argon2id_kek(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
        let wrap_res = wrap_master_key(&kek, &self.vault_id, slot_id, master_key);
        kek.zeroize();
        let (nonce, wrapped) = wrap_res?;

        self.slots.retain(|s| s.slot_id != slot_id);
        self.slots.push(KeySlot {
            slot_id: slot_id.to_string(),
            kind: KeySlotKind::Passphrase {
                salt_hex: hex::encode(salt),
                m_cost_kib,
                t_cost,
                p_cost,
            },
            nonce_hex: hex::encode(nonce),
            wrapped_master_key_hex: hex::encode(wrapped),
        });
        Ok(())
    }

    /// Rotate an existing passphrase slot in memory by verifying `current_passphrase`, unwrapping the
    /// `MasterKey`, and re-wrapping it under `new_passphrase` with a fresh salt and nonce.
    pub fn rotate_passphrase_slot(
        &mut self,
        slot_id: &str,
        current_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<()> {
        let master_key = self.unlock_slot_with_passphrase(slot_id, current_passphrase)?;
        self.add_passphrase_slot(slot_id, new_passphrase, &master_key)
    }

    /// Crash-safe two-phase passphrase rotation backed by `vault_path`:
    /// 1. Phase 1 stages a secondary slot (`<slot_id>.staged` or `<slot_id>.staged.<uuid>`) while preserving
    ///    the active `slot_id` and atomically writes `vault_path`.
    /// 2. Phase 2 updates `slot_id`, removes the staged slot, and atomically writes `vault_path`.
    pub fn rotate_passphrase_slot_crash_safe(
        &mut self,
        vault_path: &Path,
        slot_id: &str,
        current_passphrase: &str,
        new_passphrase: &str,
    ) -> Result<()> {
        let master_key = self.unlock_slot_with_passphrase(slot_id, current_passphrase)?;
        let staged_slot_id = self.allocate_staged_slot_id(slot_id, None)?;

        // Phase 1: Add staged slot while retaining existing slot, then atomically persist header.
        self.add_passphrase_slot(&staged_slot_id, new_passphrase, &master_key)?;
        if let Err(e) = self.save_to_file(vault_path) {
            self.slots.retain(|s| s.slot_id != staged_slot_id);
            return Err(e);
        }

        // Phase 2: Replace primary slot and remove staged slot, then atomically persist header.
        let phase1_slots = self.slots.clone();
        self.add_passphrase_slot(slot_id, new_passphrase, &master_key)?;
        self.slots.retain(|s| s.slot_id != staged_slot_id);
        if let Err(e) = self.save_to_file(vault_path) {
            self.slots = phase1_slots;
            return Err(e);
        }
        Ok(())
    }

    /// Allocate a collision-free temporary staged slot ID for two-phase rotation or existing-slot
    /// re-enrollment. Prefers `<slot_id>.staged` when unused in both `self.slots` (including any
    /// `keychain_item_id` redirection) and `keychain`, and otherwise generates `<slot_id>.staged.<uuid>`
    /// verified absent from both `self.slots` and `keychain`.
    fn allocate_staged_slot_id(
        &self,
        slot_id: &str,
        keychain: Option<&dyn KeychainProvider>,
    ) -> Result<String> {
        let default_candidate = format!("{slot_id}.staged");
        let mut candidates = vec![default_candidate];
        for _ in 0..8 {
            candidates.push(format!("{slot_id}.staged.{}", Uuid::new_v4()));
        }

        for candidate in candidates {
            if candidate == slot_id {
                continue;
            }
            let in_header = self.slots.iter().any(|s| {
                s.slot_id == candidate || s.keychain_lookup_id() == candidate
            });
            if in_header {
                continue;
            }
            if let Some(kc) = keychain {
                match kc.load_key(&self.vault_id, &candidate) {
                    Ok(mut existing_secret) => {
                        existing_secret.zeroize();
                        continue;
                    }
                    Err(e) => match e.downcast_ref::<KeychainError>() {
                        Some(KeychainError::ItemNotFound { .. }) => return Ok(candidate),
                        _ => {
                            // If a non-ItemNotFound error occurred (e.g. MalformedSecret on an existing
                            // keychain item, or AccessDenied / CommandFailed), do not overwrite `candidate`.
                            continue;
                        }
                    },
                }
            } else {
                return Ok(candidate);
            }
        }

        Err(anyhow!(
            "Failed to allocate a collision-free staged slot ID for '{slot_id}'"
        ))
    }

    /// Enroll a Keychain slot in memory so the vault can be unlocked without typing a passphrase.
    /// - For **Tier 1 (`FullReadWriteDelete`)** providers (`ApplePasswords`, `LinuxSecretService`,
    ///   `OnePassword`, `FileKeyring`, `MemoryKeychain`), generates a fresh 256-bit secret and stores
    ///   it in `keychain`.
    /// - For **Tier 2 (`UnlockOnly`)** providers (`CustomCommand`, e.g., Bitwarden `bw`, `pass`, `gpg`),
    ///   loads the user-provisioned 256-bit secret via `keychain.load_key` and wraps `master_key` without
    ///   invoking `store_key`.
    pub fn enroll_keychain_slot(
        &mut self,
        slot_id: &str,
        provider_hint: &str,
        keychain: &dyn KeychainProvider,
        master_key: &MasterKey,
    ) -> Result<()> {
        if slot_id.trim().is_empty() {
            return Err(anyhow!("Slot identifier cannot be empty"));
        }
        if self.vault_id.trim().is_empty() {
            return Err(anyhow!("Vault identifier cannot be empty"));
        }

        let (nonce, wrapped) = match keychain.provider_tier() {
            KeychainProviderTier::FullReadWriteDelete => {
                let mut slot_secret = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut slot_secret);

                let wrap_res = wrap_master_key(&slot_secret, &self.vault_id, slot_id, master_key);
                let pair = match wrap_res {
                    Ok(p) => p,
                    Err(e) => {
                        slot_secret.zeroize();
                        return Err(e);
                    }
                };

                let store_res = keychain.store_key(&self.vault_id, slot_id, &slot_secret);
                slot_secret.zeroize();
                store_res?;
                pair
            }
            KeychainProviderTier::UnlockOnly => {
                let mut slot_secret = keychain.load_key(&self.vault_id, slot_id)?;
                let wrap_res = wrap_master_key(&slot_secret, &self.vault_id, slot_id, master_key);
                slot_secret.zeroize();
                wrap_res?
            }
        };

        self.slots.retain(|s| s.slot_id != slot_id);
        self.slots.push(KeySlot {
            slot_id: slot_id.to_string(),
            kind: KeySlotKind::Keychain {
                provider_hint: provider_hint.to_string(),
                keychain_item_id: None,
            },
            nonce_hex: hex::encode(nonce),
            wrapped_master_key_hex: hex::encode(wrapped),
        });
        Ok(())
    }

    /// Crash-safe keychain slot enrollment:
    /// - For a **new** `slot_id`: stores the secret in `keychain` (if Tier 1) and atomically writes `vault_path`.
    ///   If saving `vault_path` fails, deletes the newly stored Tier 1 keychain secret and rolls back in-memory slots.
    /// - For an **existing** `slot_id` (re-enrollment):
    ///   - Tier 1 (`FullReadWriteDelete`): uses the two-phase staged replacement protocol (`<slot_id>.staged`)
    ///     so the existing `slot_id` keychain entry and on-disk header remain intact if a header save fails.
    ///   - Tier 2 (`UnlockOnly`): loads the secret via `load_key` (without mutating external state) and rolls back
    ///     in-memory slots if saving `vault_path` fails.
    pub fn enroll_keychain_slot_crash_safe(
        &mut self,
        vault_path: &Path,
        slot_id: &str,
        provider_hint: &str,
        keychain: &dyn KeychainProvider,
        master_key: &MasterKey,
    ) -> Result<()> {
        let slot_already_exists = self.slots.iter().any(|s| s.slot_id == slot_id);
        if slot_already_exists
            && keychain.provider_tier() == KeychainProviderTier::FullReadWriteDelete
        {
            let staged_slot_id = self.allocate_staged_slot_id(slot_id, Some(keychain))?;
            let prev_slots = self.slots.clone();
            self.enroll_keychain_slot(&staged_slot_id, provider_hint, keychain, master_key)?;
            if let Err(e) = self.save_to_file(vault_path) {
                self.slots = prev_slots;
                let _ = keychain.delete_key(&self.vault_id, &staged_slot_id);
                return Err(e);
            }
            return self.commit_keychain_slot_rotation(
                vault_path,
                slot_id,
                &staged_slot_id,
                keychain,
                master_key,
            );
        }

        let prev_slots = self.slots.clone();
        self.enroll_keychain_slot(slot_id, provider_hint, keychain, master_key)?;
        if let Err(e) = self.save_to_file(vault_path) {
            self.slots = prev_slots;
            if keychain.provider_tier() == KeychainProviderTier::FullReadWriteDelete {
                let _ = keychain.delete_key(&self.vault_id, slot_id);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Unlock `VaultHeader` via Slot 0 (`Passphrase`, e.g. from Apple Passwords.app AutoFill or CLI)
    /// and atomically enroll a device-local OS Keychain slot in `vault_path`.
    pub fn unlock_and_enroll_keychain_slot_crash_safe(
        &mut self,
        vault_path: &Path,
        passphrase: &str,
        slot_id: &str,
        provider_hint: &str,
        keychain: &dyn KeychainProvider,
    ) -> Result<MasterKey> {
        let master_key = self.unlock_with_passphrase(passphrase)?;
        self.enroll_keychain_slot_crash_safe(
            vault_path,
            slot_id,
            provider_hint,
            keychain,
            &master_key,
        )?;
        Ok(master_key)
    }

    /// Phase 1 of two-phase keychain slot rotation: stages a new secret under `staged_slot_id` in both
    /// `keychain` and `self.slots` while leaving the existing `slot_id` secret and header slot intact.
    /// Rejects `KeychainProviderTier::UnlockOnly` providers with `KeychainError::UnsupportedOperation`,
    /// and rejects any `staged_slot_id` that collides with an existing header slot or keychain item.
    pub fn begin_keychain_slot_rotation(
        &mut self,
        slot_id: &str,
        staged_slot_id: &str,
        keychain: &dyn KeychainProvider,
        master_key: &MasterKey,
    ) -> Result<()> {
        if keychain.provider_tier() == KeychainProviderTier::UnlockOnly {
            return Err(KeychainError::UnsupportedOperation {
                backend: "unlock_only".to_string(),
                operation: "rotate_keychain_slot".to_string(),
            }
            .into());
        }
        if slot_id == staged_slot_id {
            return Err(anyhow!(
                "Two-phase rotation requires distinct slot_id ('{slot_id}') and staged_slot_id ('{staged_slot_id}')"
            ));
        }
        if self
            .slots
            .iter()
            .any(|s| s.slot_id == staged_slot_id || s.keychain_lookup_id() == staged_slot_id)
        {
            return Err(anyhow!(
                "Staged slot identifier '{staged_slot_id}' collides with an existing slot in the vault header"
            ));
        }
        match keychain.load_key(&self.vault_id, staged_slot_id) {
            Ok(mut existing_secret) => {
                existing_secret.zeroize();
                return Err(anyhow!(
                    "Staged slot identifier '{staged_slot_id}' already exists in keychain"
                ));
            }
            Err(e) => match e.downcast_ref::<KeychainError>() {
                Some(KeychainError::ItemNotFound { .. }) => {}
                Some(KeychainError::MalformedSecret { .. }) => {
                    return Err(anyhow!(
                        "Staged slot identifier '{staged_slot_id}' already exists in keychain"
                    ));
                }
                _ => return Err(e),
            },
        }
        let existing_hint = self
            .slots
            .iter()
            .find(|s| s.slot_id == slot_id)
            .and_then(|s| match &s.kind {
                KeySlotKind::Keychain { provider_hint, .. } => Some(provider_hint.clone()),
                _ => None,
            })
            .ok_or_else(|| anyhow!("Keychain slot '{slot_id}' not found"))?;
        self.enroll_keychain_slot(staged_slot_id, &existing_hint, keychain, master_key)
    }

    /// Phase 2 of two-phase keychain slot rotation:
    /// 1. Loads the secret already staged in `keychain` under `staged_slot_id` during Phase 1.
    /// 2. Re-wraps `master_key` for `slot_id` referencing `keychain_item_id = Some(staged_slot_id)`
    ///    and atomically saves `vault_path` **before** modifying or deleting the old `slot_id` entry
    ///    in `keychain`. If this `save_to_file` fails, the old `slot_id` entry in `keychain` and the
    ///    Phase 1 header on disk remain untouched and in sync!
    /// 3. Once the header is on disk, promotes the secret to `slot_id` in `keychain`, clears
    ///    `keychain_item_id`, atomically saves `vault_path`, and deletes `staged_slot_id` from `keychain`.
    pub fn commit_keychain_slot_rotation(
        &mut self,
        vault_path: &Path,
        slot_id: &str,
        staged_slot_id: &str,
        keychain: &dyn KeychainProvider,
        master_key: &MasterKey,
    ) -> Result<()> {
        if keychain.provider_tier() == KeychainProviderTier::UnlockOnly {
            return Err(KeychainError::UnsupportedOperation {
                backend: "unlock_only".to_string(),
                operation: "rotate_keychain_slot".to_string(),
            }
            .into());
        }
        let existing_hint = self
            .slots
            .iter()
            .find(|s| s.slot_id == staged_slot_id)
            .and_then(|s| match &s.kind {
                KeySlotKind::Keychain { provider_hint, .. } => Some(provider_hint.clone()),
                _ => None,
            })
            .ok_or_else(|| anyhow!("Staged keychain slot '{staged_slot_id}' not found"))?;

        let prev_slots = self.slots.clone();
        let mut staged_secret = keychain.load_key(&self.vault_id, staged_slot_id)?;
        let wrap_res = wrap_master_key(&staged_secret, &self.vault_id, slot_id, master_key);
        let (nonce, wrapped) = match wrap_res {
            Ok(p) => p,
            Err(e) => {
                staged_secret.zeroize();
                return Err(e);
            }
        };

        // Step 2a: Commit header pointing `slot_id` to `staged_slot_id` BEFORE overwriting `slot_id` in keychain.
        self.slots
            .retain(|s| s.slot_id != slot_id && s.slot_id != staged_slot_id);
        self.slots.push(KeySlot {
            slot_id: slot_id.to_string(),
            kind: KeySlotKind::Keychain {
                provider_hint: existing_hint.clone(),
                keychain_item_id: Some(staged_slot_id.to_string()),
            },
            nonce_hex: hex::encode(nonce),
            wrapped_master_key_hex: hex::encode(wrapped),
        });

        if let Err(e) = self.save_to_file(vault_path) {
            staged_secret.zeroize();
            self.slots = prev_slots;
            return Err(e);
        }

        // Step 2b: Now that the on-disk header already points to `staged_slot_id`, store the secret under
        // `slot_id` as well, clear `keychain_item_id`, save header, and remove `staged_slot_id`.
        // Any failure in promotion, final header persistence, or staged-entry cleanup is returned as an
        // `Err` while keeping the on-disk header and keychain in a consistent, unlockable state.
        if let Err(e) = keychain.store_key(&self.vault_id, slot_id, &staged_secret) {
            staged_secret.zeroize();
            return Err(e).with_context(|| {
                format!(
                    "Failed to promote staged keychain secret from '{staged_slot_id}' to '{slot_id}' (vault remains unlockable via staged keychain item '{staged_slot_id}')"
                )
            });
        }
        staged_secret.zeroize();

        if let Some(slot) = self.slots.iter_mut().find(|s| s.slot_id == slot_id) {
            slot.kind = KeySlotKind::Keychain {
                provider_hint: existing_hint.clone(),
                keychain_item_id: None,
            };
        }

        if let Err(e) = self.save_to_file(vault_path) {
            if let Some(slot) = self.slots.iter_mut().find(|s| s.slot_id == slot_id) {
                slot.kind = KeySlotKind::Keychain {
                    provider_hint: existing_hint,
                    keychain_item_id: Some(staged_slot_id.to_string()),
                };
            }
            return Err(e).with_context(|| {
                format!(
                    "Failed to persist final vault header after promoting keychain slot '{slot_id}' (staged keychain item '{staged_slot_id}' was retained)"
                )
            });
        }

        keychain
            .delete_key(&self.vault_id, staged_slot_id)
            .with_context(|| {
                format!(
                    "Promoted keychain slot '{slot_id}' and persisted vault header, but failed to delete staged keychain entry '{staged_slot_id}'"
                )
            })?;
        Ok(())
    }

    /// Execute full two-phase crash-safe keychain slot rotation backed by `vault_path`.
    /// Retains a usable slot in both `vault_path` and `keychain` across any crash or write failure,
    /// and allocates a collision-free temporary staged slot identifier so any pre-existing slot
    /// (including one named `<slot_id>.staged`) is preserved untouched.
    /// Rejects `KeychainProviderTier::UnlockOnly` providers with `KeychainError::UnsupportedOperation`.
    pub fn rotate_keychain_slot_crash_safe(
        &mut self,
        vault_path: &Path,
        slot_id: &str,
        keychain: &dyn KeychainProvider,
        master_key: &MasterKey,
    ) -> Result<()> {
        if keychain.provider_tier() == KeychainProviderTier::UnlockOnly {
            return Err(KeychainError::UnsupportedOperation {
                backend: "unlock_only".to_string(),
                operation: "rotate_keychain_slot".to_string(),
            }
            .into());
        }
        let staged_slot_id = self.allocate_staged_slot_id(slot_id, Some(keychain))?;
        let prev_slots = self.slots.clone();

        // Phase 1: Stage new secret & slot alongside existing slot, then atomically persist header.
        self.begin_keychain_slot_rotation(slot_id, &staged_slot_id, keychain, master_key)?;
        if let Err(e) = self.save_to_file(vault_path) {
            self.slots = prev_slots;
            let _ = keychain.delete_key(&self.vault_id, &staged_slot_id);
            return Err(e);
        }

        // Phase 2: Commit primary slot update, persist header, then clean up staged slot.
        self.commit_keychain_slot_rotation(
            vault_path,
            slot_id,
            &staged_slot_id,
            keychain,
            master_key,
        )
    }

    /// Rotate a keychain slot in memory by generating a fresh 256-bit secret in `keychain` and re-wrapping `master_key`.
    /// Rejects `KeychainProviderTier::UnlockOnly` providers with `KeychainError::UnsupportedOperation`.
    /// For crash-safe rotation backed by an on-disk `tarfs.vault` file, use [`Self::rotate_keychain_slot_crash_safe`].
    pub fn rotate_keychain_slot(
        &mut self,
        slot_id: &str,
        keychain: &dyn KeychainProvider,
        master_key: &MasterKey,
    ) -> Result<()> {
        if keychain.provider_tier() == KeychainProviderTier::UnlockOnly {
            return Err(KeychainError::UnsupportedOperation {
                backend: "unlock_only".to_string(),
                operation: "rotate_keychain_slot".to_string(),
            }
            .into());
        }
        let existing_hint = self
            .slots
            .iter()
            .find(|s| s.slot_id == slot_id)
            .and_then(|s| match &s.kind {
                KeySlotKind::Keychain { provider_hint, .. } => Some(provider_hint.clone()),
                _ => None,
            })
            .ok_or_else(|| anyhow!("Keychain slot '{slot_id}' not found"))?;
        self.enroll_keychain_slot(slot_id, &existing_hint, keychain, master_key)
    }

    /// Revoke and remove a key slot by `slot_id`. Returns an error if the slot does not exist.
    pub fn revoke_slot(&mut self, slot_id: &str) -> Result<KeySlot> {
        let idx = self
            .slots
            .iter()
            .position(|s| s.slot_id == slot_id)
            .ok_or_else(|| anyhow!("Key slot '{slot_id}' not found in vault header"))?;
        Ok(self.slots.remove(idx))
    }

    /// Revoke a keychain slot from the vault header and delete its secret from `keychain`.
    pub fn revoke_keychain_slot(
        &mut self,
        slot_id: &str,
        keychain: &dyn KeychainProvider,
    ) -> Result<KeySlot> {
        let removed = self.revoke_slot(slot_id)?;
        keychain.delete_key(&self.vault_id, removed.keychain_lookup_id())?;
        Ok(removed)
    }

    /// Unlock a specific passphrase slot by `slot_id`.
    pub fn unlock_slot_with_passphrase(
        &self,
        slot_id: &str,
        passphrase: &str,
    ) -> Result<MasterKey> {
        if self.version != VAULT_HEADER_VERSION {
            return Err(anyhow!("Unsupported vault header version {}", self.version));
        }
        if self.vault_id.trim().is_empty() {
            return Err(anyhow!("Vault header has empty vault_id"));
        }
        let slot = self
            .slots
            .iter()
            .find(|s| s.slot_id == slot_id)
            .ok_or_else(|| anyhow!("Key slot '{slot_id}' not found"))?;

        validate_slot_structure(slot)?;

        match &slot.kind {
            KeySlotKind::Passphrase {
                salt_hex,
                m_cost_kib,
                t_cost,
                p_cost,
            } => {
                let salt = hex::decode(salt_hex).context("Corrupt passphrase slot salt hex")?;
                let mut kek =
                    derive_argon2id_kek(passphrase, &salt, *m_cost_kib, *t_cost, *p_cost)?;
                let res = unwrap_master_key(&kek, &self.vault_id, slot);
                kek.zeroize();
                res
            }
            KeySlotKind::Keychain { .. } => {
                Err(anyhow!("Slot '{slot_id}' is not a passphrase slot"))
            }
        }
    }

    /// Unlock the `MasterKey` using a user passphrase across any enrolled passphrase slot.
    pub fn unlock_with_passphrase(&self, passphrase: &str) -> Result<MasterKey> {
        if self.version != VAULT_HEADER_VERSION {
            return Err(anyhow!("Unsupported vault header version {}", self.version));
        }
        if self.vault_id.trim().is_empty() {
            return Err(anyhow!("Vault header has empty vault_id"));
        }

        let mut found_passphrase_slot = false;
        let mut last_err: Option<anyhow::Error> = None;

        for slot in &self.slots {
            if let KeySlotKind::Passphrase {
                salt_hex,
                m_cost_kib,
                t_cost,
                p_cost,
            } = &slot.kind
            {
                found_passphrase_slot = true;
                validate_slot_structure(slot)?;
                let salt = hex::decode(salt_hex).context("Corrupt passphrase slot salt hex")?;
                let mut kek =
                    derive_argon2id_kek(passphrase, &salt, *m_cost_kib, *t_cost, *p_cost)?;
                let res = unwrap_master_key(&kek, &self.vault_id, slot);
                kek.zeroize();
                match res {
                    Ok(mk) => return Ok(mk),
                    Err(e) => last_err = Some(e),
                }
            }
        }

        if !found_passphrase_slot {
            return Err(anyhow!("No passphrase slots present in vault header"));
        }

        Err(anyhow!(
            "Invalid passphrase or authentication failure: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no matching slot unlocked".to_string())
        ))
    }

    /// Unlock the `MasterKey` using a `KeychainProvider` (macOS Keychain, Linux Secret Service, 1Password, CustomCommand, etc.).
    pub fn unlock_with_keychain(
        &self,
        slot_id: Option<&str>,
        keychain: &dyn KeychainProvider,
    ) -> Result<MasterKey> {
        if self.version != VAULT_HEADER_VERSION {
            return Err(anyhow!("Unsupported vault header version {}", self.version));
        }
        if self.vault_id.trim().is_empty() {
            return Err(anyhow!("Vault header has empty vault_id"));
        }

        if let Some(target_id) = slot_id {
            let slot = self
                .slots
                .iter()
                .find(|s| s.slot_id == target_id)
                .ok_or_else(|| anyhow!("Keychain slot '{target_id}' not found in vault header"))?;

            if !matches!(slot.kind, KeySlotKind::Keychain { .. }) {
                return Err(anyhow!("Slot '{target_id}' is not a keychain slot"));
            }
            validate_slot_structure(slot)?;
            let mut secret = keychain.load_key(&self.vault_id, slot.keychain_lookup_id())?;
            let res = unwrap_master_key(&secret, &self.vault_id, slot);
            secret.zeroize();
            return res;
        }

        let mut found_keychain_slot = false;
        let mut last_err: Option<anyhow::Error> = None;

        for slot in &self.slots {
            if matches!(slot.kind, KeySlotKind::Keychain { .. }) {
                found_keychain_slot = true;
                validate_slot_structure(slot)?;
                match keychain.load_key(&self.vault_id, slot.keychain_lookup_id()) {
                    Ok(mut secret) => {
                        let res = unwrap_master_key(&secret, &self.vault_id, slot);
                        secret.zeroize();
                        match res {
                            Ok(mk) => return Ok(mk),
                            Err(e) => last_err = Some(e),
                        }
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }

        if !found_keychain_slot {
            return Err(anyhow!("No keychain slots present in vault header"));
        }

        Err(last_err.unwrap_or_else(|| anyhow!("Could not unlock vault from keychain")))
    }

    /// Save the `VaultHeader` atomically by writing to a temporary file in the same directory,
    /// flushing (`sync_all`), and atomically renaming over `path`.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let json = serde_json::to_string_pretty(self)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory {:?}", parent))?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tarfs.vault");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

        let write_result = (|| -> Result<()> {
            let mut tmp_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .with_context(|| format!("Failed to create temporary header file {:?}", tmp_path))?;
            tmp_file.write_all(json.as_bytes())?;
            tmp_file.sync_all()?;
            drop(tmp_file);

            std::fs::rename(&tmp_path, path)
                .with_context(|| format!("Failed to atomically replace vault header at {:?}", path))?;

            #[cfg(unix)]
            if let Ok(dir_file) = File::open(parent) {
                let _ = dir_file.sync_all();
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_result
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let json = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read vault header at {:?}", path))?;
        let header: Self =
            serde_json::from_str(&json).context("Malformed vault header JSON")?;
        header.validate()?;
        Ok(header)
    }
}

/// Validate that a browser / Apple Passwords.app AutoFill credential origin uses `https://`
/// (including on loopback `https://localhost`, `https://127.0.0.1`, `https://[::1]`).
/// Plain `http://` origins or non-HTTPS schemes are rejected without any downgrade fallback.
pub fn validate_browser_credential_origin(origin_or_url: &str) -> Result<()> {
    let trimmed = origin_or_url.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Browser credential origin cannot be empty"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") {
        return Err(anyhow!(
            "Insecure HTTP origin '{}' is forbidden for browser/Passwords.app credential flows; trusted HTTPS is required even on loopback",
            trimmed
        ));
    }
    let Some(rest) = lower.strip_prefix("https://") else {
        return Err(anyhow!(
            "Unsupported scheme in credential origin '{}': must use 'https://'",
            trimmed
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.starts_with(':') {
        return Err(anyhow!(
            "Credential origin '{}' is missing a valid HTTPS host",
            trimmed
        ));
    }
    Ok(())
}

pub fn validate_argon2_bounds(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<()> {
    if !(MIN_ARGON2_M_COST_KIB..=MAX_ARGON2_M_COST_KIB).contains(&m_cost_kib) {
        return Err(anyhow!(
            "Argon2id m_cost_kib ({m_cost_kib} KiB) is outside supported bounds [{MIN_ARGON2_M_COST_KIB}..={MAX_ARGON2_M_COST_KIB}]"
        ));
    }
    if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&t_cost) {
        return Err(anyhow!(
            "Argon2id t_cost ({t_cost}) is outside supported bounds [{MIN_ARGON2_T_COST}..={MAX_ARGON2_T_COST}]"
        ));
    }
    if !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&p_cost) {
        return Err(anyhow!(
            "Argon2id p_cost ({p_cost}) is outside supported bounds [{MIN_ARGON2_P_COST}..={MAX_ARGON2_P_COST}]"
        ));
    }
    Ok(())
}

fn validate_slot_structure(slot: &KeySlot) -> Result<()> {
    if slot.slot_id.trim().is_empty() {
        return Err(anyhow!("Corrupt key slot: slot_id is empty"));
    }
    let nonce = hex::decode(&slot.nonce_hex)
        .with_context(|| format!("Corrupt nonce_hex in slot '{}'", slot.slot_id))?;
    if nonce.len() != NONCE_SIZE {
        return Err(anyhow!(
            "Invalid slot nonce length in slot '{}': expected {}, got {}",
            slot.slot_id,
            NONCE_SIZE,
            nonce.len()
        ));
    }
    let wrapped = hex::decode(&slot.wrapped_master_key_hex)
        .with_context(|| format!("Corrupt wrapped_master_key_hex in slot '{}'", slot.slot_id))?;
    if wrapped.len() != WRAPPED_MASTER_KEY_LEN {
        return Err(anyhow!(
            "Invalid wrapped MasterKey length in slot '{}': expected {}, got {}",
            slot.slot_id,
            WRAPPED_MASTER_KEY_LEN,
            wrapped.len()
        ));
    }
    match &slot.kind {
        KeySlotKind::Passphrase {
            salt_hex,
            m_cost_kib,
            t_cost,
            p_cost,
        } => {
            let salt = hex::decode(salt_hex)
                .with_context(|| format!("Corrupt salt_hex in slot '{}'", slot.slot_id))?;
            if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
                return Err(anyhow!(
                    "Invalid salt length in slot '{}': expected {}..={} bytes, got {}",
                    slot.slot_id,
                    MIN_SALT_LEN,
                    MAX_SALT_LEN,
                    salt.len()
                ));
            }
            validate_argon2_bounds(*m_cost_kib, *t_cost, *p_cost)
                .with_context(|| format!("Invalid Argon2id parameters in slot '{}'", slot.slot_id))?;
        }
        KeySlotKind::Keychain {
            provider_hint,
            keychain_item_id,
        } => {
            if provider_hint.trim().is_empty() {
                return Err(anyhow!(
                    "Corrupt keychain slot '{}': provider_hint is empty",
                    slot.slot_id
                ));
            }
            if let Some(item_id) = keychain_item_id {
                if item_id.trim().is_empty() {
                    return Err(anyhow!(
                        "Corrupt keychain slot '{}': keychain_item_id is empty",
                        slot.slot_id
                    ));
                }
            }
        }
    }
    Ok(())
}

fn derive_argon2id_kek(
    passphrase: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32]> {
    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(anyhow!(
            "Argon2id salt length out of bounds: expected {MIN_SALT_LEN}..={MAX_SALT_LEN} bytes, got {}",
            salt.len()
        ));
    }
    validate_argon2_bounds(m_cost_kib, t_cost, p_cost)?;
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| anyhow!("Invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut kek)
        .map_err(|e| anyhow!("Argon2id hashing failed: {e}"))?;
    Ok(kek)
}

fn wrap_master_key(
    kek: &[u8; 32],
    vault_id: &str,
    slot_id: &str,
    master_key: &MasterKey,
) -> Result<([u8; NONCE_SIZE], Vec<u8>)> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let mut nonce = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce);
    let aad = format!("tarfs.slot.v1:{vault_id}:{slot_id}");
    let wrapped = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: master_key.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("Failed to wrap MasterKey"))?;
    Ok((nonce, wrapped))
}

fn unwrap_master_key(kek: &[u8; 32], vault_id: &str, slot: &KeySlot) -> Result<MasterKey> {
    validate_slot_structure(slot)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let nonce = hex::decode(&slot.nonce_hex)?;
    let wrapped = hex::decode(&slot.wrapped_master_key_hex)?;
    let aad = format!("tarfs.slot.v1:{vault_id}:{}", slot.slot_id);
    let mut decrypted = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &wrapped,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            anyhow!(
                "AEAD authentication tag mismatch when unwrapping MasterKey for slot '{}'",
                slot.slot_id
            )
        })?;
    if decrypted.len() != 32 {
        decrypted.zeroize();
        return Err(anyhow!("Invalid unwrapped MasterKey size"));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decrypted);
    decrypted.zeroize();
    Ok(MasterKey::from_bytes(bytes))
}
