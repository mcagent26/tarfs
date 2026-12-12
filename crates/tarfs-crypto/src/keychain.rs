//! Keychain integration for TarFS vaults.
//!
//! Implements the two-tier cross-platform credential provider matrix:
//! - **Tier 1 (`FullReadWriteDelete`)**:
//!   - macOS local login Keychain (`ApplePasswords { synchronizable: false }`, via `/usr/bin/security -i` stdin pipe)
//!   - Linux FreeDesktop Secret Service (`LinuxSecretService`, via `secret-tool` stdin pipe)
//!   - 1Password CLI (`OnePassword { vault }`, via `op item create -` stdin JSON template)
//!   - `FileKeyring { path }` (headless/test only; unencrypted at rest, enforced `0o700` dir / `0o600` file permissions)
//!   - `MemoryKeychain` (in-memory unit test mock with fault injection)
//! - **Tier 2 (`UnlockOnly`)**:
//!   - `CustomCommand { load_cmd }` (`--key-command` for Bitwarden CLI `bw`, `pass`, `age`/`gpg`, YubiKey;
//!     supports `load_key` only and returns `KeychainError::UnsupportedOperation` for `store_key`/`delete_key`)

use crate::sync::MutexExt;
use anyhow::{ anyhow, Context, Result };
use serde::{ Deserialize, Serialize };
use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{ Path, PathBuf };
use std::process::{ Command, Stdio };
use std::sync::{ Arc, Mutex };
use uuid::Uuid;
use zeroize::{ Zeroize, ZeroizeOnDrop };

pub const TARFS_KEYCHAIN_SERVICE: &str = "com.tarfs.vault";

/// Provider capability tier in the TarFS credential provider matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeychainProviderTier {
    /// Tier 1: Supports `store_key`, `load_key`, and `delete_key` (full enrollment, two-phase rotation, and revocation).
    FullReadWriteDelete,
    /// Tier 2: Supports `load_key` only (`store_key` and `delete_key` return `KeychainError::UnsupportedOperation`).
    UnlockOnly,
}

/// Structured error categories for keychain operations.
/// Secret values are never embedded in error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeychainError {
    ItemNotFound {
        vault_id: String,
        slot_id: String,
    },
    AccessDenied {
        backend: String,
        reason: String,
    },
    MalformedSecret {
        backend: String,
        reason: String,
    },
    CommandFailed {
        backend: String,
        reason: String,
    },
    UnsupportedOperation {
        backend: String,
        operation: String,
    },
}

impl fmt::Display for KeychainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ItemNotFound { vault_id, slot_id } => {
                write!(f, "Keychain item not found for {vault_id}:{slot_id}")
            }
            Self::AccessDenied { backend, reason } => {
                write!(f, "Keychain access denied ({backend}): {reason}")
            }
            Self::MalformedSecret { backend, reason } => {
                write!(f, "Malformed secret returned by keychain ({backend}): {reason}")
            }
            Self::CommandFailed { backend, reason } => {
                write!(f, "Keychain command failed ({backend}): {reason}")
            }
            Self::UnsupportedOperation { backend, operation } => {
                write!(
                    f,
                    "Keychain backend '{backend}' does not support operation '{operation}'"
                )
            }
        }
    }
}

impl std::error::Error for KeychainError {}

/// Prepared subprocess invocation that keeps secret material in a zeroized stdin buffer
/// rather than exposing secrets in process arguments (`argv`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CommandInvocation {
    #[zeroize(skip)]
    pub program: String,
    #[zeroize(skip)]
    pub args: Vec<String>,
    stdin_payload: Vec<u8>,
}

impl CommandInvocation {
    pub fn stdin_payload_bytes(&self) -> &[u8] {
        &self.stdin_payload
    }
}

impl fmt::Debug for CommandInvocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandInvocation")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("stdin_payload", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KeychainBackendKind {
    /// macOS login Keychain / Apple Passwords via `/usr/bin/security`.
    /// Note: The CLI backend operates on the local login Keychain (`synchronizable: false`).
    /// Setting `synchronizable: true` (iCloud Keychain Data Protection sync) requires a signed
    /// macOS app/extension bundle with `keychain-access-groups` entitlements and is rejected by the CLI adapter.
    ApplePasswords {
        synchronizable: bool,
    },
    /// Linux FreeDesktop Secret Service (GNOME Keyring / KDE Wallet)
    LinuxSecretService,
    /// 1Password CLI (`op`)
    OnePassword {
        vault: String,
    },
    /// Custom shell command to load secrets (Tier 2 Unlock-Only: Bitwarden `bw`, `pass`, `age`/`gpg`, YubiKey)
    CustomCommand {
        load_cmd: String,
    },
    /// Local file-backed keyring for headless testing / CI environments.
    /// Note: Stores unencrypted hex secrets in JSON on disk; protected strictly by owner-only
    /// POSIX permissions (`0o700` parent directory and `0o600` file mode), not encrypted at rest.
    FileKeyring {
        path: PathBuf,
    },
}

impl KeychainBackendKind {
    /// Return the operation tier (`FullReadWriteDelete` vs `UnlockOnly`) for this backend kind.
    pub fn tier(&self) -> KeychainProviderTier {
        match self {
            Self::CustomCommand { .. } => KeychainProviderTier::UnlockOnly,
            Self::ApplePasswords { .. }
            | Self::LinuxSecretService
            | Self::OnePassword { .. }
            | Self::FileKeyring { .. } => KeychainProviderTier::FullReadWriteDelete,
        }
    }
}

pub trait KeychainProvider: Send + Sync {
    /// Return the operation tier of this provider (`FullReadWriteDelete` by default).
    fn provider_tier(&self) -> KeychainProviderTier {
        KeychainProviderTier::FullReadWriteDelete
    }

    /// Store a 32-byte key in the keychain for the given `vault_id` and `slot_id`.
    fn store_key(&self, vault_id: &str, slot_id: &str, key: &[u8; 32]) -> Result<()>;

    /// Retrieve a 32-byte key from the keychain for the given `vault_id` and `slot_id`.
    fn load_key(&self, vault_id: &str, slot_id: &str) -> Result<[u8; 32]>;

    /// Delete a stored key from the keychain.
    fn delete_key(&self, vault_id: &str, slot_id: &str) -> Result<()>;

    /// Store an arbitrary-length secret in the keychain.
    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        if secret.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(secret);
            self.store_key(service, account, &key)
        } else {
            Err(anyhow!("Default store_secret requires 32-byte secret; override in provider for arbitrary length"))
        }
    }

    /// Retrieve an arbitrary-length secret from the keychain.
    fn load_secret(&self, service: &str, account: &str) -> Result<Vec<u8>> {
        let key = self.load_key(service, account)?;
        Ok(key.to_vec())
    }

    /// Delete a stored secret from the keychain.
    fn delete_secret(&self, service: &str, account: &str) -> Result<()> {
        self.delete_key(service, account)
    }
}

#[derive(Default)]
struct MemoryKeychainState {
    entries: HashMap<String, String>,
    access_denied: bool,
    command_failure: Option<String>,
    store_failure: Option<String>,
    delete_failure: Option<String>,
}

/// In-memory keychain provider for unit & integration testing, supporting fault injection
/// for missing items, denied access, malformed secret payloads, and simulated command failures.
#[derive(Default, Clone)]
pub struct MemoryKeychain {
    inner: Arc<Mutex<MemoryKeychainState>>,
}

impl MemoryKeychain {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate keychain lock / biometric cancel / permission denied on subsequent operations.
    pub fn set_access_denied(&self, denied: bool) {
        let mut state = self.inner.lock_or_recover();
        state.access_denied = denied;
    }

    /// Simulate external keychain helper / IPC command failure on subsequent operations.
    pub fn set_command_failure(&self, reason: Option<String>) {
        let mut state = self.inner.lock_or_recover();
        state.command_failure = reason;
    }

    /// Simulate failure specifically on `store_key` operations while allowing `load_key` and `delete_key` to succeed.
    pub fn set_store_failure(&self, reason: Option<String>) {
        let mut state = self.inner.lock_or_recover();
        state.store_failure = reason;
    }

    /// Simulate failure specifically on `delete_key` operations while allowing `store_key` and `load_key` to succeed.
    pub fn set_delete_failure(&self, reason: Option<String>) {
        let mut state = self.inner.lock_or_recover();
        state.delete_failure = reason;
    }

    /// Inject a raw (potentially malformed) secret string for `(vault_id, slot_id)`.
    pub fn inject_raw_entry(&self, vault_id: &str, slot_id: &str, raw_value: &str) {
        let mut state = self.inner.lock_or_recover();
        state
            .entries
            .insert(format!("{vault_id}:{slot_id}"), raw_value.to_string());
    }
}

impl KeychainProvider for MemoryKeychain {
    fn store_key(&self, vault_id: &str, slot_id: &str, key: &[u8; 32]) -> Result<()> {
        self.store_secret(vault_id, slot_id, key)
    }

    fn load_key(&self, vault_id: &str, slot_id: &str) -> Result<[u8; 32]> {
        let bytes = self.load_secret(vault_id, slot_id)?;
        if bytes.len() != 32 {
            return Err(KeychainError::MalformedSecret {
                backend: "memory".to_string(),
                reason: format!("expected 32-byte secret, found {} bytes", bytes.len()),
            }.into());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    fn delete_key(&self, vault_id: &str, slot_id: &str) -> Result<()> {
        self.delete_secret(vault_id, slot_id)
    }

    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let mut state = self.inner.lock_or_recover();
        if state.access_denied {
            return Err(KeychainError::AccessDenied {
                backend: "memory".to_string(),
                reason: "keychain is locked or user denied access".to_string(),
            }
            .into());
        }
        if let Some(reason) = state.store_failure.as_ref().or(state.command_failure.as_ref()) {
            return Err(KeychainError::CommandFailed {
                backend: "memory".to_string(),
                reason: reason.clone(),
            }
            .into());
        }
        state
            .entries
            .insert(format!("{service}:{account}"), hex::encode(secret));
        Ok(())
    }

    fn load_secret(&self, service: &str, account: &str) -> Result<Vec<u8>> {
        let state = self.inner.lock_or_recover();
        if state.access_denied {
            return Err(KeychainError::AccessDenied {
                backend: "memory".to_string(),
                reason: "keychain is locked or user denied access".to_string(),
            }
            .into());
        }
        if let Some(reason) = &state.command_failure {
            return Err(KeychainError::CommandFailed {
                backend: "memory".to_string(),
                reason: reason.clone(),
            }
            .into());
        }
        let raw = state
            .entries
            .get(&format!("{service}:{account}"))
            .ok_or_else(|| KeychainError::ItemNotFound {
                vault_id: service.to_string(),
                slot_id: account.to_string(),
            })?;
        hex::decode(raw).map_err(|e| {
            KeychainError::MalformedSecret {
                backend: "memory".to_string(),
                reason: e.to_string(),
            }
            .into()
        })
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<()> {
        let mut state = self.inner.lock_or_recover();
        if state.access_denied {
            return Err(KeychainError::AccessDenied {
                backend: "memory".to_string(),
                reason: "keychain is locked or user denied access".to_string(),
            }
            .into());
        }
        if let Some(reason) = state
            .delete_failure
            .as_ref()
            .or(state.command_failure.as_ref())
        {
            return Err(KeychainError::CommandFailed {
                backend: "memory".to_string(),
                reason: reason.clone(),
            }
            .into());
        }
        if state
            .entries
            .remove(&format!("{service}:{account}"))
            .is_none()
        {
            return Err(KeychainError::ItemNotFound {
                vault_id: service.to_string(),
                slot_id: account.to_string(),
            }
            .into());
        }
        Ok(())
    }
}

/// Concrete OS / External Keychain dispatcher.
pub struct SystemKeychain {
    pub kind: KeychainBackendKind,
}

impl SystemKeychain {
    pub fn new(kind: KeychainBackendKind) -> Self {
        Self { kind }
    }

    /// Default platform keychain (local macOS Keychain on macOS, Secret Service on Linux).
    pub fn platform_default() -> Self {
        if cfg!(target_os = "macos") {
            Self {
                kind: KeychainBackendKind::ApplePasswords {
                    synchronizable: false,
                },
            }
        } else {
            Self {
                kind: KeychainBackendKind::LinuxSecretService,
            }
        }
    }

    fn validate_identifier(label: &str, value: &str) -> Result<()> {
        if value.is_empty()
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':'))
        {
            return Err(anyhow!(
                "Invalid {label}: must contain only ASCII alphanumeric, '-', '_', '.', '@', or ':' characters"
            ));
        }
        Ok(())
    }

    pub fn account_name(vault_id: &str, slot_id: &str) -> Result<String> {
        Self::validate_identifier("vault_id", vault_id)?;
        Self::validate_identifier("slot_id", slot_id)?;
        Ok(format!("tarfs-{vault_id}-{slot_id}"))
    }

    /// Build the subprocess invocation for storing a secret without placing `hex_key` in `argv`.
    pub fn build_store_invocation(
        &self,
        vault_id: &str,
        slot_id: &str,
        hex_key: &str,
    ) -> Result<CommandInvocation> {
        let account = Self::account_name(vault_id, slot_id)?;
        match &self.kind {
            KeychainBackendKind::ApplePasswords { synchronizable } => {
                if *synchronizable {
                    return Err(KeychainError::UnsupportedOperation {
                        backend: "apple_passwords".to_string(),
                        operation: "synchronizable=true (iCloud Keychain sync requires a signed macOS app bundle with Data Protection Keychain entitlements; CLI /usr/bin/security supports local login keychain with synchronizable=false only)".to_string(),
                    }
                    .into());
                }
                let stdin_cmd = format!(
                    "add-generic-password -U -s \"{TARFS_KEYCHAIN_SERVICE}\" -a \"{account}\" -l \"TarFS Vault ({vault_id})\" -w \"{hex_key}\"\n"
                );
                Ok(CommandInvocation {
                    program: "/usr/bin/security".to_string(),
                    args: vec!["-i".to_string()],
                    stdin_payload: stdin_cmd.into_bytes(),
                })
            }
            KeychainBackendKind::LinuxSecretService => Ok(CommandInvocation {
                program: "secret-tool".to_string(),
                args: vec![
                    "store".to_string(),
                    "--label".to_string(),
                    format!("TarFS Vault {vault_id}"),
                    "service".to_string(),
                    TARFS_KEYCHAIN_SERVICE.to_string(),
                    "account".to_string(),
                    account,
                ],
                stdin_payload: hex_key.as_bytes().to_vec(),
            }),
            KeychainBackendKind::OnePassword { vault } => {
                let payload = serde_json::json!({
                    "title": format!("TarFS-{vault_id}-{slot_id}"),
                    "category": "PASSWORD",
                    "fields": [
                        {
                            "id": "password",
                            "type": "CONCEALED",
                            "purpose": "PASSWORD",
                            "label": "password",
                            "value": hex_key
                        }
                    ]
                });
                Ok(CommandInvocation {
                    program: "op".to_string(),
                    args: vec![
                        "item".to_string(),
                        "create".to_string(),
                        format!("--vault={vault}"),
                        "-".to_string(),
                    ],
                    stdin_payload: serde_json::to_vec(&payload)?,
                })
            }
            KeychainBackendKind::CustomCommand { .. } => Err(KeychainError::UnsupportedOperation {
                backend: "custom_command".to_string(),
                operation: "store_key".to_string(),
            }
            .into()),
            KeychainBackendKind::FileKeyring { .. } => Err(KeychainError::UnsupportedOperation {
                backend: "file_keyring".to_string(),
                operation: "build_store_invocation".to_string(),
            }
            .into()),
        }
    }

    /// Build the subprocess invocation for loading a secret from a CLI-backed provider.
    pub fn build_load_invocation(
        &self,
        vault_id: &str,
        slot_id: &str,
    ) -> Result<CommandInvocation> {
        let account = Self::account_name(vault_id, slot_id)?;
        match &self.kind {
            KeychainBackendKind::ApplePasswords { synchronizable } => {
                if *synchronizable {
                    return Err(KeychainError::UnsupportedOperation {
                        backend: "apple_passwords".to_string(),
                        operation: "synchronizable=true (CLI /usr/bin/security supports local login keychain with synchronizable=false only)".to_string(),
                    }
                    .into());
                }
                Ok(CommandInvocation {
                    program: "/usr/bin/security".to_string(),
                    args: vec![
                        "find-generic-password".to_string(),
                        "-s".to_string(),
                        TARFS_KEYCHAIN_SERVICE.to_string(),
                        "-a".to_string(),
                        account,
                        "-w".to_string(),
                    ],
                    stdin_payload: Vec::new(),
                })
            }
            KeychainBackendKind::LinuxSecretService => Ok(CommandInvocation {
                program: "secret-tool".to_string(),
                args: vec![
                    "lookup".to_string(),
                    "service".to_string(),
                    TARFS_KEYCHAIN_SERVICE.to_string(),
                    "account".to_string(),
                    account,
                ],
                stdin_payload: Vec::new(),
            }),
            KeychainBackendKind::OnePassword { vault } => {
                let reference = format!("op://{vault}/TarFS-{vault_id}-{slot_id}/password");
                Ok(CommandInvocation {
                    program: "op".to_string(),
                    args: vec!["read".to_string(), reference],
                    stdin_payload: Vec::new(),
                })
            }
            KeychainBackendKind::CustomCommand { load_cmd } => Ok(CommandInvocation {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), load_cmd.clone()],
                stdin_payload: Vec::new(),
            }),
            KeychainBackendKind::FileKeyring { .. } => Err(KeychainError::UnsupportedOperation {
                backend: "file_keyring".to_string(),
                operation: "build_load_invocation".to_string(),
            }
            .into()),
        }
    }

    /// Build the subprocess invocation for deleting a secret from a Tier 1 CLI-backed provider.
    pub fn build_delete_invocation(
        &self,
        vault_id: &str,
        slot_id: &str,
    ) -> Result<CommandInvocation> {
        let account = Self::account_name(vault_id, slot_id)?;
        match &self.kind {
            KeychainBackendKind::ApplePasswords { synchronizable } => {
                if *synchronizable {
                    return Err(KeychainError::UnsupportedOperation {
                        backend: "apple_passwords".to_string(),
                        operation: "synchronizable=true (CLI /usr/bin/security supports local login keychain with synchronizable=false only)".to_string(),
                    }
                    .into());
                }
                Ok(CommandInvocation {
                    program: "/usr/bin/security".to_string(),
                    args: vec![
                        "delete-generic-password".to_string(),
                        "-s".to_string(),
                        TARFS_KEYCHAIN_SERVICE.to_string(),
                        "-a".to_string(),
                        account,
                    ],
                    stdin_payload: Vec::new(),
                })
            }
            KeychainBackendKind::LinuxSecretService => Ok(CommandInvocation {
                program: "secret-tool".to_string(),
                args: vec![
                    "clear".to_string(),
                    "service".to_string(),
                    TARFS_KEYCHAIN_SERVICE.to_string(),
                    "account".to_string(),
                    account,
                ],
                stdin_payload: Vec::new(),
            }),
            KeychainBackendKind::OnePassword { vault } => Ok(CommandInvocation {
                program: "op".to_string(),
                args: vec![
                    "item".to_string(),
                    "delete".to_string(),
                    format!("TarFS-{vault_id}-{slot_id}"),
                    format!("--vault={vault}"),
                ],
                stdin_payload: Vec::new(),
            }),
            KeychainBackendKind::CustomCommand { .. } => Err(KeychainError::UnsupportedOperation {
                backend: "custom_command".to_string(),
                operation: "delete_key".to_string(),
            }
            .into()),
            KeychainBackendKind::FileKeyring { .. } => Err(KeychainError::UnsupportedOperation {
                backend: "file_keyring".to_string(),
                operation: "build_delete_invocation".to_string(),
            }
            .into()),
        }
    }

    fn execute_store_invocation(
        backend: &str,
        vault_id: &str,
        slot_id: &str,
        invocation: &CommandInvocation,
    ) -> Result<()> {
        let mut child = Command::new(&invocation.program)
            .args(&invocation.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| KeychainError::CommandFailed {
                backend: backend.to_string(),
                reason: format!("failed to spawn {}: {e}", invocation.program),
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(invocation.stdin_payload_bytes())
                .map_err(|e| KeychainError::CommandFailed {
                    backend: backend.to_string(),
                    reason: format!("failed to write secret to {} stdin: {e}", invocation.program),
                })?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| KeychainError::CommandFailed {
                backend: backend.to_string(),
                reason: format!("failed waiting for {}: {e}", invocation.program),
            })?;

        if !output.status.success() {
            return Err(classify_cli_failure(
                backend,
                vault_id,
                slot_id,
                output.status.code(),
                &output.stderr,
            )
            .into());
        }
        Ok(())
    }

    fn execute_load_invocation(
        backend: &str,
        vault_id: &str,
        slot_id: &str,
        invocation: &CommandInvocation,
    ) -> Result<String> {
        let output = Command::new(&invocation.program)
            .args(&invocation.args)
            .output()
            .map_err(|e| KeychainError::CommandFailed {
                backend: backend.to_string(),
                reason: format!("failed to execute {}: {e}", invocation.program),
            })?;

        if !output.status.success() {
            return Err(classify_cli_failure(
                backend,
                vault_id,
                slot_id,
                output.status.code(),
                &output.stderr,
            )
            .into());
        }

        String::from_utf8(output.stdout).map_err(|_| {
            KeychainError::MalformedSecret {
                backend: backend.to_string(),
                reason: "output is not valid UTF-8".to_string(),
            }
            .into()
        })
    }

    fn execute_delete_invocation(
        backend: &str,
        vault_id: &str,
        slot_id: &str,
        invocation: &CommandInvocation,
    ) -> Result<()> {
        let output = Command::new(&invocation.program)
            .args(&invocation.args)
            .output()
            .map_err(|e| KeychainError::CommandFailed {
                backend: backend.to_string(),
                reason: format!("failed to execute {}: {e}", invocation.program),
            })?;

        if !output.status.success() {
            return Err(classify_cli_failure(
                backend,
                vault_id,
                slot_id,
                output.status.code(),
                &output.stderr,
            )
            .into());
        }
        Ok(())
    }
}

impl KeychainProvider for SystemKeychain {
    fn provider_tier(&self) -> KeychainProviderTier {
        self.kind.tier()
    }

    fn store_key(&self, vault_id: &str, slot_id: &str, key: &[u8; 32]) -> Result<()> {
        self.store_secret(vault_id, slot_id, key)
    }

    fn load_key(&self, vault_id: &str, slot_id: &str) -> Result<[u8; 32]> {
        let bytes = self.load_secret(vault_id, slot_id)?;
        if bytes.len() != 32 {
            return Err(KeychainError::MalformedSecret {
                backend: "system".to_string(),
                reason: format!("expected 32-byte key, found {} bytes", bytes.len()),
            }
            .into());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    fn delete_key(&self, vault_id: &str, slot_id: &str) -> Result<()> {
        self.delete_secret(vault_id, slot_id)
    }

    fn store_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let account_id = Self::account_name(service, account)?;
        let mut hex_key = hex::encode(secret);

        let res = match &self.kind {
            KeychainBackendKind::ApplePasswords { .. } => {
                let inv = self.build_store_invocation(service, account, &hex_key);
                hex_key.zeroize();
                let inv = inv?;
                Self::execute_store_invocation("apple_passwords", service, account, &inv)
            }
            KeychainBackendKind::LinuxSecretService => {
                let inv = self.build_store_invocation(service, account, &hex_key);
                hex_key.zeroize();
                let inv = inv?;
                Self::execute_store_invocation("linux_secret_service", service, account, &inv)
            }
            KeychainBackendKind::OnePassword { .. } => {
                let inv = self.build_store_invocation(service, account, &hex_key);
                hex_key.zeroize();
                let inv = inv?;
                Self::execute_store_invocation("onepassword", service, account, &inv)
            }
            KeychainBackendKind::CustomCommand { .. } => {
                hex_key.zeroize();
                Err(KeychainError::UnsupportedOperation {
                    backend: "custom_command".to_string(),
                    operation: "store_key".to_string(),
                }
                .into())
            }
            KeychainBackendKind::FileKeyring { path } => {
                let mut map: HashMap<String, String> = if path.exists() {
                    let data = std::fs::read_to_string(path)
                        .map_err(|e| classify_io_error("file_keyring", e))?;
                    serde_json::from_str(&data).map_err(|_| KeychainError::MalformedSecret {
                        backend: "file_keyring".to_string(),
                        reason: "keyring file contains invalid JSON".to_string(),
                    })?
                } else {
                    HashMap::new()
                };
                map.insert(account_id, hex_key.clone());
                hex_key.zeroize();
                write_owner_only_keyring_file(path, &map)
            }
        };

        hex_key.zeroize();
        res
    }

    fn load_secret(&self, service: &str, account: &str) -> Result<Vec<u8>> {
        let account_id = Self::account_name(service, account)?;

        let (backend_name, mut hex_str) = match &self.kind {
            KeychainBackendKind::ApplePasswords { .. } => {
                let inv = self.build_load_invocation(service, account)?;
                let s = Self::execute_load_invocation("apple_passwords", service, account, &inv)?;
                ("apple_passwords", s)
            }
            KeychainBackendKind::LinuxSecretService => {
                let inv = self.build_load_invocation(service, account)?;
                let s = Self::execute_load_invocation(
                    "linux_secret_service",
                    service,
                    account,
                    &inv,
                )?;
                ("linux_secret_service", s)
            }
            KeychainBackendKind::OnePassword { .. } => {
                let inv = self.build_load_invocation(service, account)?;
                let s = Self::execute_load_invocation("onepassword", service, account, &inv)?;
                ("onepassword", s)
            }
            KeychainBackendKind::CustomCommand { .. } => {
                let inv = self.build_load_invocation(service, account)?;
                let s = Self::execute_load_invocation("custom_command", service, account, &inv)?;
                ("custom_command", s)
            }
            KeychainBackendKind::FileKeyring { path } => {
                if !path.exists() {
                    return Err(KeychainError::ItemNotFound {
                        vault_id: service.to_string(),
                        slot_id: account.to_string(),
                    }
                    .into());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(path)
                        .map_err(|e| classify_io_error("file_keyring", e))?
                        .permissions()
                        .mode()
                        & 0o777;
                    if (mode & 0o077) != 0 {
                        return Err(KeychainError::AccessDenied {
                            backend: "file_keyring".to_string(),
                            reason: format!(
                                "insecure permissions {mode:04o} on keyring file (must be owner-only 0600)"
                            ),
                        }
                        .into());
                    }
                }
                let data = std::fs::read_to_string(path)
                    .map_err(|e| classify_io_error("file_keyring", e))?;
                let map: HashMap<String, String> = serde_json::from_str(&data).map_err(|_| {
                    KeychainError::MalformedSecret {
                        backend: "file_keyring".to_string(),
                        reason: "keyring file contains invalid JSON".to_string(),
                    }
                })?;
                let val = map
                    .get(&account_id)
                    .cloned()
                    .ok_or_else(|| KeychainError::ItemNotFound {
                        vault_id: service.to_string(),
                        slot_id: account.to_string(),
                    })?;
                ("file_keyring", val)
            }
        };

        let res = decode_hex_secret_arbitrary(backend_name, &hex_str);
        hex_str.zeroize();
        res
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<()> {
        let account_id = Self::account_name(service, account)?;
        match &self.kind {
            KeychainBackendKind::ApplePasswords { .. } => {
                let inv = self.build_delete_invocation(service, account)?;
                Self::execute_delete_invocation("apple_passwords", service, account, &inv)
            }
            KeychainBackendKind::LinuxSecretService => {
                let inv = self.build_delete_invocation(service, account)?;
                Self::execute_delete_invocation("linux_secret_service", service, account, &inv)
            }
            KeychainBackendKind::OnePassword { .. } => {
                let inv = self.build_delete_invocation(service, account)?;
                Self::execute_delete_invocation("onepassword", service, account, &inv)
            }
            KeychainBackendKind::CustomCommand { .. } => Err(KeychainError::UnsupportedOperation {
                backend: "custom_command".to_string(),
                operation: "delete_key".to_string(),
            }
            .into()),
            KeychainBackendKind::FileKeyring { path } => {
                if !path.exists() {
                    return Err(KeychainError::ItemNotFound {
                        vault_id: service.to_string(),
                        slot_id: account.to_string(),
                    }
                    .into());
                }
                let data = std::fs::read_to_string(path)
                    .map_err(|e| classify_io_error("file_keyring", e))?;
                let mut map: HashMap<String, String> =
                    serde_json::from_str(&data).map_err(|_| KeychainError::MalformedSecret {
                        backend: "file_keyring".to_string(),
                        reason: "keyring file contains invalid JSON".to_string(),
                    })?;
                if map.remove(&account_id).is_none() {
                    return Err(KeychainError::ItemNotFound {
                        vault_id: service.to_string(),
                        slot_id: account.to_string(),
                    }
                    .into());
                }
                write_owner_only_keyring_file(path, &map)
            }
        }
    }
}

/// Write `FileKeyring` JSON atomically via a temporary file while explicitly enforcing
/// owner-only permissions (`0o600` on the keyring file itself, and `0o700` on any ancestor
/// directory created by TarFS) without mutating permissions on pre-existing caller-supplied directories.
fn write_owner_only_keyring_file(path: &Path, map: &HashMap<String, String>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Record missing ancestor directories before creation so we only set 0o700 on directories
    // created by TarFS itself, never altering permissions on a pre-existing shared directory
    // (such as `/tmp`, `.`, or an existing caller-managed parent directory).
    let mut created_dirs = Vec::new();
    let mut cursor = parent;
    while !cursor.as_os_str().is_empty() && !cursor.exists() {
        created_dirs.push(cursor.to_path_buf());
        match cursor.parent() {
            Some(p) => cursor = p,
            None => break,
        }
    }

    std::fs::create_dir_all(parent).map_err(|e| classify_io_error("file_keyring", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in created_dirs.iter().rev() {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| classify_io_error("file_keyring", e))?;
        }
    }

    let serialized =
        serde_json::to_string_pretty(map).context("Failed to serialize FileKeyring")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("keyring.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts
            .open(&tmp_path)
            .map_err(|e| classify_io_error("file_keyring", e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp_file
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| classify_io_error("file_keyring", e))?;
        }

        tmp_file
            .write_all(serialized.as_bytes())
            .map_err(|e| classify_io_error("file_keyring", e))?;
        tmp_file
            .sync_all()
            .map_err(|e| classify_io_error("file_keyring", e))?;
        drop(tmp_file);

        std::fs::rename(&tmp_path, path).map_err(|e| classify_io_error("file_keyring", e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| classify_io_error("file_keyring", e))?;
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn decode_hex_secret_arbitrary(backend: &str, raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KeychainError::MalformedSecret {
            backend: backend.to_string(),
            reason: "secret output is empty".to_string(),
        }
        .into());
    }
    hex::decode(trimmed).map_err(|_| {
        KeychainError::MalformedSecret {
            backend: backend.to_string(),
            reason: "secret output is not valid hexadecimal".to_string(),
        }
        .into()
    })
}

fn classify_io_error(backend: &str, err: std::io::Error) -> KeychainError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        KeychainError::AccessDenied {
            backend: backend.to_string(),
            reason: "filesystem permission denied".to_string(),
        }
    } else {
        KeychainError::CommandFailed {
            backend: backend.to_string(),
            reason: format!("I/O error ({:?})", err.kind()),
        }
    }
}

fn classify_cli_failure(
    backend: &str,
    vault_id: &str,
    slot_id: &str,
    code: Option<i32>,
    stderr: &[u8],
) -> KeychainError {
    let stderr_lower = String::from_utf8_lossy(stderr).to_lowercase();
    if code == Some(44)
        || stderr_lower.contains("could not be found")
        || stderr_lower.contains("not found")
        || stderr_lower.contains("no matching")
    {
        return KeychainError::ItemNotFound {
            vault_id: vault_id.to_string(),
            slot_id: slot_id.to_string(),
        };
    }
    if code == Some(36)
        || code == Some(128)
        || stderr_lower.contains("user interaction is not allowed")
        || stderr_lower.contains("denied")
        || stderr_lower.contains("permission")
        || stderr_lower.contains("canceled")
        || stderr_lower.contains("cancelled")
        || stderr_lower.contains("locked")
    {
        return KeychainError::AccessDenied {
            backend: backend.to_string(),
            reason: format!("exit code {:?}", code),
        };
    }
    KeychainError::CommandFailed {
        backend: backend.to_string(),
        reason: format!("process exited with code {:?}", code),
    }
}
