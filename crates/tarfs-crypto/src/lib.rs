//! `tarfs-crypto`: Authenticated encryption, key hierarchy, multi-slot `tarfs.vault` header,
//! 64 KiB random-access chunked AEAD streams, and keychain integration.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod chunk;
pub mod keychain;
pub mod sync;
pub mod vault;

#[cfg(test)]
mod tests;

pub use chunk::{
    build_chunk_aad,
    checked_encrypted_stream_size,
    decrypt_chunk_frame,
    decrypt_metadata_blob,
    decrypt_range_at,
    decrypt_single_chunk_at,
    encrypt_file_stream,
    encrypt_metadata_blob,
    encrypted_stream_size,
    generate_file_id,
    validate_encrypted_stream_len,
    FileId,
    CHUNK_FRAME_SIZE,
    CHUNK_PLAINTEXT_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
};
pub use keychain::{
    CommandInvocation,
    KeychainBackendKind,
    KeychainError,
    KeychainProvider,
    KeychainProviderTier,
    MemoryKeychain,
    SystemKeychain,
};
pub use vault::{
    validate_argon2_bounds,
    validate_browser_credential_origin,
    KeySlot,
    KeySlotKind,
    MasterKey,
    VaultHeader,
    DEFAULT_ARGON2_M_COST_KIB,
    DEFAULT_ARGON2_P_COST,
    DEFAULT_ARGON2_T_COST,
    MAX_ARGON2_M_COST_KIB,
    MAX_ARGON2_P_COST,
    MAX_ARGON2_T_COST,
    MAX_SALT_LEN,
    MIN_ARGON2_M_COST_KIB,
    MIN_ARGON2_P_COST,
    MIN_ARGON2_T_COST,
    MIN_SALT_LEN,
    VAULT_HEADER_VERSION,
};
