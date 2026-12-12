//! Comprehensive unit and platform-gated integration tests for `tarfs-crypto`.

use crate::keychain::{
    KeychainBackendKind,
    KeychainError,
    KeychainProvider,
    KeychainProviderTier,
    MemoryKeychain,
    SystemKeychain,
};
use crate::*;
use std::io::Cursor;
use std::time::Instant;

fn deterministic_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13) ^ (i >> 3)) & 0xff) as u8)
        .collect()
}

// ============================================================================
// 1. Key Envelope Lifecycle & Secret Non-Exposure Tests
// ============================================================================

#[test]
fn test_key_envelope_lifecycle_add_rotate_revoke_and_data_continuity() {
    let dir = tempfile::tempdir().unwrap();
    let vault_file = dir.path().join("tarfs.vault");
    let keyring_file = dir.path().join("keyring.json");

    let (mut header, mk) =
        VaultHeader::create_with_passphrase("initial-passphrase-alpha").unwrap();

    // Encrypt both a file stream and a metadata blob before any slot changes.
    let file_id = generate_file_id();
    let sample_plain = deterministic_bytes(150_000);
    let mut encrypted_file = Vec::new();
    let (enc_len, plain_len, expected_hash) = encrypt_file_stream(
        &mk,
        &file_id,
        Cursor::new(&sample_plain),
        &mut encrypted_file,
    )
    .unwrap();

    let meta_key = mk.index_key("layer-001");
    let meta_aad = b"tarfs.layer.index.v1:layer-001";
    let meta_plain = b"layer-001-serialized-index-payload";
    let encrypted_meta = encrypt_metadata_blob(&meta_key, meta_aad, meta_plain).unwrap();

    // Enroll a second passphrase slot and two keychain slots (memory + file keyring).
    header
        .add_passphrase_slot("passphrase-recovery", "recovery-pass-bravo", &mk)
        .unwrap();

    let mem_kc = MemoryKeychain::new();
    header
        .enroll_keychain_slot("kc-memory", "memory_mock", &mem_kc, &mk)
        .unwrap();

    let file_kc = SystemKeychain::new(KeychainBackendKind::FileKeyring {
        path: keyring_file,
    });
    header
        .enroll_keychain_slot("kc-file", "file_keyring", &file_kc, &mk)
        .unwrap();

    // Unlock with each slot individually and verify identical MasterKey.
    let mk_p1 = header
        .unlock_slot_with_passphrase("passphrase-default", "initial-passphrase-alpha")
        .unwrap();
    let mk_p2 = header
        .unlock_slot_with_passphrase("passphrase-recovery", "recovery-pass-bravo")
        .unwrap();
    let mk_kc_mem = header
        .unlock_with_keychain(Some("kc-memory"), &mem_kc)
        .unwrap();
    let mk_kc_mem_auto = header.unlock_with_keychain(None, &mem_kc).unwrap();
    let mk_kc_file = header
        .unlock_with_keychain(Some("kc-file"), &file_kc)
        .unwrap();

    assert_eq!(mk.as_bytes(), mk_p1.as_bytes());
    assert_eq!(mk.as_bytes(), mk_p2.as_bytes());
    assert_eq!(mk.as_bytes(), mk_kc_mem.as_bytes());
    assert_eq!(mk.as_bytes(), mk_kc_mem_auto.as_bytes());
    assert_eq!(mk.as_bytes(), mk_kc_file.as_bytes());

    // Save initial header before crash-safe rotations.
    header.save_to_file(&vault_file).unwrap();

    // Rotate passphrase-default -> wrong current passphrase must fail and preserve old passphrase.
    assert!(header
        .rotate_passphrase_slot_crash_safe(
            &vault_file,
            "passphrase-default",
            "wrong-current-passphrase",
            "new-passphrase-charlie"
        )
        .is_err());
    assert!(header
        .unlock_slot_with_passphrase("passphrase-default", "initial-passphrase-alpha")
        .is_ok());

    // Rotate passphrase-default with valid current passphrase.
    header
        .rotate_passphrase_slot_crash_safe(
            &vault_file,
            "passphrase-default",
            "initial-passphrase-alpha",
            "rotated-passphrase-charlie",
        )
        .unwrap();
    assert!(header
        .unlock_slot_with_passphrase("passphrase-default", "initial-passphrase-alpha")
        .is_err());
    let mk_after_pass_rot = header
        .unlock_slot_with_passphrase("passphrase-default", "rotated-passphrase-charlie")
        .unwrap();
    assert_eq!(mk.as_bytes(), mk_after_pass_rot.as_bytes());

    // Rotate keychain slot using two-phase crash-safe rotation.
    let old_kc_secret = mem_kc.load_key(&header.vault_id, "kc-memory").unwrap();
    header
        .rotate_keychain_slot_crash_safe(&vault_file, "kc-memory", &mem_kc, &mk)
        .unwrap();
    let new_kc_secret = mem_kc.load_key(&header.vault_id, "kc-memory").unwrap();
    assert_ne!(old_kc_secret, new_kc_secret);
    let mk_after_kc_rot = header
        .unlock_with_keychain(Some("kc-memory"), &mem_kc)
        .unwrap();
    assert_eq!(mk.as_bytes(), mk_after_kc_rot.as_bytes());

    // Revoke recovery passphrase slot and kc-file slot.
    header.revoke_slot("passphrase-recovery").unwrap();
    assert!(header
        .unlock_with_passphrase("recovery-pass-bravo")
        .is_err());

    header.revoke_keychain_slot("kc-file", &file_kc).unwrap();
    assert!(header
        .unlock_with_keychain(Some("kc-file"), &file_kc)
        .is_err());
    assert!(file_kc.load_key(&header.vault_id, "kc-file").is_err());

    // Persist and reload header; verify remaining rotated slots unlock and decrypt original data.
    header.save_to_file(&vault_file).unwrap();
    let reloaded = VaultHeader::load_from_file(&vault_file).unwrap();

    let unlocked_mk = reloaded
        .unlock_with_passphrase("rotated-passphrase-charlie")
        .unwrap();
    let mut cursor = Cursor::new(&encrypted_file);
    let decrypted_file = decrypt_range_at(
        &unlocked_mk,
        &file_id,
        &mut cursor,
        0,
        enc_len,
        plain_len,
        0,
        sample_plain.len(),
    )
    .unwrap();
    assert_eq!(decrypted_file, sample_plain);
    assert_eq!(
        blake3::hash(&decrypted_file).to_hex().as_str(),
        expected_hash
    );

    let unlocked_kc_mk = reloaded
        .unlock_with_keychain(Some("kc-memory"), &mem_kc)
        .unwrap();
    let decrypted_meta = decrypt_metadata_blob(
        &unlocked_kc_mk.index_key("layer-001"),
        meta_aad,
        &encrypted_meta,
    )
    .unwrap();
    assert_eq!(decrypted_meta, meta_plain);
}

#[test]
fn test_key_envelope_rejects_corrupt_missing_and_aad_tampered_slots() {
    let (header, mk) = VaultHeader::create_with_passphrase("strong-passphrase").unwrap();
    let mem_kc = MemoryKeychain::new();
    let mut header_with_kc = header.clone();
    header_with_kc
        .enroll_keychain_slot("kc-1", "memory", &mem_kc, &mk)
        .unwrap();

    // 1. Wrong and empty passphrases
    assert!(header_with_kc.unlock_with_passphrase("wrong").is_err());
    assert!(header_with_kc.unlock_with_passphrase("").is_err());

    // 2. Missing slots / wrong slot kind
    assert!(header_with_kc
        .unlock_slot_with_passphrase("does-not-exist", "strong-passphrase")
        .is_err());
    assert!(header_with_kc
        .unlock_slot_with_passphrase("kc-1", "strong-passphrase")
        .is_err());
    assert!(header_with_kc
        .unlock_with_keychain(Some("passphrase-default"), &mem_kc)
        .is_err());
    assert!(header_with_kc
        .unlock_with_keychain(Some("does-not-exist"), &mem_kc)
        .is_err());

    let mut empty_header = header.clone();
    empty_header.slots.clear();
    assert!(empty_header
        .unlock_with_passphrase("strong-passphrase")
        .is_err());
    assert!(empty_header.unlock_with_keychain(None, &mem_kc).is_err());

    // 3. Altered vault_id (AAD mismatch for both passphrase and keychain slots)
    let mut altered_vault_id = header_with_kc.clone();
    altered_vault_id.vault_id = "00000000-0000-0000-0000-000000000000".to_string();
    let kc_secret = mem_kc.load_key(&header_with_kc.vault_id, "kc-1").unwrap();
    mem_kc
        .store_key(&altered_vault_id.vault_id, "kc-1", &kc_secret)
        .unwrap();
    assert!(altered_vault_id
        .unlock_with_passphrase("strong-passphrase")
        .is_err());
    assert!(altered_vault_id
        .unlock_with_keychain(Some("kc-1"), &mem_kc)
        .is_err());

    // 4. Altered slot_id (AAD mismatch)
    let mut altered_slot_id = header_with_kc.clone();
    altered_slot_id.slots[0].slot_id = "renamed-passphrase-slot".to_string();
    assert!(altered_slot_id
        .unlock_with_passphrase("strong-passphrase")
        .is_err());

    let mut altered_kc_slot_id = header_with_kc.clone();
    altered_kc_slot_id.slots[1].slot_id = "kc-renamed".to_string();
    mem_kc
        .store_key(&altered_kc_slot_id.vault_id, "kc-renamed", &kc_secret)
        .unwrap();
    assert!(altered_kc_slot_id
        .unlock_with_keychain(Some("kc-renamed"), &mem_kc)
        .is_err());

    // 5. Corrupt slot fields: invalid hex, short nonce, short salt, truncated wrapped key, bit-flipped wrapped key
    let mut bad_nonce = header.clone();
    bad_nonce.slots[0].nonce_hex = "abcd".to_string();
    assert!(bad_nonce.validate().is_err());
    assert!(bad_nonce
        .unlock_with_passphrase("strong-passphrase")
        .is_err());

    let mut bad_wrapped_len = header.clone();
    bad_wrapped_len.slots[0].wrapped_master_key_hex = "00".repeat(32); // missing 16B tag
    assert!(bad_wrapped_len.validate().is_err());
    assert!(bad_wrapped_len
        .unlock_with_passphrase("strong-passphrase")
        .is_err());

    let mut bit_flipped_wrapped = header.clone();
    let mut wrapped_bytes =
        hex::decode(&bit_flipped_wrapped.slots[0].wrapped_master_key_hex).unwrap();
    wrapped_bytes[0] ^= 0x80;
    bit_flipped_wrapped.slots[0].wrapped_master_key_hex = hex::encode(wrapped_bytes);
    assert!(bit_flipped_wrapped
        .unlock_with_passphrase("strong-passphrase")
        .is_err());

    let mut bad_salt = header.clone();
    if let KeySlotKind::Passphrase { salt_hex, .. } = &mut bad_salt.slots[0].kind {
        *salt_hex = "01020304".to_string(); // < 16 bytes
    }
    assert!(bad_salt.validate().is_err());
    assert!(bad_salt
        .unlock_with_passphrase("strong-passphrase")
        .is_err());

    let mut bad_version = header;
    bad_version.version = 99;
    assert!(bad_version.validate().is_err());
    assert!(bad_version
        .unlock_with_passphrase("strong-passphrase")
        .is_err());
}

#[test]
fn test_key_material_not_exposed_in_headers_debug_or_errors() {
    let secret_passphrase = "ultra-secret-passphrase-do-not-leak";
    let (mut header, mk) = VaultHeader::create_with_passphrase(secret_passphrase).unwrap();
    let mem_kc = MemoryKeychain::new();
    header
        .enroll_keychain_slot("kc-slot", "memory", &mem_kc, &mk)
        .unwrap();

    let mk_hex = hex::encode(mk.as_bytes());
    let kc_secret = mem_kc.load_key(&header.vault_id, "kc-slot").unwrap();
    let kc_secret_hex = hex::encode(kc_secret);

    // 1. Serialized JSON header must not contain raw MasterKey, passphrase, or keychain secret.
    let serialized = serde_json::to_string_pretty(&header).unwrap();
    assert!(!serialized.contains(secret_passphrase));
    assert!(!serialized.contains(&mk_hex));
    assert!(!serialized.contains(&kc_secret_hex));

    // 2. Debug formatting of MasterKey must redact key bytes.
    let mk_debug = format!("{:?}", mk);
    assert_eq!(mk_debug, "MasterKey([REDACTED])");
    assert!(!mk_debug.contains(&mk_hex));

    // 3. Error strings on failed unlock or malformed keychain secrets must not leak secrets.
    let wrong_pass_candidate = "attempted-wrong-passphrase-secret-value";
    let err_msg = format!(
        "{:#}",
        header
            .unlock_with_passphrase(wrong_pass_candidate)
            .unwrap_err()
    );
    assert!(!err_msg.contains(wrong_pass_candidate));
    assert!(!err_msg.contains(secret_passphrase));
    assert!(!err_msg.contains(&mk_hex));

    let leaked_raw_token = "super-sensitive-non-hex-token-value-12345";
    mem_kc.inject_raw_entry(&header.vault_id, "kc-slot", leaked_raw_token);
    let kc_err_msg = format!(
        "{:#}",
        header
            .unlock_with_keychain(Some("kc-slot"), &mem_kc)
            .unwrap_err()
    );
    assert!(!kc_err_msg.contains(leaked_raw_token));
    assert!(!kc_err_msg.contains(&mk_hex));
}

// ============================================================================
// 2. Review & Functional Spec Regression Tests (Argon2 Bounds, Argv Safety,
//    FileKeyring Perms, Crash-Safe Rotation, Dual-Path AutoFill / HTTPS Policy,
//    and Tier 1 vs. Tier 2 Provider Matrix)
// ============================================================================

#[test]
fn test_argon2_parameter_bounds_reject_under_and_over_limit_without_dos() {
    let (base_header, _) = VaultHeader::create_with_passphrase("bound-check-pass").unwrap();

    let invalid_params = [
        (0, DEFAULT_ARGON2_T_COST, DEFAULT_ARGON2_P_COST),
        (
            MIN_ARGON2_M_COST_KIB - 1,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        ),
        (DEFAULT_ARGON2_M_COST_KIB, 0, DEFAULT_ARGON2_P_COST),
        (DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_T_COST, 0),
        (
            MAX_ARGON2_M_COST_KIB + 1,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        ),
        (u32::MAX, DEFAULT_ARGON2_T_COST, DEFAULT_ARGON2_P_COST),
        (
            DEFAULT_ARGON2_M_COST_KIB,
            MAX_ARGON2_T_COST + 1,
            DEFAULT_ARGON2_P_COST,
        ),
        (DEFAULT_ARGON2_M_COST_KIB, 1_000_000, DEFAULT_ARGON2_P_COST),
        (
            DEFAULT_ARGON2_M_COST_KIB,
            DEFAULT_ARGON2_T_COST,
            MAX_ARGON2_P_COST + 1,
        ),
        (DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_T_COST, 1024),
    ];

    let start = Instant::now();
    for (m_cost, t_cost, p_cost) in invalid_params {
        let mut h = base_header.clone();
        if let KeySlotKind::Passphrase {
            m_cost_kib,
            t_cost: tc,
            p_cost: pc,
            ..
        } = &mut h.slots[0].kind
        {
            *m_cost_kib = m_cost;
            *tc = t_cost;
            *pc = p_cost;
        }
        assert!(
            h.validate().is_err(),
            "validate() should reject ({m_cost}, {t_cost}, {p_cost})"
        );
        assert!(
            h.unlock_with_passphrase("bound-check-pass").is_err(),
            "unlock_with_passphrase() should reject ({m_cost}, {t_cost}, {p_cost})"
        );
        assert!(
            h.unlock_slot_with_passphrase("passphrase-default", "bound-check-pass")
                .is_err(),
            "unlock_slot_with_passphrase() should reject ({m_cost}, {t_cost}, {p_cost})"
        );
    }
    assert!(
        start.elapsed().as_millis() < 50,
        "Argon2 bounds validation took too long ({:?})",
        start.elapsed()
    );
}

#[test]
fn test_keychain_store_invocations_keep_secrets_out_of_argv_and_narrow_synchronizable() {
    let vault_id = "vault-argv-check-01";
    let slot_id = "slot-argv-check-01";
    let secret_bytes = [0x9Eu8; 32];
    let secret_hex = hex::encode(secret_bytes);

    let backends = [
        SystemKeychain::new(KeychainBackendKind::ApplePasswords {
            synchronizable: false,
        }),
        SystemKeychain::new(KeychainBackendKind::LinuxSecretService),
        SystemKeychain::new(KeychainBackendKind::OnePassword {
            vault: "Private".to_string(),
        }),
    ];

    for kc in &backends {
        assert_eq!(kc.provider_tier(), KeychainProviderTier::FullReadWriteDelete);
        let inv = kc
            .build_store_invocation(vault_id, slot_id, &secret_hex)
            .unwrap();
        assert!(
            !inv.program.contains(&secret_hex),
            "program path leaked secret for {:?}",
            kc.kind
        );
        for arg in &inv.args {
            assert!(
                !arg.contains(&secret_hex),
                "argv element {arg:?} leaked secret for {:?}",
                kc.kind
            );
        }
        let debug_repr = format!("{:?}", inv);
        assert!(
            !debug_repr.contains(&secret_hex),
            "Debug representation of CommandInvocation leaked secret"
        );
        let stdin_str = std::str::from_utf8(inv.stdin_payload_bytes()).unwrap();
        assert!(
            stdin_str.contains(&secret_hex),
            "stdin payload should carry secret for {:?}",
            kc.kind
        );

        // Verify load and delete CLI invocations also build cleanly without secret material.
        let load_inv = kc.build_load_invocation(vault_id, slot_id).unwrap();
        assert!(load_inv.stdin_payload_bytes().is_empty());
        let del_inv = kc.build_delete_invocation(vault_id, slot_id).unwrap();
        assert!(del_inv.stdin_payload_bytes().is_empty());
    }

    // Verify ApplePasswords { synchronizable: true } is explicitly rejected across all operations.
    let sync_apple = SystemKeychain::new(KeychainBackendKind::ApplePasswords {
        synchronizable: true,
    });
    for res in [
        sync_apple
            .build_store_invocation(vault_id, slot_id, &secret_hex)
            .map(|_| ()),
        sync_apple.build_load_invocation(vault_id, slot_id).map(|_| ()),
        sync_apple.build_delete_invocation(vault_id, slot_id).map(|_| ()),
        sync_apple.store_key(vault_id, slot_id, &secret_bytes),
        sync_apple.load_key(vault_id, slot_id).map(|_| ()),
        sync_apple.delete_key(vault_id, slot_id),
    ] {
        let err = res.unwrap_err();
        assert!(matches!(
            err.downcast_ref::<KeychainError>(),
            Some(KeychainError::UnsupportedOperation { .. })
        ));
    }

    #[cfg(target_os = "macos")]
    assert_eq!(
        SystemKeychain::platform_default().kind,
        KeychainBackendKind::ApplePasswords {
            synchronizable: false
        }
    );
}

#[test]
fn test_dual_path_credential_model_https_origin_policy_and_tier2_unlock_only_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("tarfs.vault");

    // 1. Path 1: Passwords.app AutoFill username format & strict HTTPS origin policy
    let (header, mk) =
        VaultHeader::create_with_passphrase("icloud-passwords-autofill-secret").unwrap();
    header.save_to_file(&vault_path).unwrap();

    assert_eq!(
        header.autofill_username(),
        format!("tarfs-vault-{}", header.vault_id)
    );

    // Valid HTTPS origins (including loopback) must be accepted
    for valid_origin in &[
        "https://localhost:7860",
        "https://127.0.0.1:7860/api/v1/vaults/unlock",
        "https://[::1]:7860",
        "https://tarfs.local:7860",
    ] {
        assert!(
            validate_browser_credential_origin(valid_origin).is_ok(),
            "expected HTTPS origin {valid_origin} to be accepted"
        );
    }

    // Plain HTTP origins or non-HTTPS schemes must be rejected without fallback
    for invalid_origin in &[
        "",
        "http://localhost:7860",
        "http://127.0.0.1:7860",
        "http://[::1]:7860",
        "ws://localhost:7860",
        "https://",
        "https://:7860",
    ] {
        assert!(
            validate_browser_credential_origin(invalid_origin).is_err(),
            "expected non-HTTPS or malformed origin {invalid_origin:?} to be rejected"
        );
    }

    // 2. Path 1 -> Path 2 transition on a second Mac: unlock with Slot 0 passphrase and
    //    crash-safely enroll a local OS Keychain slot in a single transaction.
    let mac2_kc = MemoryKeychain::new();
    let mut mac2_header = VaultHeader::load_from_file(&vault_path).unwrap();
    let unlocked_mk = mac2_header
        .unlock_and_enroll_keychain_slot_crash_safe(
            &vault_path,
            "icloud-passwords-autofill-secret",
            "keychain-mac2",
            "apple_passwords",
            &mac2_kc,
        )
        .unwrap();
    assert_eq!(unlocked_mk.as_bytes(), mk.as_bytes());

    let reloaded = VaultHeader::load_from_file(&vault_path).unwrap();
    let bg_unlocked = reloaded
        .unlock_with_keychain(Some("keychain-mac2"), &mac2_kc)
        .unwrap();
    assert_eq!(bg_unlocked.as_bytes(), mk.as_bytes());

    // 3. Tier 2 (UnlockOnly) provider (CustomCommand: Bitwarden `bw`, `pass`, `gpg`)
    //    Enrolling an UnlockOnly provider loads the external 256-bit secret via `load_key`
    //    without calling `store_key`, and subsequently unlocks the vault via `unlock_with_keychain`.
    let bw_secret = [0xABu8; 32];
    let bw_hex = hex::encode(bw_secret);
    let bw_kc = SystemKeychain::new(KeychainBackendKind::CustomCommand {
        load_cmd: format!("printf '{bw_hex}\\n'"),
    });
    assert_eq!(bw_kc.provider_tier(), KeychainProviderTier::UnlockOnly);
    assert!(matches!(
        bw_kc
            .store_key(&header.vault_id, "bitwarden-slot", &bw_secret)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        bw_kc
            .delete_key(&header.vault_id, "bitwarden-slot")
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::UnsupportedOperation { .. })
    ));

    let mut header_with_bw = VaultHeader::load_from_file(&vault_path).unwrap();
    header_with_bw
        .enroll_keychain_slot_crash_safe(
            &vault_path,
            "bitwarden-slot",
            "custom_command",
            &bw_kc,
            &mk,
        )
        .unwrap();

    let unlocked_via_bw = VaultHeader::load_from_file(&vault_path)
        .unwrap()
        .unlock_with_keychain(Some("bitwarden-slot"), &bw_kc)
        .unwrap();
    assert_eq!(unlocked_via_bw.as_bytes(), mk.as_bytes());

    // 4. Attempting to rotate an `UnlockOnly` (`CustomCommand`) keychain slot must be rejected
    //    with `KeychainError::UnsupportedOperation` across all rotation entry points before
    //    modifying either the in-memory `VaultHeader` or the on-disk `tarfs.vault` file.
    let disk_before_rot = std::fs::read_to_string(&vault_path).unwrap();
    let slots_before_rot = serde_json::to_string(&header_with_bw.slots).unwrap();

    for rot_res in [
        header_with_bw.begin_keychain_slot_rotation(
            "bitwarden-slot",
            "bitwarden-slot.staged",
            &bw_kc,
            &mk,
        ),
        header_with_bw.commit_keychain_slot_rotation(
            &vault_path,
            "bitwarden-slot",
            "bitwarden-slot.staged",
            &bw_kc,
            &mk,
        ),
        header_with_bw.rotate_keychain_slot_crash_safe(
            &vault_path,
            "bitwarden-slot",
            &bw_kc,
            &mk,
        ),
        header_with_bw.rotate_keychain_slot("bitwarden-slot", &bw_kc, &mk),
    ] {
        let err = rot_res.unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<KeychainError>(),
                Some(KeychainError::UnsupportedOperation { .. })
            ),
            "expected UnsupportedOperation when rotating UnlockOnly provider, got: {err:#}"
        );
    }

    assert_eq!(
        serde_json::to_string(&header_with_bw.slots).unwrap(),
        slots_before_rot,
        "in-memory slots must remain unchanged after rejected UnlockOnly rotation"
    );
    assert_eq!(
        std::fs::read_to_string(&vault_path).unwrap(),
        disk_before_rot,
        "on-disk tarfs.vault must remain unchanged after rejected UnlockOnly rotation"
    );
    assert_eq!(
        VaultHeader::load_from_file(&vault_path)
            .unwrap()
            .unlock_with_keychain(Some("bitwarden-slot"), &bw_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );
}

#[cfg(unix)]
#[test]
fn test_file_keyring_enforces_owner_only_permissions_on_new_and_preexisting_files() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let vault_id = "vault-perm-test";
    let slot_id = "slot-perm-test";
    let key = [0x5Au8; 32];

    // 1. Newly created private directory hierarchy and keyring file:
    //    TarFS creates `new_parent/nested` and sets 0o700 on the directories it created
    //    and 0o600 on the keyring file itself.
    let new_parent = dir.path().join("new_keyring_dir").join("nested");
    let new_keyring_path = new_parent.join("keyring.json");
    let kc_new = SystemKeychain::new(KeychainBackendKind::FileKeyring {
        path: new_keyring_path.clone(),
    });
    kc_new.store_key(vault_id, slot_id, &key).unwrap();

    let outer_dir_mode = std::fs::metadata(dir.path().join("new_keyring_dir"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let dir_mode = std::fs::metadata(&new_parent).unwrap().permissions().mode() & 0o777;
    let file_mode = std::fs::metadata(&new_keyring_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        outer_dir_mode, 0o700,
        "newly created outer parent directory must be 0o700, got {outer_dir_mode:o}"
    );
    assert_eq!(
        dir_mode, 0o700,
        "newly created inner parent directory must be 0o700, got {dir_mode:o}"
    );
    assert_eq!(
        file_mode, 0o600,
        "new keyring file must be 0o600, got {file_mode:o}"
    );

    // 2. Pre-existing / shared directory (0o755, e.g. `/tmp` or a caller-owned directory) and
    //    pre-existing file (0o644): `store_key` and `delete_key` MUST tighten the keyring file
    //    itself to `0o600` while preserving the pre-existing parent directory's `0o755` permissions!
    let pre_parent = dir.path().join("preexisting_shared_dir");
    std::fs::create_dir_all(&pre_parent).unwrap();
    std::fs::set_permissions(&pre_parent, std::fs::Permissions::from_mode(0o755)).unwrap();

    let pre_keyring_path = pre_parent.join("keyring.json");
    std::fs::write(&pre_keyring_path, "{}").unwrap();
    std::fs::set_permissions(&pre_keyring_path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let kc_pre = SystemKeychain::new(KeychainBackendKind::FileKeyring {
        path: pre_keyring_path.clone(),
    });
    // Reading from a group/world-accessible (0o644) file before tightening must be rejected
    assert!(matches!(
        kc_pre
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::AccessDenied { .. })
    ));

    // Storing tightens the keyring file to 0o600 while leaving the pre-existing parent dir at 0o755
    kc_pre.store_key(vault_id, slot_id, &key).unwrap();

    let preserved_dir_mode =
        std::fs::metadata(&pre_parent).unwrap().permissions().mode() & 0o777;
    let tightened_file_mode = std::fs::metadata(&pre_keyring_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        preserved_dir_mode, 0o755,
        "pre-existing shared parent directory permissions must not be modified, got {preserved_dir_mode:o}"
    );
    assert_eq!(
        tightened_file_mode, 0o600,
        "pre-existing keyring file must be tightened to 0o600, got {tightened_file_mode:o}"
    );
    assert_eq!(kc_pre.load_key(vault_id, slot_id).unwrap(), key);

    // Deleting an entry also preserves the pre-existing parent directory's 0o755 permissions
    kc_pre.delete_key(vault_id, slot_id).unwrap();
    let dir_mode_after_delete =
        std::fs::metadata(&pre_parent).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode_after_delete, 0o755);
}

#[test]
fn test_crash_safe_atomic_header_save_and_two_phase_slot_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("tarfs.vault");
    let mem_kc = MemoryKeychain::new();

    let (mut header, mk) = VaultHeader::create_with_passphrase("pass-v1").unwrap();
    header
        .enroll_keychain_slot_crash_safe(&vault_path, "kc-main", "memory", &mem_kc, &mk)
        .unwrap();

    // 1. Two-phase manual rotation: after Phase 1 + save, BOTH old and staged slots unlock the vault!
    header
        .begin_keychain_slot_rotation("kc-main", "kc-main.staged", &mem_kc, &mk)
        .unwrap();
    header.save_to_file(&vault_path).unwrap();

    let phase1_disk = VaultHeader::load_from_file(&vault_path).unwrap();
    assert_eq!(
        phase1_disk
            .unlock_with_keychain(Some("kc-main"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );
    assert_eq!(
        phase1_disk
            .unlock_with_keychain(Some("kc-main.staged"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );

    // 2. Simulate write failure during Phase 2 Step 2a (`commit_keychain_slot_rotation`):
    //    `kc-main` in keychain must NOT be overwritten before the header write succeeds,
    //    so both `kc-main` and `kc-main.staged` remain valid on disk!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

        let phase2_err = header.commit_keychain_slot_rotation(
            &vault_path,
            "kc-main",
            "kc-main.staged",
            &mem_kc,
            &mk,
        );
        assert!(phase2_err.is_err());

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let after_phase2_fail_disk = VaultHeader::load_from_file(&vault_path).unwrap();
        assert_eq!(
            after_phase2_fail_disk
                .unlock_with_keychain(Some("kc-main"), &mem_kc)
                .unwrap()
                .as_bytes(),
            mk.as_bytes()
        );
        assert_eq!(
            after_phase2_fail_disk
                .unlock_with_keychain(Some("kc-main.staged"), &mem_kc)
                .unwrap()
                .as_bytes(),
            mk.as_bytes()
        );
    }

    // Complete Phase 2 commit: staged slot is removed and primary slot holds the new secret.
    header
        .commit_keychain_slot_rotation(&vault_path, "kc-main", "kc-main.staged", &mem_kc, &mk)
        .unwrap();
    let phase2_disk = VaultHeader::load_from_file(&vault_path).unwrap();
    assert!(phase2_disk
        .unlock_with_keychain(Some("kc-main.staged"), &mem_kc)
        .is_err());
    assert!(mem_kc.load_key(&header.vault_id, "kc-main.staged").is_err());
    assert_eq!(
        phase2_disk
            .unlock_with_keychain(Some("kc-main"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );

    // 3. Simulate failure at each post-Step-2a sub-step in `commit_keychain_slot_rotation`:
    // 3a. Promotion `store_key` failure after Step 2a header save:
    //     Must return `Err` AND leave the vault unlockable via `kc-main` (which points to `kc-main.staged` in keychain).
    header
        .begin_keychain_slot_rotation("kc-main", "kc-main.staged", &mem_kc, &mk)
        .unwrap();
    header.save_to_file(&vault_path).unwrap();

    mem_kc.set_store_failure(Some("simulated keychain store_key promotion failure".to_string()));
    let promo_err = header.commit_keychain_slot_rotation(
        &vault_path,
        "kc-main",
        "kc-main.staged",
        &mem_kc,
        &mk,
    );
    assert!(promo_err.is_err(), "promotion store_key failure must return Err");
    mem_kc.set_store_failure(None);

    let disk_after_promo_err = VaultHeader::load_from_file(&vault_path).unwrap();
    assert_eq!(
        disk_after_promo_err
            .unlock_with_keychain(Some("kc-main"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes(),
        "vault must remain unlockable via kc-main (redirected to kc-main.staged) after store_key promotion failure"
    );

    // 3b. Final header `save_to_file` failure after `store_key` promotion:
    //     Use a custom KeychainProvider wrapper that makes `dir.path()` read-only (`0o500`) right as
    //     `store_key` promotes the staged secret during Step 2b (after Step 2a `save_to_file` has
    //     already succeeded).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        struct MakeDirReadOnlyOnStore<'a> {
            inner: &'a MemoryKeychain,
            dir: &'a std::path::Path,
        }
        impl KeychainProvider for MakeDirReadOnlyOnStore<'_> {
            fn store_key(&self, vault_id: &str, slot_id: &str, key: &[u8; 32]) -> anyhow::Result<()> {
                self.inner.store_key(vault_id, slot_id, key)?;
                std::fs::set_permissions(self.dir, std::fs::Permissions::from_mode(0o500))?;
                Ok(())
            }
            fn load_key(&self, vault_id: &str, slot_id: &str) -> anyhow::Result<[u8; 32]> {
                self.inner.load_key(vault_id, slot_id)
            }
            fn delete_key(&self, vault_id: &str, slot_id: &str) -> anyhow::Result<()> {
                self.inner.delete_key(vault_id, slot_id)
            }
        }

        header = VaultHeader::load_from_file(&vault_path).unwrap();
        header
            .enroll_keychain_slot_crash_safe(&vault_path, "kc-main", "memory", &mem_kc, &mk)
            .unwrap();
        let _ = mem_kc.delete_key(&header.vault_id, "kc-main.staged");

        header
            .begin_keychain_slot_rotation("kc-main", "kc-main.staged", &mem_kc, &mk)
            .unwrap();
        header.save_to_file(&vault_path).unwrap();

        let hook_kc = MakeDirReadOnlyOnStore {
            inner: &mem_kc,
            dir: dir.path(),
        };
        let final_save_err = header.commit_keychain_slot_rotation(
            &vault_path,
            "kc-main",
            "kc-main.staged",
            &hook_kc,
            &mk,
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            final_save_err.is_err(),
            "final save_to_file failure after store_key promotion must return Err"
        );

        // Staged entry must NOT have been deleted when final header save failed, and on-disk
        // header (from Step 2a) must remain unlockable:
        assert!(
            mem_kc.load_key(&header.vault_id, "kc-main.staged").is_ok(),
            "staged keychain entry must be retained when final save_to_file fails"
        );
        let disk_after_final_save_err = VaultHeader::load_from_file(&vault_path).unwrap();
        assert_eq!(
            disk_after_final_save_err
                .unlock_with_keychain(Some("kc-main"), &mem_kc)
                .unwrap()
                .as_bytes(),
            mk.as_bytes()
        );
    }

    // 3c. Staged-entry `delete_key` cleanup failure after final `save_to_file`:
    header = VaultHeader::load_from_file(&vault_path).unwrap();
    header
        .enroll_keychain_slot_crash_safe(&vault_path, "kc-main", "memory", &mem_kc, &mk)
        .unwrap();
    let _ = mem_kc.delete_key(&header.vault_id, "kc-main.staged");

    header
        .begin_keychain_slot_rotation("kc-main", "kc-main.staged", &mem_kc, &mk)
        .unwrap();
    header.save_to_file(&vault_path).unwrap();

    mem_kc.set_delete_failure(Some(
        "simulated keychain delete_key staged cleanup failure".to_string(),
    ));
    let cleanup_err = header.commit_keychain_slot_rotation(
        &vault_path,
        "kc-main",
        "kc-main.staged",
        &mem_kc,
        &mk,
    );
    assert!(
        cleanup_err.is_err(),
        "staged keychain entry cleanup failure must return Err"
    );
    mem_kc.set_delete_failure(None);

    // Even though `delete_key("kc-main.staged")` failed, `kc-main` is promoted on disk and in keychain:
    let disk_after_cleanup_err = VaultHeader::load_from_file(&vault_path).unwrap();
    assert_eq!(
        disk_after_cleanup_err
            .unlock_with_keychain(Some("kc-main"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );
    // Clean up the leftover staged entry manually
    mem_kc
        .delete_key(&header.vault_id, "kc-main.staged")
        .unwrap();

    // 4. Simulate header write failure during Phase 1 of full `rotate_keychain_slot_crash_safe`:
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_secret = mem_kc.load_key(&header.vault_id, "kc-main").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

        let rot_err =
            header.rotate_keychain_slot_crash_safe(&vault_path, "kc-main", &mem_kc, &mk);
        assert!(rot_err.is_err());

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(mem_kc.load_key(&header.vault_id, "kc-main.staged").is_err());
        assert_eq!(
            mem_kc.load_key(&header.vault_id, "kc-main").unwrap(),
            orig_secret
        );
        let recovered = VaultHeader::load_from_file(&vault_path).unwrap();
        assert_eq!(
            recovered
                .unlock_with_keychain(Some("kc-main"), &mem_kc)
                .unwrap()
                .as_bytes(),
            mk.as_bytes()
        );

        // 5. Simulate header write failure when re-enrolling an EXISTING slot via `enroll_keychain_slot_crash_safe`:
        //    Previously, re-enrollment overwrote the keychain entry for `kc-main` before saving the header and
        //    deleted `kc-main` on save failure, leaving the on-disk header broken. With staged replacement,
        //    the existing `kc-main` secret and on-disk header remain untouched on save failure!
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();

        let reenroll_err = header.enroll_keychain_slot_crash_safe(
            &vault_path,
            "kc-main",
            "memory",
            &mem_kc,
            &mk,
        );
        assert!(
            reenroll_err.is_err(),
            "existing-slot re-enrollment must fail when header save fails"
        );

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(
            mem_kc.load_key(&header.vault_id, "kc-main.staged").is_err(),
            "staged keychain entry must be cleaned up when existing-slot re-enrollment save fails"
        );
        assert_eq!(
            mem_kc.load_key(&header.vault_id, "kc-main").unwrap(),
            orig_secret,
            "existing kc-main keychain secret must be preserved when re-enrollment save fails"
        );
        let recovered_after_reenroll_fail = VaultHeader::load_from_file(&vault_path).unwrap();
        assert_eq!(
            recovered_after_reenroll_fail
                .unlock_with_keychain(Some("kc-main"), &mem_kc)
                .unwrap()
                .as_bytes(),
            mk.as_bytes(),
            "on-disk header must remain unlockable with existing kc-main after re-enrollment save failure"
        );
    }

    // 6. Staged slot identifier collision protection:
    //    Enroll an independent real slot named `"kc-main.staged"` (and `"pass-v1-slot.staged"`).
    //    - `begin_keychain_slot_rotation("kc-main", "kc-main.staged", ...)` must refuse to overwrite
    //      the existing `"kc-main.staged"` slot or keychain entry.
    //    - `rotate_keychain_slot_crash_safe`, `enroll_keychain_slot_crash_safe` (existing-slot re-enrollment),
    //      and `rotate_passphrase_slot_crash_safe` must allocate a collision-free temporary staged ID
    //      (`kc-main.staged.<uuid>`) and preserve the pre-existing `.staged` slot and secret untouched!
    header = VaultHeader::load_from_file(&vault_path).unwrap();
    header
        .enroll_keychain_slot_crash_safe(&vault_path, "kc-main.staged", "memory", &mem_kc, &mk)
        .unwrap();
    let preexisting_staged_kc_secret =
        mem_kc.load_key(&header.vault_id, "kc-main.staged").unwrap();

    // Direct `begin_keychain_slot_rotation` with colliding `staged_slot_id` must fail safely:
    assert!(
        header
            .begin_keychain_slot_rotation("kc-main", "kc-main.staged", &mem_kc, &mk)
            .is_err(),
        "begin_keychain_slot_rotation must reject a colliding staged_slot_id"
    );
    assert_eq!(
        mem_kc.load_key(&header.vault_id, "kc-main.staged").unwrap(),
        preexisting_staged_kc_secret,
        "colliding begin_keychain_slot_rotation must not overwrite existing keychain secret"
    );

    // High-level `rotate_keychain_slot_crash_safe` must allocate a non-colliding staged ID and preserve `kc-main.staged`:
    let main_secret_before = mem_kc.load_key(&header.vault_id, "kc-main").unwrap();
    header
        .rotate_keychain_slot_crash_safe(&vault_path, "kc-main", &mem_kc, &mk)
        .unwrap();
    let main_secret_after = mem_kc.load_key(&header.vault_id, "kc-main").unwrap();
    assert_ne!(main_secret_before, main_secret_after);
    assert_eq!(
        mem_kc.load_key(&header.vault_id, "kc-main.staged").unwrap(),
        preexisting_staged_kc_secret,
        "rotate_keychain_slot_crash_safe must preserve pre-existing kc-main.staged secret"
    );

    // Existing-slot re-enrollment via `enroll_keychain_slot_crash_safe` must also preserve `kc-main.staged`:
    header
        .enroll_keychain_slot_crash_safe(&vault_path, "kc-main", "memory", &mem_kc, &mk)
        .unwrap();
    assert_eq!(
        mem_kc.load_key(&header.vault_id, "kc-main.staged").unwrap(),
        preexisting_staged_kc_secret,
        "enroll_keychain_slot_crash_safe on existing slot must preserve pre-existing kc-main.staged secret"
    );

    let reloaded_both = VaultHeader::load_from_file(&vault_path).unwrap();
    assert_eq!(
        reloaded_both
            .unlock_with_keychain(Some("kc-main"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );
    assert_eq!(
        reloaded_both
            .unlock_with_keychain(Some("kc-main.staged"), &mem_kc)
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );

    // Passphrase rotation when `"passphrase-default.staged"` already exists as an independent passphrase slot:
    header
        .add_passphrase_slot(
            "passphrase-default.staged",
            "independent-staged-passphrase",
            &mk,
        )
        .unwrap();
    header.save_to_file(&vault_path).unwrap();

    header
        .rotate_passphrase_slot_crash_safe(
            &vault_path,
            "passphrase-default",
            "pass-v1",
            "pass-v2",
        )
        .unwrap();
    let reloaded_pass = VaultHeader::load_from_file(&vault_path).unwrap();
    assert_eq!(
        reloaded_pass
            .unlock_slot_with_passphrase("passphrase-default", "pass-v2")
            .unwrap()
            .as_bytes(),
        mk.as_bytes()
    );
    assert_eq!(
        reloaded_pass
            .unlock_slot_with_passphrase(
                "passphrase-default.staged",
                "independent-staged-passphrase"
            )
            .unwrap()
            .as_bytes(),
        mk.as_bytes(),
        "rotate_passphrase_slot_crash_safe must preserve pre-existing passphrase-default.staged slot"
    );
}

#[test]
fn test_vault_header_created_at_uses_actual_utc_timestamp() {
    let before = chrono::Utc::now() - chrono::Duration::seconds(2);
    let (mut header, _) = VaultHeader::create_with_passphrase("timestamp-test").unwrap();
    let after = chrono::Utc::now() + chrono::Duration::seconds(2);

    let parsed = chrono::DateTime::parse_from_rfc3339(&header.created_at)
        .expect("created_at must be valid RFC 3339")
        .with_timezone(&chrono::Utc);
    assert!(
        parsed >= before && parsed <= after,
        "created_at ({parsed}) was not close to current UTC clock ({before} .. {after})"
    );

    header.created_at = "not-a-timestamp".to_string();
    assert!(header.validate().is_err());
}

// ============================================================================
// 3. Chunk Format Boundaries & Range Read Matrix
// ============================================================================

#[test]
fn test_chunk_format_boundaries_and_range_reads() {
    let mk = MasterKey::generate();
    let boundary_sizes: &[usize] = &[
        0,                            // empty
        1,                            // 1 byte
        CHUNK_PLAINTEXT_SIZE - 1,     // 64 KiB - 1 (65,535)
        CHUNK_PLAINTEXT_SIZE,         // exact 64 KiB (65,536)
        CHUNK_PLAINTEXT_SIZE + 1,     // 64 KiB + 1 (65,537)
        2 * CHUNK_PLAINTEXT_SIZE - 1, // 128 KiB - 1 (131,071)
        2 * CHUNK_PLAINTEXT_SIZE,     // exact 128 KiB (131,072)
        2 * CHUNK_PLAINTEXT_SIZE + 1, // 128 KiB + 1 (131,073)
        300_000,                      // multi-chunk (~4.58 chunks)
    ];

    for &size in boundary_sizes {
        let file_id = generate_file_id();
        let plaintext = deterministic_bytes(size);
        let expected_hash = blake3::hash(&plaintext).to_hex().to_string();

        let mut encrypted = Vec::new();
        let (enc_len, plain_len, hash_hex) =
            encrypt_file_stream(&mk, &file_id, Cursor::new(&plaintext), &mut encrypted).unwrap();

        assert_eq!(plain_len, size as u64, "plain_len mismatch for size={size}");
        assert_eq!(
            Some(enc_len),
            encrypted_stream_size(size as u64),
            "encrypted_stream_size mismatch for size={size}"
        );
        assert_eq!(
            enc_len,
            checked_encrypted_stream_size(size as u64).unwrap(),
            "checked_encrypted_stream_size mismatch for size={size}"
        );
        assert_eq!(enc_len, encrypted.len() as u64);
        assert_eq!(hash_hex, expected_hash);

        let base_offset = 1024u64;
        let mut archive = vec![0xA5u8; base_offset as usize];
        archive.extend_from_slice(&encrypted);
        let mut cursor = Cursor::new(archive);

        let full = decrypt_range_at(
            &mk,
            &file_id,
            &mut cursor,
            base_offset,
            enc_len,
            plain_len,
            0,
            size.max(1),
        )
        .unwrap();
        assert_eq!(full, plaintext, "full read mismatch for size={size}");

        for &zero_off in &[0u64, (size / 2) as u64, size as u64] {
            let empty_slice = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                zero_off,
                0,
            )
            .unwrap();
            assert!(empty_slice.is_empty());
        }

        for &oob_off in &[
            size as u64,
            (size as u64) + 1,
            (size as u64) + 100_000,
            u64::MAX,
        ] {
            let eof_slice = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                oob_off,
                64,
            )
            .unwrap();
            assert!(
                eof_slice.is_empty(),
                "expected empty at offset {oob_off} for size={size}"
            );
        }

        if size > 0 {
            let first = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                0,
                1,
            )
            .unwrap();
            assert_eq!(first, &plaintext[0..1]);

            let last = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                (size - 1) as u64,
                1,
            )
            .unwrap();
            assert_eq!(last, &plaintext[size - 1..size]);

            let tail_start = size.saturating_sub(17);
            let clamped = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                tail_start as u64,
                500,
            )
            .unwrap();
            assert_eq!(clamped, &plaintext[tail_start..]);
        }

        if size > CHUNK_PLAINTEXT_SIZE {
            let straddle = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                (CHUNK_PLAINTEXT_SIZE - 1) as u64,
                2,
            )
            .unwrap();
            assert_eq!(
                straddle,
                &plaintext[CHUNK_PLAINTEXT_SIZE - 1..CHUNK_PLAINTEXT_SIZE + 1]
            );

            let win_start = CHUNK_PLAINTEXT_SIZE - 64;
            let win_len = (size - win_start).min(256);
            let win = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                win_start as u64,
                win_len,
            )
            .unwrap();
            assert_eq!(win, &plaintext[win_start..win_start + win_len]);
        }

        if size > 2 * CHUNK_PLAINTEXT_SIZE {
            let span_start = CHUNK_PLAINTEXT_SIZE - 1;
            let span_len = CHUNK_PLAINTEXT_SIZE + 2;
            let span = decrypt_range_at(
                &mk,
                &file_id,
                &mut cursor,
                base_offset,
                enc_len,
                plain_len,
                span_start as u64,
                span_len,
            )
            .unwrap();
            assert_eq!(span, &plaintext[span_start..span_start + span_len]);
        }
    }
}

#[test]
fn test_encrypted_stream_size_checked_overflow_and_range_validation() {
    let mk = MasterKey::generate();
    let file_id = generate_file_id();
    let mut cursor = Cursor::new(vec![0u8; CHUNK_FRAME_SIZE]);

    // Compute exact largest `plaintext_size` whose encrypted stream size fits in `u64`:
    let max_full_chunks = u64::MAX / (CHUNK_FRAME_SIZE as u64);
    let leftover_enc = u64::MAX % (CHUNK_FRAME_SIZE as u64);
    let max_rem_plain = if leftover_enc > (NONCE_SIZE + TAG_SIZE) as u64 {
        leftover_enc - (NONCE_SIZE + TAG_SIZE) as u64
    } else {
        0
    };
    let max_representable_plain =
        max_full_chunks * (CHUNK_PLAINTEXT_SIZE as u64) + max_rem_plain;

    // 1. Largest representable plaintext size succeeds without overflow
    let max_enc = checked_encrypted_stream_size(max_representable_plain)
        .expect("largest representable plaintext size must not overflow u64");
    assert_eq!(
        encrypted_stream_size(max_representable_plain),
        Some(max_enc)
    );

    // 2. `max_representable_plain + 1` and values near `u64::MAX` return `Err` / `None`
    //    without panicking in debug builds or wrapping in release builds.
    for &overflow_plain in &[
        max_representable_plain + 1,
        max_representable_plain + (CHUNK_PLAINTEXT_SIZE as u64),
        u64::MAX - (CHUNK_PLAINTEXT_SIZE as u64),
        u64::MAX - 1,
        u64::MAX,
    ] {
        assert!(
            checked_encrypted_stream_size(overflow_plain).is_err(),
            "checked_encrypted_stream_size({overflow_plain}) must return Err on u64 overflow"
        );
        assert_eq!(
            encrypted_stream_size(overflow_plain),
            None,
            "encrypted_stream_size({overflow_plain}) must return None on u64 overflow"
        );

        let range_err = decrypt_range_at(
            &mk,
            &file_id,
            &mut cursor,
            0,
            CHUNK_FRAME_SIZE as u64,
            overflow_plain,
            0,
            64,
        )
        .unwrap_err();
        assert!(
            format!("{range_err:#}").contains("overflow"),
            "decrypt_range_at with overflowing plaintext_size={overflow_plain} must report overflow, got: {range_err:#}"
        );
    }
}

// ============================================================================
// 4. Authenticated Corruption & Anti-Tamper Tests
// ============================================================================

#[test]
fn test_authenticated_corruption_bitflips_truncate_append_reorder_duplicate_fileid() {
    let mk = MasterKey::generate();
    let file_id = generate_file_id();

    let plain_len = 3 * CHUNK_PLAINTEXT_SIZE;
    let plaintext = deterministic_bytes(plain_len);
    let mut encrypted = Vec::new();
    let (enc_len, recorded_plain_len, _) =
        encrypt_file_stream(&mk, &file_id, Cursor::new(&plaintext), &mut encrypted).unwrap();

    for &flip_pos in &[0usize, NONCE_SIZE + 10, CHUNK_FRAME_SIZE - 1] {
        let mut corrupted = encrypted.clone();
        corrupted[flip_pos] ^= 0x01;
        let mut cursor = Cursor::new(corrupted);
        assert!(decrypt_range_at(
            &mk,
            &file_id,
            &mut cursor,
            0,
            enc_len,
            recorded_plain_len,
            0,
            64,
        )
        .is_err());
    }

    let mut chunk1_corrupt = encrypted.clone();
    chunk1_corrupt[CHUNK_FRAME_SIZE + NONCE_SIZE + 5] ^= 0x04;
    let mut cursor = Cursor::new(chunk1_corrupt);
    let cross_res = decrypt_range_at(
        &mk,
        &file_id,
        &mut cursor,
        0,
        enc_len,
        recorded_plain_len,
        (CHUNK_PLAINTEXT_SIZE - 32) as u64,
        64,
    );
    assert!(cross_res.is_err());

    let wrong_file_id = generate_file_id();
    let wrong_mk = MasterKey::generate();
    let mut valid_cursor = Cursor::new(encrypted.clone());
    assert!(decrypt_range_at(
        &mk,
        &wrong_file_id,
        &mut valid_cursor,
        0,
        enc_len,
        recorded_plain_len,
        0,
        64,
    )
    .is_err());
    assert!(decrypt_range_at(
        &wrong_mk,
        &file_id,
        &mut valid_cursor,
        0,
        enc_len,
        recorded_plain_len,
        0,
        64,
    )
    .is_err());

    let mut reordered = encrypted.clone();
    let (c0, rest) = reordered.split_at_mut(CHUNK_FRAME_SIZE);
    let c1 = &mut rest[..CHUNK_FRAME_SIZE];
    c0.swap_with_slice(c1);
    let mut reordered_cursor = Cursor::new(reordered);
    assert!(decrypt_range_at(
        &mk,
        &file_id,
        &mut reordered_cursor,
        0,
        enc_len,
        recorded_plain_len,
        0,
        64,
    )
    .is_err());
    assert!(decrypt_range_at(
        &mk,
        &file_id,
        &mut reordered_cursor,
        0,
        enc_len,
        recorded_plain_len,
        CHUNK_PLAINTEXT_SIZE as u64,
        64,
    )
    .is_err());

    let mut duplicated_in_place = encrypted.clone();
    let c0_copy = duplicated_in_place[..CHUNK_FRAME_SIZE].to_vec();
    duplicated_in_place[CHUNK_FRAME_SIZE..2 * CHUNK_FRAME_SIZE].copy_from_slice(&c0_copy);
    let mut dup_cursor = Cursor::new(duplicated_in_place);
    assert!(decrypt_range_at(
        &mk,
        &file_id,
        &mut dup_cursor,
        0,
        enc_len,
        recorded_plain_len,
        (CHUNK_PLAINTEXT_SIZE - 16) as u64,
        32,
    )
    .is_err());
    assert!(decrypt_single_chunk_at(&mk, &file_id, &mut dup_cursor, 0, enc_len, 1).is_err());

    let mut truncated_buf = encrypted.clone();
    truncated_buf.pop();
    let truncated_len = truncated_buf.len() as u64;
    let mut trunc_cursor = Cursor::new(truncated_buf);
    assert!(decrypt_range_at(
        &mk,
        &file_id,
        &mut trunc_cursor,
        0,
        truncated_len,
        recorded_plain_len,
        0,
        64,
    )
    .is_err());
    assert!(decrypt_range_at(
        &mk,
        &file_id,
        &mut trunc_cursor,
        0,
        enc_len,
        recorded_plain_len,
        0,
        64,
    )
    .is_err());
    assert!(decrypt_single_chunk_at(&mk, &file_id, &mut trunc_cursor, 0, enc_len, 0).is_err());

    let mut appended = encrypted.clone();
    appended.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let appended_len = appended.len() as u64;
    let mut appended_cursor = Cursor::new(appended);
    assert!(decrypt_range_at(
        &mk,
        &file_id,
        &mut appended_cursor,
        0,
        appended_len,
        recorded_plain_len,
        0,
        64,
    )
    .is_err());
    assert!(
        decrypt_single_chunk_at(&mk, &file_id, &mut appended_cursor, 0, appended_len, 0).is_err()
    );

    let mut empty_corrupt = Cursor::new(vec![0u8; 45]);
    assert!(decrypt_range_at(&mk, &file_id, &mut empty_corrupt, 0, 45, 0, 0, 0).is_err());

    let subkey = mk.index_key("layer-meta");
    let aad = b"tarfs.meta.v1";
    let blob = encrypt_metadata_blob(&subkey, aad, b"important-metadata").unwrap();
    assert!(decrypt_metadata_blob(&subkey, aad, &blob[..NONCE_SIZE + TAG_SIZE - 1]).is_err());
    let mut flipped_blob = blob.clone();
    flipped_blob[NONCE_SIZE] ^= 0x01;
    assert!(decrypt_metadata_blob(&subkey, aad, &flipped_blob).is_err());
    assert!(decrypt_metadata_blob(&subkey, b"wrong-aad", &blob).is_err());
    assert!(decrypt_metadata_blob(&mk.index_key("other"), aad, &blob).is_err());
}

// ============================================================================
// 5. Keychain Provider Error Paths & Platform-Gated Native Integration Tests
// ============================================================================

#[test]
fn test_keychain_provider_missing_denied_malformed_and_command_failures() {
    let vault_id = "vault-test-001";
    let slot_id = "slot-test-001";
    let valid_key = [0x42u8; 32];

    let mem_kc = MemoryKeychain::new();

    // 1. Missing item on load & delete
    let err_missing = mem_kc.load_key(vault_id, slot_id).unwrap_err();
    assert!(matches!(
        err_missing.downcast_ref::<KeychainError>(),
        Some(KeychainError::ItemNotFound { .. })
    ));
    let err_del_missing = mem_kc.delete_key(vault_id, slot_id).unwrap_err();
    assert!(matches!(
        err_del_missing.downcast_ref::<KeychainError>(),
        Some(KeychainError::ItemNotFound { .. })
    ));

    // 2. Denied access on store, load, delete
    mem_kc.store_key(vault_id, slot_id, &valid_key).unwrap();
    mem_kc.set_access_denied(true);
    assert!(matches!(
        mem_kc
            .store_key(vault_id, slot_id, &valid_key)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::AccessDenied { .. })
    ));
    assert!(matches!(
        mem_kc
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::AccessDenied { .. })
    ));
    assert!(matches!(
        mem_kc
            .delete_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::AccessDenied { .. })
    ));
    mem_kc.set_access_denied(false);

    // 3. Command failure simulation
    mem_kc.set_command_failure(Some("helper process exited with code 1".to_string()));
    assert!(matches!(
        mem_kc
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::CommandFailed { .. })
    ));
    mem_kc.set_command_failure(None);

    // 4. Malformed outputs (empty, non-hex, too short, too long)
    for bad_secret in &[
        "",
        "   ",
        "not-valid-hex-at-all!!!",
        &"aa".repeat(16),
        &"bb".repeat(64),
    ] {
        mem_kc.inject_raw_entry(vault_id, slot_id, bad_secret);
        let err = mem_kc.load_key(vault_id, slot_id).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<KeychainError>(),
                Some(KeychainError::MalformedSecret { .. })
            ),
            "expected MalformedSecret for input {bad_secret:?}, got {err:#}"
        );
    }

    // --- B. FileKeyring ---
    let dir = tempfile::tempdir().unwrap();
    let keyring_path = dir.path().join("keyring.json");
    let file_kc = SystemKeychain::new(KeychainBackendKind::FileKeyring {
        path: keyring_path.clone(),
    });

    assert!(matches!(
        file_kc
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::ItemNotFound { .. })
    ));

    std::fs::write(&keyring_path, "{corrupt-json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keyring_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        file_kc
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::MalformedSecret { .. })
    ));
    assert!(matches!(
        file_kc
            .store_key(vault_id, slot_id, &valid_key)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::MalformedSecret { .. })
    ));
    assert!(matches!(
        file_kc
            .delete_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::MalformedSecret { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&keyring_path, "{}").unwrap();
        std::fs::set_permissions(&keyring_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let perm_err = file_kc.load_key(vault_id, slot_id).unwrap_err();
        std::fs::set_permissions(&keyring_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            perm_err.downcast_ref::<KeychainError>(),
            Some(KeychainError::AccessDenied { .. })
        ));
    }

    // --- C. CustomCommand Backend ---
    let valid_hex = hex::encode(valid_key);
    let ok_cmd = SystemKeychain::new(KeychainBackendKind::CustomCommand {
        load_cmd: format!("printf '{valid_hex}\\n'"),
    });
    assert_eq!(ok_cmd.load_key(vault_id, slot_id).unwrap(), valid_key);

    assert!(matches!(
        ok_cmd
            .store_key(vault_id, slot_id, &valid_key)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::UnsupportedOperation { .. })
    ));
    assert!(matches!(
        ok_cmd
            .delete_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::UnsupportedOperation { .. })
    ));

    let fail_cmd = SystemKeychain::new(KeychainBackendKind::CustomCommand {
        load_cmd: "echo 'fatal helper error' >&2; exit 1".to_string(),
    });
    assert!(matches!(
        fail_cmd
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::CommandFailed { .. })
    ));

    let denied_cmd = SystemKeychain::new(KeychainBackendKind::CustomCommand {
        load_cmd: "echo 'User interaction is not allowed / permission denied' >&2; exit 36"
            .to_string(),
    });
    assert!(matches!(
        denied_cmd
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::AccessDenied { .. })
    ));

    let not_found_cmd = SystemKeychain::new(KeychainBackendKind::CustomCommand {
        load_cmd: "echo 'The specified item could not be found in the keychain' >&2; exit 44"
            .to_string(),
    });
    assert!(matches!(
        not_found_cmd
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::ItemNotFound { .. })
    ));

    let malformed_cmd = SystemKeychain::new(KeychainBackendKind::CustomCommand {
        load_cmd: "printf 'corrupt-key-output'".to_string(),
    });
    assert!(matches!(
        malformed_cmd
            .load_key(vault_id, slot_id)
            .unwrap_err()
            .downcast_ref::<KeychainError>(),
        Some(KeychainError::MalformedSecret { .. })
    ));
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "Platform-gated native macOS Keychain / Apple Passwords integration test; run with `cargo test -- --ignored` in an unlocked user GUI/Keychain session"]
fn test_native_macos_apple_passwords_keychain_roundtrip() {
    let kc = SystemKeychain::new(KeychainBackendKind::ApplePasswords {
        synchronizable: false,
    });
    let vault_id = format!("native-test-{}", uuid::Uuid::new_v4());
    let slot_id = "macos-login-slot";
    let secret = [0x7Au8; 32];

    kc.store_key(&vault_id, slot_id, &secret).unwrap();
    let loaded = kc.load_key(&vault_id, slot_id).unwrap();
    assert_eq!(loaded, secret);
    kc.delete_key(&vault_id, slot_id).unwrap();
    assert!(kc.load_key(&vault_id, slot_id).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Platform-gated native Linux Secret Service integration test; requires D-Bus session and `secret-tool`"]
fn test_native_linux_secret_service_roundtrip() {
    let kc = SystemKeychain::new(KeychainBackendKind::LinuxSecretService);
    let vault_id = format!("native-test-{}", uuid::Uuid::new_v4());
    let slot_id = "secret-service-slot";
    let secret = [0x5Cu8; 32];

    kc.store_key(&vault_id, slot_id, &secret).unwrap();
    let loaded = kc.load_key(&vault_id, slot_id).unwrap();
    assert_eq!(loaded, secret);
    kc.delete_key(&vault_id, slot_id).unwrap();
    assert!(kc.load_key(&vault_id, slot_id).is_err());
}

#[test]
#[ignore = "External 1Password CLI (`op`) integration test; requires authenticated `op` session"]
fn test_native_onepassword_cli_roundtrip() {
    let kc = SystemKeychain::new(KeychainBackendKind::OnePassword {
        vault: "Private".to_string(),
    });
    let vault_id = format!("native-test-{}", uuid::Uuid::new_v4());
    let slot_id = "op-slot";
    let secret = [0x33u8; 32];

    kc.store_key(&vault_id, slot_id, &secret).unwrap();
    let loaded = kc.load_key(&vault_id, slot_id).unwrap();
    assert_eq!(loaded, secret);
    kc.delete_key(&vault_id, slot_id).unwrap();
}

#[test]
fn test_lock_or_recover_survives_poisoned_mutex_and_clears_poison() {
    use crate::sync::MutexExt;
    let m = std::sync::Arc::new(std::sync::Mutex::new(7u32));
    let m2 = m.clone();
    let _ = std::thread::spawn(move || {
        let _g = m2.lock().unwrap();
        panic!("poison the mutex");
    })
    .join();
    assert!(m.is_poisoned());
    assert_eq!(*m.lock_or_recover(), 7);
    assert!(!m.is_poisoned(), "recovery must clear the poison flag");
}

#[test]
fn test_lock_checked_reports_poison_and_stays_unhealthy() {
    use crate::sync::{MutexExt, RwLockExt};
    let m = std::sync::Arc::new(std::sync::Mutex::new(1u32));
    let m2 = m.clone();
    let _ = std::thread::spawn(move || {
        let _g = m2.lock().unwrap();
        panic!("poison the mutex");
    })
    .join();
    let err = m.lock_checked().unwrap_err();
    assert!(err.to_string().contains("lock poisoned"));
    assert!(m.lock_checked().is_err(), "checked locks stay poisoned");

    let rw = std::sync::Arc::new(std::sync::RwLock::new(1u32));
    let rw2 = rw.clone();
    let _ = std::thread::spawn(move || {
        let _g = rw2.write().unwrap();
        panic!("poison the rwlock");
    })
    .join();
    assert!(rw.read_checked().is_err());
    assert_eq!(*rw.read_or_recover(), 1);
    assert!(rw.write_checked().is_ok());
}
