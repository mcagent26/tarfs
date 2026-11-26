//! Cryptographic tamper & bit-flip rejection across vault header, index sidecar, and tar chunks (`chaos_tamper`).

use std::fs;
use tarfs_vfs::VaultManager;

fn flip_bit_at(path: &std::path::Path, offset: usize) {
    let mut data = fs::read(path).unwrap();
    assert!(
        offset < data.len(),
        "offset {offset} out of bounds for {} (len={})",
        path.display(),
        data.len()
    );
    data[offset] ^= 0x01;
    fs::write(path, data).unwrap();
}

#[test]
fn test_chaos_tamper_bitflip_and_truncation_rejected_without_plaintext_leak() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let passphrase = "e2e-tamper-secret";

    // 1. Create a vault with two separate snapshots/layers: layer1 (intact) and layer2 (target for tamper).
    let (layer1_id, layer2_id) = {
        let mgr =
            VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), passphrase, None)
                .unwrap();
        let view = mgr.open_view("main").unwrap();
        view.write_full_file("alpha.txt", b"alpha-secret-plaintext-1\n")
            .unwrap();
        let s1 = view.snapshot("layer 1", false).unwrap();

        view.write_full_file("beta.txt", b"beta-secret-plaintext-2\n")
            .unwrap();
        let s2 = view.snapshot("layer 2", false).unwrap();
        (s1.layer_id, s2.layer_id)
    };

    // 2. Tamper with encrypted tar chunk frame in layer2 (`layers/<layer2>.tar`) -> AEAD must reject.
    //    Locate the `blobs/` entry inside the tar archive so we flip a bit inside the encrypted blob payload
    //    rather than trailing tar zero-padding.
    let layer2_tar = vault_dir.join("layers").join(format!("{layer2_id}.tar"));
    let orig_layer2_tar = fs::read(&layer2_tar).unwrap();
    let blobs_pos = orig_layer2_tar
        .windows(6)
        .position(|w| w == b"blobs/")
        .expect("expected blobs/ tar entry");
    // Tar header is 512 bytes; blob payload starts right after the 512-byte ustar header.
    let blob_payload_offset = (blobs_pos / 512) * 512 + 512 + 16;
    flip_bit_at(&layer2_tar, blob_payload_offset);

    {
        let mgr =
            VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), passphrase)
                .unwrap();
        let view = mgr.open_view("main").unwrap();
        // Reading tampered beta.txt must fail authentication and never return plaintext.
        let read_beta = view.read("beta.txt", 0, 64);
        assert!(
            read_beta.is_err(),
            "tampered tar chunk must fail AEAD authentication"
        );
        // Unrelated intact layer1 file alpha.txt remains readable (fault isolation).
        assert_eq!(
            view.read("alpha.txt", 0, 64).unwrap(),
            b"alpha-secret-plaintext-1\n"
        );
    }

    // Restore layer2.tar and tamper with layer2.idx.enc + truncate layer2.tar -> must not serve corrupt data.
    fs::write(&layer2_tar, &orig_layer2_tar).unwrap();
    let layer2_idx = vault_dir.join("layers").join(format!("{layer2_id}.idx.enc"));
    let idx_len = fs::metadata(&layer2_idx).unwrap().len() as usize;
    flip_bit_at(&layer2_idx, idx_len.saturating_sub(8));
    fs::write(&layer2_tar, &orig_layer2_tar[..orig_layer2_tar.len() / 2]).unwrap();
    {
        let mgr =
            VaultManager::open_with_passphrase(vault_dir.clone(), cache_dir.clone(), passphrase)
                .unwrap();
        let open_res = mgr.open_view("main");
        if let Ok(view) = open_res {
            assert!(
                view.read("beta.txt", 0, 64).is_err(),
                "corrupt index + truncated tar must never serve beta.txt"
            );
        }
    }

    // 3. Tamper with vault header (`tarfs.vault`) -> unlock on a fresh cache must fail closed.
    let header_path = vault_dir.join("tarfs.vault");
    let header_len = fs::metadata(&header_path).unwrap().len() as usize;
    flip_bit_at(&header_path, header_len / 2);
    let fresh_cache = tmp.path().join("fresh_cache");
    let header_err = VaultManager::open_with_passphrase(vault_dir, fresh_cache, passphrase);
    assert!(
        header_err.is_err(),
        "tampered tarfs.vault header must fail authentication"
    );
    let _ = layer1_id;
}
