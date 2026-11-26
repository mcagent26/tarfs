//! Boundary-crossing file truncation and sparse zero-extension E2E tests (`posix_truncate`).

use crate::common::harness::EphemeralVaultHarness;
use std::fs::File;
use std::io::Read;

const CHUNK: usize = 64 * 1024;

fn deterministic_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

fn assert_disk_file_matches_pattern_and_zeros(
    path: &std::path::Path,
    expected_prefix: &[u8],
    expected_total_len: usize,
) {
    let meta = std::fs::metadata(path).unwrap();
    assert_eq!(
        meta.len() as usize,
        expected_total_len,
        "unexpected file size at {}",
        path.display()
    );

    let mut file = File::open(path).unwrap();
    let mut buf = vec![0u8; CHUNK];
    let mut offset = 0usize;
    while offset < expected_total_len {
        let to_read = (expected_total_len - offset).min(CHUNK);
        file.read_exact(&mut buf[..to_read]).unwrap();
        for (i, &b) in buf[..to_read].iter().enumerate() {
            let pos = offset + i;
            let expected = if pos < expected_prefix.len() {
                expected_prefix[pos]
            } else {
                0
            };
            assert_eq!(
                b, expected,
                "byte mismatch at offset {pos} in {}",
                path.display()
            );
        }
        offset += to_read;
    }
}

#[test]
fn test_posix_truncate_across_chunk_boundaries_and_remount() {
    let mut harness = EphemeralVaultHarness::new("e2e-posix-trunc").unwrap();

    let cases: &[(&str, usize, usize, u8)] = &[
        ("trunc_10m_to_64k_plus_1.bin", 10 * 1024 * 1024, CHUNK + 1, 0x11),
        ("trunc_500k_to_64k.bin", 500 * 1024, CHUNK, 0x22),
        ("trunc_64k_plus_1_to_minus_1.bin", CHUNK + 1, CHUNK - 1, 0x33),
        ("trunc_64k_to_1.bin", CHUNK, 1, 0x44),
        ("trunc_64k_minus_1_to_0.bin", CHUNK - 1, 0, 0x55),
    ];

    // 1. Seed all files and commit snapshot 1.
    for &(name, initial_len, _, seed) in cases {
        let data = deterministic_pattern(initial_len, seed);
        harness.view().write_full_file(name, &data).unwrap();
    }
    harness.view().snapshot("seed boundary files", false).unwrap();

    // 2. Truncate across chunk boundaries, within chunk, and to zero.
    for &(name, _, target_len, seed) in cases {
        harness.view().truncate(name, target_len as u64).unwrap();
        let attr = harness.view().getattr(name).unwrap();
        assert_eq!(attr.size as usize, target_len);

        let expected = deterministic_pattern(target_len, seed);
        let actual = harness.view().read(name, 0, target_len).unwrap();
        assert_eq!(actual, expected, "immediate VFS read mismatch for {name}");
    }

    // 3. Commit snapshot 2, project, remount fresh, and verify every byte on disk.
    harness.view().snapshot("after boundary truncates", false).unwrap();
    harness.mount().project_vfs_to_mount_dir().unwrap();
    harness.remount_fresh().unwrap();

    for &(name, _, target_len, seed) in cases {
        let expected = deterministic_pattern(target_len, seed);
        let disk_path = harness.mount_dir().join(name);
        assert_disk_file_matches_pattern_and_zeros(&disk_path, &expected, target_len);
    }
}

#[test]
fn test_posix_truncate_sparse_zero_extension_up_to_10mib() {
    let mut harness = EphemeralVaultHarness::new("e2e-posix-sparse").unwrap();

    let zero_seed = vec![];
    let one_seed = vec![0xABu8];
    let boundary_seed = deterministic_pattern(CHUNK - 1, 0x77);

    harness.view().write_full_file("ext_zero.bin", &zero_seed).unwrap();
    harness.view().write_full_file("ext_one.bin", &one_seed).unwrap();
    harness.view().write_full_file("ext_10m.bin", &boundary_seed).unwrap();
    harness.view().snapshot("seed sparse extension bases", false).unwrap();

    harness.view().truncate("ext_zero.bin", (CHUNK + 1) as u64).unwrap();
    harness.view().truncate("ext_one.bin", (500 * 1024) as u64).unwrap();
    harness
        .view()
        .truncate("ext_10m.bin", (10 * 1024 * 1024) as u64)
        .unwrap();

    harness.view().snapshot("after sparse extensions", false).unwrap();
    harness.mount().project_vfs_to_mount_dir().unwrap();
    harness.remount_fresh().unwrap();

    assert_disk_file_matches_pattern_and_zeros(
        &harness.mount_dir().join("ext_zero.bin"),
        &zero_seed,
        CHUNK + 1,
    );
    assert_disk_file_matches_pattern_and_zeros(
        &harness.mount_dir().join("ext_one.bin"),
        &one_seed,
        500 * 1024,
    );
    assert_disk_file_matches_pattern_and_zeros(
        &harness.mount_dir().join("ext_10m.bin"),
        &boundary_seed,
        10 * 1024 * 1024,
    );
}

#[test]
fn test_posix_mounted_file_set_len_shrink_and_sparse_extend_across_64k() {
    let mut harness = EphemeralVaultHarness::new("e2e-posix-mounted-trunc").unwrap();

    let shrink_seed = deterministic_pattern(128 * 1024, 0x61);
    let extend_seed = deterministic_pattern(100, 0x82);

    std::fs::write(harness.mount_dir().join("mounted_shrink.bin"), &shrink_seed).unwrap();
    std::fs::write(harness.mount_dir().join("mounted_extend.bin"), &extend_seed).unwrap();
    harness.sync_and_snapshot("seed mounted files").unwrap();

    {
        let f_shrink = std::fs::OpenOptions::new()
            .write(true)
            .open(harness.mount_dir().join("mounted_shrink.bin"))
            .unwrap();
        f_shrink.set_len((CHUNK - 1) as u64).unwrap();
        f_shrink.sync_all().unwrap();

        let f_extend = std::fs::OpenOptions::new()
            .write(true)
            .open(harness.mount_dir().join("mounted_extend.bin"))
            .unwrap();
        f_extend.set_len((CHUNK + 128) as u64).unwrap();
        f_extend.sync_all().unwrap();
    }

    harness.sync_and_snapshot("after mounted set_len").unwrap();
    harness.remount_fresh().unwrap();

    assert_disk_file_matches_pattern_and_zeros(
        &harness.mount_dir().join("mounted_shrink.bin"),
        &shrink_seed[..CHUNK - 1],
        CHUNK - 1,
    );
    assert_disk_file_matches_pattern_and_zeros(
        &harness.mount_dir().join("mounted_extend.bin"),
        &extend_seed,
        CHUNK + 128,
    );
}
