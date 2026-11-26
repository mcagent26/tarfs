//! Editor atomic save, swap file, and temp-file rename E2E test.

use crate::common::assertions::assert_file_bytes;
use crate::common::harness::EphemeralVaultHarness;
use std::fs;
use std::io::Write;

#[test]
fn test_e2e_editor_atomic_save_and_swap_cleanup() {
    let mut harness = EphemeralVaultHarness::new("e2e-editor-secret").unwrap();
    let notes_path = harness.mount_dir().join("notes.txt");
    let tmp_path = harness.mount_dir().join("notes.txt.tmp");
    let swp_path = harness.mount_dir().join(".notes.txt.swp");
    let scratch_path = harness.mount_dir().join("scratch.tmp");

    // 1. Seed initial lower-layer file in snapshot 1.
    fs::write(&notes_path, b"initial-version\n").unwrap();
    harness.sync_and_snapshot("seed notes.txt").unwrap();

    // 2. Simulate 10 editor save cycles (swap file + temp write + fsync + atomic rename + swap remove).
    for rev in 0..10 {
        fs::write(&swp_path, format!("vim-swap-rev-{rev}").as_bytes()).unwrap();

        {
            let mut f = fs::File::create(&tmp_path).unwrap();
            writeln!(f, "version-{rev}").unwrap();
            f.sync_all().unwrap();
        }

        fs::rename(&tmp_path, &notes_path).unwrap();
        fs::remove_file(&swp_path).unwrap();
    }

    // Create and immediately unlink a transient file before snapshot.
    fs::write(&scratch_path, b"transient").unwrap();
    fs::remove_file(&scratch_path).unwrap();

    // 3. Snapshot and remount fresh; verify final state and zero stale temp/swap files.
    harness.sync_and_snapshot("after editor saves").unwrap();
    harness.remount_fresh().unwrap();

    let remounted_dir = harness.mount_dir();
    assert_file_bytes(&remounted_dir.join("notes.txt"), b"version-9\n");
    assert!(!remounted_dir.join("notes.txt.tmp").exists());
    assert!(!remounted_dir.join(".notes.txt.swp").exists());
    assert!(!remounted_dir.join("scratch.tmp").exists());
}
