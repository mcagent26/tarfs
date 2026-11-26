//! Metadata-only chmod/chown isolation, xattr round-trips, and `.tarfs/*` control protection E2E tests.

use crate::common::harness::EphemeralVaultHarness;
use std::fs;
use tarfs_vfs::DirtyEntry;

#[test]
fn test_posix_chmod_chown_metadata_isolation_without_copy_up() {
    let mut harness = EphemeralVaultHarness::new("e2e-posix-meta").unwrap();
    let payload = vec![0x5Au8; 256 * 1024];
    harness
        .view()
        .write_full_file("bin/payload.bin", &payload)
        .unwrap();
    harness.view().chmod("bin/payload.bin", 0o644).unwrap();
    harness.view().snapshot("seed payload", false).unwrap();

    // Mutate only mode and ownership on the clean lower-layer file.
    harness.view().chmod("bin/payload.bin", 0o755).unwrap();
    harness
        .view()
        .chown("bin/payload.bin", 1001, 1002)
        .unwrap();

    // Verify no StagedFile copy-up occurred; only MetadataOnly is recorded.
    let dirty = harness.view().dirty_entries();
    match dirty.get("bin/payload.bin") {
        Some(DirtyEntry::MetadataOnlyFile { entry }) => {
            assert_eq!(entry.mode & 0o7777, 0o755);
            assert_eq!(entry.uid, 1001);
            assert_eq!(entry.gid, 1002);
        }
        other => panic!("expected MetadataOnly entry without data copy-up, got: {other:?}"),
    }

    harness.view().snapshot("metadata only commit", false).unwrap();
    harness.mount().project_vfs_to_mount_dir().unwrap();
    harness.remount_fresh().unwrap();

    let attr = harness.view().getattr("bin/payload.bin").unwrap();
    assert_eq!(attr.mode & 0o7777, 0o755);
    assert_eq!(attr.uid, 1001);
    assert_eq!(attr.gid, 1002);
    assert_eq!(attr.size as usize, payload.len());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let disk_mode = fs::metadata(harness.mount_dir().join("bin/payload.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(disk_mode, 0o755);
    }

    let remounted_bytes = fs::read(harness.mount_dir().join("bin/payload.bin")).unwrap();
    assert_eq!(remounted_bytes, payload);
}

#[test]
fn test_posix_xattrs_roundtrip_and_virtual_namespace_protection() {
    let mut harness = EphemeralVaultHarness::new("e2e-posix-xattr").unwrap();
    harness
        .view()
        .write_full_file("docs/tagged.txt", b"xattr-payload")
        .unwrap();
    harness.view().snapshot("seed tagged file", false).unwrap();

    // Set, list, get, and remove user xattrs.
    harness
        .view()
        .setxattr("docs/tagged.txt", "user.tag", b"production")
        .unwrap();
    harness
        .view()
        .setxattr("docs/tagged.txt", "user.owner", b"tarfs-e2e")
        .unwrap();

    let keys = harness.view().listxattr("docs/tagged.txt").unwrap();
    assert!(keys.contains(&"user.tag".to_string()));
    assert!(keys.contains(&"user.owner".to_string()));

    harness
        .view()
        .removexattr("docs/tagged.txt", "user.owner")
        .unwrap();
    assert!(harness
        .view()
        .getxattr("docs/tagged.txt", "user.owner")
        .is_err());

    // Virtual `.tarfs/*` control namespace must strictly reject arbitrary mutations.
    assert!(harness
        .view()
        .write(".tarfs/status.json", 0, b"tamper")
        .is_err());
    assert!(harness.view().unlink(".tarfs/status.json").is_err());
    assert!(harness.view().truncate(".tarfs/status.json", 0).is_err());
    assert!(harness
        .view()
        .setxattr(".tarfs/status.json", "user.evil", b"1")
        .is_err());

    harness.view().snapshot("persist user xattr", false).unwrap();
    harness.mount().project_vfs_to_mount_dir().unwrap();
    harness.remount_fresh().unwrap();

    let val = harness
        .view()
        .getxattr("docs/tagged.txt", "user.tag")
        .unwrap();
    assert_eq!(val, b"production");
    assert!(harness
        .view()
        .getxattr("docs/tagged.txt", "user.owner")
        .is_err());
}

#[cfg(unix)]
#[test]
fn test_posix_mounted_chmod_only_records_metadata_without_copy_up_and_readonly_eperm() {
    use std::os::unix::fs::PermissionsExt;
    use tarfs_mount::{LocalMountHandle, MountMode, TarFsMount};

    let mut harness = EphemeralVaultHarness::new("e2e-posix-mounted-chmod").unwrap();
    let payload = vec![0x3Cu8; 128 * 1024];

    fs::create_dir_all(harness.mount_dir().join("scripts")).unwrap();
    let script_path = harness.mount_dir().join("scripts/run.sh");
    fs::write(&script_path, &payload).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o644)).unwrap();
    harness.sync_and_snapshot("seed clean script").unwrap();

    // Mutate only permissions on the already-projected clean file in mount_dir (E2E-BUG-1b).
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    harness.mount().sync().unwrap();

    let dirty = harness.view().dirty_entries();
    match dirty.get("scripts/run.sh") {
        Some(DirtyEntry::MetadataOnlyFile { entry }) => {
            assert_eq!(entry.mode & 0o777, 0o755);
        }
        other => panic!("expected MetadataOnlyFile after mounted chmod, got: {other:?}"),
    }

    harness.sync_and_snapshot("commit mounted chmod").unwrap();
    harness.remount_fresh().unwrap();

    let remounted_script = harness.mount_dir().join("scripts/run.sh");
    let mode = fs::metadata(&remounted_script).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
    assert_eq!(fs::read(&remounted_script).unwrap(), payload);

    // Verify MountMode::ReadOnly rejects permission changes on sync with EPERM.
    let ro_dir = harness.mount_dir().parent().unwrap().join("mnt_ro");
    let ro_mount = LocalMountHandle::mount_with_mode(
        harness.view().clone(),
        ro_dir.clone(),
        MountMode::ReadOnly,
        None,
        None,
    )
    .unwrap();
    let ro_script = ro_dir.join("scripts/run.sh");
    fs::set_permissions(&ro_script, fs::Permissions::from_mode(0o644)).unwrap();
    let err = ro_mount
        .sync()
        .expect_err("read-only mount must reject permission changes");
    assert!(
        err.to_string().contains("EPERM"),
        "expected EPERM on read-only mount chmod, got: {err:#}"
    );
    let _ = Box::new(ro_mount).unmount();
}
