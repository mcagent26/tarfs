//! Mount adapter conformance suite.
//!
//! Verifies the operation contract against `LocalMountHandle`: file I/O, metadata,
//! directory creation, readdir, rename, unlink, xattrs, errors, concurrent access,
//! and clean unmount/remount.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::sync::Arc;
use tarfs_mount::{ LocalMountHandle, TarFsMount };
use tarfs_vfs::VaultManager;

#[test]
fn test_mount_adapter_conformance_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // 1. Initial Local Mount
    let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    assert_eq!(mount.mount_point(), mount_dir.as_path());
    assert!(!mount.is_read_only());

    // 2. File I/O via VFS projected onto disk
    view.write_full_file("docs/hello.txt", b"Hello, TarFS!").unwrap();
    mount.project_vfs_to_mount_dir().unwrap();

    let disk_file = mount_dir.join("docs/hello.txt");
    assert!(disk_file.exists());
    assert_eq!(fs::read(&disk_file).unwrap(), b"Hello, TarFS!");

    // 3. Handle Leasing operations
    let handle_id = mount.open_handle("docs/hello.txt").unwrap();
    let read_bytes = mount.read_handle(handle_id, 0, 13).unwrap();
    assert_eq!(read_bytes, b"Hello, TarFS!");
    let offset_bytes = mount.read_handle(handle_id, 7, 5).unwrap();
    assert_eq!(offset_bytes, b"TarFS");

    // Invalid handle error condition
    assert!(mount.read_handle(9999, 0, 10).is_err());
    assert!(mount.close_handle(9999).is_err());

    mount.close_handle(handle_id).unwrap();

    // 4. Metadata and Extended Attributes
    let attr = view.getattr("docs/hello.txt").unwrap();
    assert_eq!(attr.size, 13);

    let status_xattr = view.getxattr("docs/hello.txt", "user.tarfs.status").unwrap();
    assert_eq!(std::str::from_utf8(&status_xattr).unwrap(), "dirty_added");

    let view_xattr = view.getxattr("docs/hello.txt", "user.tarfs.view").unwrap();
    assert_eq!(std::str::from_utf8(&view_xattr).unwrap(), "main");

    view.setxattr("docs/hello.txt", "user.checksum", b"sha256:abc").unwrap();
    let custom_xattr = view.getxattr("docs/hello.txt", "user.checksum").unwrap();
    assert_eq!(custom_xattr, b"sha256:abc");

    // 5. Renames and Unlinks
    view.rename("docs/hello.txt", "docs/renamed.txt").unwrap();
    mount.project_vfs_to_mount_dir().unwrap();
    assert!(!mount_dir.join("docs/hello.txt").exists());
    assert!(mount_dir.join("docs/renamed.txt").exists());

    view.unlink("docs/renamed.txt").unwrap();
    mount.project_vfs_to_mount_dir().unwrap();
    assert!(!mount_dir.join("docs/renamed.txt").exists());

    // 6. Clean Unmount and Remount
    let boxed_mount = Box::new(mount);
    boxed_mount.unmount().unwrap();

    // Remounting opens existing persisted state cleanly
    let remount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone()).unwrap();
    assert_eq!(remount.view().view_name, "main");
    remount.unmount().unwrap();
}

#[test]
fn test_mount_adapter_concurrent_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_dir = tmp.path().join("mnt_concurrent");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let view = mgr.open_view("main").unwrap();

    // Populate 20 files
    for i in 0..20 {
        let content = format!("Payload for file {i:03}");
        view.write_full_file(&format!("data_{i:03}.txt"), content.as_bytes()).unwrap();
    }
    view.snapshot("Initial snapshot", false).unwrap();

    let mount = Arc::new(LocalMountHandle::mount_local(view, mount_dir).unwrap());

    let mut handles = Vec::new();
    for thread_id in 0..8 {
        let m = mount.clone();
        handles.push(std::thread::spawn(move || {
            for step in 0..50 {
                let file_idx = (thread_id * 10 + step) % 20;
                let path = format!("data_{file_idx:03}.txt");
                let hid = m.open_handle(&path).unwrap();
                let bytes = m.read_handle(hid, 0, 32).unwrap();
                let expected = format!("Payload for file {file_idx:03}");
                assert_eq!(bytes, expected.as_bytes());
                m.close_handle(hid).unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
}
