//! Comprehensive Multi-Snapshot, Multi-Mount Fork, and Conflict Merge Test Suite.
//!
//! Exercises:
//! 1. Creating an encrypted volume (`main` mount view) and populating multiple directories with files
//!    (including multi-chunk >64 KiB payloads).
//! 2. Taking Snapshot #1, then adding new files, updating existing files (Full-File CoW), and deleting
//!    files (Whiteouts), and taking Snapshot #2.
//! 3. Repeating file additions, updates, renames, and deletions across Snapshot #3.
//! 4. Forking (`clone_view`) multiple new mounts (`laptop` and `workstation`) from `main`.
//! 5. Mounting `main`, `laptop`, and `workstation` to separate OS directories via `LocalMountHandle`,
//!    creating new files, updating shared files, deleting files, and taking independent snapshots on each fork.
//! 6. Exercising 3-way sync merges across the diverged trees with all conflict types:
//!    - Clean fast-forward additions & modifications
//!    - Clean fast-forward deletions
//!    - `ModifyModify` conflict
//!    - `ModifyDelete` conflict
//!    - `AddAdd` conflict
//! 7. Inspecting `.tarfs/merge/{conflicts.json, incoming/, base/, local/}` and resolving conflicts via:
//!    - `Local` strategy
//!    - `Incoming` strategy
//!    - `Both` strategy
//!    - Direct filesystem deletion (`rm .tarfs/merge/incoming/<path>`)
//! 8. Taking the final merge snapshot and verifying the unified directory tree across re-opened vault instances.
#![allow(clippy::disallowed_methods)]

use std::fs;
use tarfs_crypto::keychain::MemoryKeychain;
use tarfs_mount::LocalMountHandle;
use tarfs_vfs::{ ConflictKind, ConflictResolution, FileSyncStatus, VaultManager };

#[test]
fn test_volume_lifecycle_multi_snapshots_forked_mounts_and_conflict_merges() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("cloud_vault");
    let cache_dir = tmp.path().join("local_cache");
    let mounts_root = tmp.path().join("mounts");

    let keychain = MemoryKeychain::new();
    let mgr = VaultManager::init_vault(
        vault_dir.clone(),
        cache_dir.clone(),
        "suite-master-passphrase",
        Some(("apple-passwords", "apple_passwords", &keychain)),
    )
    .unwrap();

    let main_view = mgr.open_view("main").unwrap();

    // =========================================================================
    // Phase 1: Create initial directory hierarchy & files -> Snapshot #1
    // =========================================================================
    let large_asset_v1: Vec<u8> = (0..(140 * 1024)).map(|i| ((i * 23 + 5) & 0xff) as u8).collect();

    main_view
        .write_full_file("README.md", b"# Project TarFS\nInitial repository state.\n")
        .unwrap();
    main_view
        .write_full_file("src/main.rs", b"fn main() { println!(\"v1\"); }\n")
        .unwrap();
    main_view
        .write_full_file("src/lib.rs", b"pub fn version() -> u32 { 1 }\n")
        .unwrap();
    main_view
        .write_full_file("docs/architecture.md", b"Architecture v1\n")
        .unwrap();
    main_view
        .write_full_file("docs/old_notes.txt", b"Temporary notes to delete in v2\n")
        .unwrap();
    main_view
        .write_full_file("assets/texture.bin", &large_asset_v1)
        .unwrap();
    main_view
        .write_full_file("config/settings.toml", b"port = 8080\nworkers = 4\n")
        .unwrap();

    assert_eq!(main_view.dirty_count(), 11); // 7 files + 4 created directories (src, docs, assets, config)
    let snap1 = main_view
        .snapshot("Snapshot 1: Initial directory tree", false)
        .unwrap();
    assert_eq!(snap1.files_committed, 7);
    assert_eq!(snap1.whiteouts_committed, 0);
    assert_eq!(main_view.dirty_count(), 0);

    // =========================================================================
    // Phase 2: Add new files, update existing files, delete files -> Snapshot #2
    // =========================================================================
    // Add new files in existing and new directories
    main_view
        .write_full_file("src/utils.rs", b"pub fn helper() -> &'static str { \"ok\" }\n")
        .unwrap();
    main_view
        .write_full_file("tests/integration.rs", b"#[test] fn it_works() {}\n")
        .unwrap();

    // Update existing files (Full-File Copy-Up)
    main_view
        .write_full_file("src/main.rs", b"fn main() { println!(\"v2\"); }\n")
        .unwrap();
    main_view
        .write_full_file("docs/architecture.md", b"Architecture v2 - Updated\n")
        .unwrap();

    // Delete an existing lower-layer file (creates a Whiteout)
    main_view.unlink("docs/old_notes.txt").unwrap();
    assert!(main_view.getattr("docs/old_notes.txt").is_err());

    let snap2 = main_view
        .snapshot("Snapshot 2: Add utils/tests, update main/arch, delete old_notes", false)
        .unwrap();
    assert_eq!(snap2.parents, vec![snap1.layer_id.clone()]);
    assert_eq!(snap2.files_committed, 4);
    assert_eq!(snap2.whiteouts_committed, 1);

    // =========================================================================
    // Phase 3: Repeat updates, additions, zero-copy rename & deletions -> Snapshot #3
    // =========================================================================
    // Zero-copy rename of the 140 KiB binary asset (`assets/texture.bin` -> `assets/hero_texture.bin`)
    main_view
        .rename("assets/texture.bin", "assets/hero_texture.bin")
        .unwrap();
    assert!(main_view.getattr("assets/texture.bin").is_err());
    assert_eq!(
        main_view.getattr("assets/hero_texture.bin").unwrap().status,
        FileSyncStatus::DirtyMetadata
    );

    // Add another file & delete `tests/integration.rs`
    main_view
        .write_full_file("scripts/deploy.sh", b"#!/bin/sh\necho deploying\n")
        .unwrap();
    main_view.unlink("tests/integration.rs").unwrap();
    main_view
        .write_full_file("README.md", b"# Project TarFS\nUpdated in Snapshot 3.\n")
        .unwrap();

    let snap3 = main_view
        .snapshot("Snapshot 3: Rename texture, add deploy.sh, delete integration.rs", false)
        .unwrap();
    assert_eq!(snap3.parents, vec![snap2.layer_id.clone()]);

    // Verify the 140 KiB `assets/hero_texture.bin` still references `snap1.layer_id` (zero-copy!)
    let tex_attr = main_view.getattr("assets/hero_texture.bin").unwrap();
    assert_eq!(tex_attr.blob_layer_id, Some(snap1.layer_id.clone()));
    assert_eq!(
        main_view
            .read("assets/hero_texture.bin", 65500, 1000)
            .unwrap(),
        &large_asset_v1[65500..66500]
    );

    // =========================================================================
    // Phase 4: Fork new mounts (`laptop` and `workstation`) from `main` at Snapshot #3
    // =========================================================================
    let laptop_view = mgr.clone_view("main", "laptop").unwrap();
    let workstation_view = mgr.clone_view("main", "workstation").unwrap();

    assert_eq!(laptop_view.head_layer_id(), Some(snap3.layer_id.clone()));
    assert_eq!(
        workstation_view.head_layer_id(),
        Some(snap3.layer_id.clone())
    );

    // Mount all 3 views to local directories via `LocalMountHandle::mount_local`
    let mnt_main = LocalMountHandle::mount_local(main_view.clone(), mounts_root.join("main")).unwrap();
    let mnt_laptop =
        LocalMountHandle::mount_local(laptop_view.clone(), mounts_root.join("laptop")).unwrap();
    let mnt_workstation =
        LocalMountHandle::mount_local(workstation_view.clone(), mounts_root.join("workstation")).unwrap();

    // =========================================================================
    // Phase 5: Divergent edits & multiple snapshots across `main`, `laptop`, and `workstation`
    // =========================================================================

    // --- Edits on `laptop` mount ---
    // 1. Clean addition: `docs/laptop_guide.md`
    fs::write(
        mnt_laptop.mount_point.join("docs/laptop_guide.md"),
        b"Guide written on laptop\n",
    )
    .unwrap();
    // 2. Clean modification (untouched on `main`): `scripts/deploy.sh`
    fs::write(
        mnt_laptop.mount_point.join("scripts/deploy.sh"),
        b"#!/bin/sh\necho deploying from laptop v2\n",
    )
    .unwrap();
    // 3. Clean deletion (untouched on `main`): `src/utils.rs`
    fs::remove_file(mnt_laptop.mount_point.join("src/utils.rs")).unwrap();
    mnt_laptop.sync_from_mount_dir().unwrap();
    let laptop_snap1 = laptop_view
        .snapshot("Laptop Snapshot 1: Guide, deploy update, remove utils", false)
        .unwrap();

    // Second snapshot on `laptop` with conflicting edits:
    // 4. `ModifyModify` conflict on `config/settings.toml`
    fs::write(
        mnt_laptop.mount_point.join("config/settings.toml"),
        b"port = 9090\nworkers = 2\nmode = \"laptop\"\n",
    )
    .unwrap();
    // 5. `AddAdd` conflict on `src/conflict_new.rs`
    fs::write(
        mnt_laptop.mount_point.join("src/conflict_new.rs"),
        b"// Created on laptop\npub const ORIGIN: &str = \"laptop\";\n",
    )
    .unwrap();
    // 6. `ModifyDelete` conflict: `main` modifies `docs/architecture.md`, while `laptop` deletes it!
    fs::remove_file(mnt_laptop.mount_point.join("docs/architecture.md")).unwrap();
    mnt_laptop.sync_from_mount_dir().unwrap();
    let laptop_snap2 = laptop_view
        .snapshot("Laptop Snapshot 2: Conflicting edits", false)
        .unwrap();
    assert_eq!(laptop_snap2.parents, vec![laptop_snap1.layer_id]);

    // --- Edits on `main` mount ---
    // 1. Local-only modification: `src/lib.rs`
    fs::write(
        mnt_main.mount_point.join("src/lib.rs"),
        b"pub fn version() -> u32 { 2 }\n",
    )
    .unwrap();
    // 2. `ModifyModify` conflict on `config/settings.toml`
    fs::write(
        mnt_main.mount_point.join("config/settings.toml"),
        b"port = 3000\nworkers = 16\nmode = \"main-server\"\n",
    )
    .unwrap();
    // 3. `AddAdd` conflict on `src/conflict_new.rs`
    fs::write(
        mnt_main.mount_point.join("src/conflict_new.rs"),
        b"// Created on main\npub const ORIGIN: &str = \"main\";\n",
    )
    .unwrap();
    // 4. `ModifyDelete` conflict on `docs/architecture.md` (modified on `main`, deleted on `laptop`)
    fs::write(
        mnt_main.mount_point.join("docs/architecture.md"),
        b"Architecture v3 - Kept and expanded on main\n",
    )
    .unwrap();
    mnt_main.sync_from_mount_dir().unwrap();
    let main_snap4 = main_view
        .snapshot("Main Snapshot 4: Divergent server edits", false)
        .unwrap();
    assert_eq!(main_snap4.parents, vec![snap3.layer_id.clone()]);

    // =========================================================================
    // Phase 6: Sync Merge #1 (`laptop` -> `main`) & Conflict Resolution
    // =========================================================================
    let merge1 = main_view.merge_from("laptop").unwrap();
    mnt_main.project_vfs_to_mount_dir().unwrap();

    // Verify LCA was accurately identified as `snap3`
    assert_eq!(merge1.lca_layer_id, Some(snap3.layer_id.clone()));

    // Verify clean changes from `laptop` were auto-merged:
    // - `docs/laptop_guide.md` added
    // - `scripts/deploy.sh` updated
    // - `src/utils.rs` deleted (whited-out)
    assert!(merge1
        .auto_merged_paths
        .contains(&"docs/laptop_guide.md".to_string()));
    assert!(merge1
        .auto_merged_paths
        .contains(&"scripts/deploy.sh".to_string()));
    assert!(merge1
        .auto_merged_paths
        .contains(&"src/utils.rs".to_string()));

    assert_eq!(
        fs::read_to_string(mnt_main.mount_point.join("docs/laptop_guide.md")).unwrap(),
        "Guide written on laptop\n"
    );
    assert_eq!(
        fs::read_to_string(mnt_main.mount_point.join("scripts/deploy.sh")).unwrap(),
        "#!/bin/sh\necho deploying from laptop v2\n"
    );
    assert!(!mnt_main.mount_point.join("src/utils.rs").exists());

    // Verify the 3 expected conflicts (`config/settings.toml`, `docs/architecture.md`, `src/conflict_new.rs`)
    let conflicts = main_view.conflicts();
    assert_eq!(conflicts.len(), 3);

    let c_map: std::collections::HashMap<String, ConflictKind> = conflicts
        .iter()
        .map(|c| (c.path.clone(), c.kind.clone()))
        .collect();
    assert_eq!(
        c_map.get("config/settings.toml"),
        Some(&ConflictKind::ModifyModify)
    );
    assert_eq!(
        c_map.get("docs/architecture.md"),
        Some(&ConflictKind::ModifyDelete)
    );
    assert_eq!(c_map.get("src/conflict_new.rs"), Some(&ConflictKind::AddAdd));

    // Verify `.tarfs/merge/` virtual namespace projected onto `mnt_main`
    assert_eq!(
        fs::read_to_string(
            mnt_main
                .mount_point
                .join(".tarfs/merge/incoming/config/settings.toml")
        )
        .unwrap(),
        "port = 9090\nworkers = 2\nmode = \"laptop\"\n"
    );
    assert_eq!(
        fs::read_to_string(
            mnt_main
                .mount_point
                .join(".tarfs/merge/base/config/settings.toml")
        )
        .unwrap(),
        "port = 8080\nworkers = 4\n"
    );
    assert_eq!(
        fs::read_to_string(
            mnt_main
                .mount_point
                .join(".tarfs/merge/local/config/settings.toml")
        )
        .unwrap(),
        "port = 3000\nworkers = 16\nmode = \"main-server\"\n"
    );

    // Snapshot must be blocked while conflicts exist
    assert!(main_view.snapshot("Blocked snapshot", false).is_err());

    // Resolve Conflict #1 (`config/settings.toml`): Take `Incoming` (`laptop`'s config)
    main_view
        .resolve_conflict("config/settings.toml", ConflictResolution::Incoming)
        .unwrap();

    // Resolve Conflict #2 (`src/conflict_new.rs`): Keep `Both` (`src/conflict_new.rs` + `src/conflict_new.rs.incoming-laptop`)
    main_view
        .resolve_conflict("src/conflict_new.rs", ConflictResolution::Both)
        .unwrap();

    // Resolve Conflict #3 (`docs/architecture.md`): Keep `Local` (`main`'s v3 architecture doc)
    main_view
        .resolve_conflict("docs/architecture.md", ConflictResolution::Local)
        .unwrap();

    assert!(main_view.conflicts().is_empty());

    // Commit Merge Snapshot #5 on `main`
    let merge_snap5 = main_view
        .snapshot("Snapshot 5: Merged laptop into main", false)
        .unwrap();
    assert_eq!(
        merge_snap5.parents,
        vec![main_snap4.layer_id.clone(), laptop_snap2.layer_id.clone()]
    );
    mnt_main.project_vfs_to_mount_dir().unwrap();

    // Verify resolved files on `main`
    assert_eq!(
        fs::read_to_string(mnt_main.mount_point.join("config/settings.toml")).unwrap(),
        "port = 9090\nworkers = 2\nmode = \"laptop\"\n"
    );
    assert_eq!(
        fs::read_to_string(mnt_main.mount_point.join("src/conflict_new.rs")).unwrap(),
        "// Created on main\npub const ORIGIN: &str = \"main\";\n"
    );
    assert_eq!(
        fs::read_to_string(
            mnt_main
                .mount_point
                .join("src/conflict_new.rs.incoming-laptop")
        )
        .unwrap(),
        "// Created on laptop\npub const ORIGIN: &str = \"laptop\";\n"
    );
    assert_eq!(
        fs::read_to_string(mnt_main.mount_point.join("docs/architecture.md")).unwrap(),
        "Architecture v3 - Kept and expanded on main\n"
    );

    // =========================================================================
    // Phase 7: Edits on 3rd Fork (`workstation`) & Merge into `main` via POSIX file deletion
    // =========================================================================
    // `workstation` was forked at `snap3`. Make edits on `workstation`:
    fs::write(
        mnt_workstation.mount_point.join("README.md"),
        b"# Project TarFS\nEdited on workstation!\n",
    )
    .unwrap();
    fs::write(
        mnt_workstation.mount_point.join("src/main.rs"),
        b"fn main() { println!(\"workstation conflict\"); }\n",
    )
    .unwrap();
    mnt_workstation.sync_from_mount_dir().unwrap();
    workstation_view
        .snapshot("Workstation Snapshot 1", false)
        .unwrap();

    // Meanwhile on `main`, also update `src/main.rs` so it conflicts with `workstation`,
    // while leaving `README.md` untouched since `snap3` (so `README.md` auto-merges!)
    fs::write(
        mnt_main.mount_point.join("src/main.rs"),
        b"fn main() { println!(\"main v6\"); }\n",
    )
    .unwrap();
    mnt_main.sync_from_mount_dir().unwrap();
    main_view.snapshot("Main Snapshot 6", false).unwrap();

    // Merge `workstation` into `main`
    let merge2 = main_view.merge_from("workstation").unwrap();
    mnt_main.project_vfs_to_mount_dir().unwrap();

    assert_eq!(merge2.lca_layer_id, Some(snap3.layer_id));
    assert_eq!(merge2.auto_merged_paths, vec!["README.md".to_string()]);
    assert_eq!(merge2.conflict_paths, vec!["src/main.rs".to_string()]);

    // Resolve `src/main.rs` directly via standard filesystem operations on the mount:
    // Copy incoming version or edit working file, then `rm .tarfs/merge/incoming/src/main.rs`!
    let incoming_main_rs = mnt_main
        .mount_point
        .join(".tarfs/merge/incoming/src/main.rs");
    assert!(incoming_main_rs.exists());
    fs::write(
        mnt_main.mount_point.join("src/main.rs"),
        b"fn main() { println!(\"manually combined main + workstation\"); }\n",
    )
    .unwrap();
    fs::remove_file(&incoming_main_rs).unwrap();

    // Syncing the mount directory detects that `.tarfs/merge/incoming/src/main.rs` was unlinked!
    mnt_main.sync_from_mount_dir().unwrap();
    assert!(main_view.conflicts().is_empty());

    let final_snap = main_view
        .snapshot("Snapshot 7: Merged workstation into main", false)
        .unwrap();
    assert_eq!(final_snap.parents.len(), 2);

    // =========================================================================
    // Phase 8: Re-open Vault from Keychain (Cold Start) & Verify Complete State
    // =========================================================================
    let reopened_mgr = VaultManager::open_with_keychain(
        vault_dir,
        tmp.path().join("fresh_cache"),
        Some("apple-passwords"),
        &keychain,
    )
    .unwrap();
    let reopened_main = reopened_mgr.open_view("main").unwrap();

    assert_eq!(
        reopened_main.read("README.md", 0, 1024).unwrap(),
        b"# Project TarFS\nEdited on workstation!\n"
    );
    assert_eq!(
        reopened_main.read("src/main.rs", 0, 1024).unwrap(),
        b"fn main() { println!(\"manually combined main + workstation\"); }\n"
    );
    assert_eq!(
        reopened_main
            .read("assets/hero_texture.bin", 0, large_asset_v1.len())
            .unwrap(),
        large_asset_v1
    );
}
