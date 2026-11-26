//! Live Git repository workflow E2E test (`e2e_git`).

use crate::common::assertions::assert_file_text_contains;
use crate::common::command_exists;
use crate::common::harness::EphemeralVaultHarness;
use std::fs;

#[test]
fn test_e2e_git_full_workflow_across_snapshot_and_remount() {
    if !command_exists("git") {
        eprintln!("Skipping git E2E test: git binary not found in PATH");
        return;
    }

    let mut harness = EphemeralVaultHarness::new("e2e-git-secret").unwrap();
    let repo = harness.mount_dir().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();

    // 1. Initialize repo and configure local identity (disable gpgsign in case host has it enabled).
    harness.run_in_subdir("repo", "git", &["init"]).unwrap();
    harness
        .run_in_subdir("repo", "git", &["config", "user.name", "TarFS E2E"])
        .unwrap();
    harness
        .run_in_subdir("repo", "git", &["config", "user.email", "e2e@tarfs.local"])
        .unwrap();
    harness
        .run_in_subdir("repo", "git", &["config", "commit.gpgsign", "false"])
        .unwrap();

    // 2. Initial commit on main branch.
    fs::write(repo.join("README.md"), "# TarFS Git E2E\n").unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn version() -> u32 { 1 }\n").unwrap();
    harness.run_in_subdir("repo", "git", &["add", "."]).unwrap();
    harness
        .run_in_subdir("repo", "git", &["commit", "-m", "initial commit"])
        .unwrap();
    harness
        .run_in_subdir("repo", "git", &["branch", "-M", "main"])
        .unwrap();

    // 3. Branch, edit, and commit on feature/auth.
    harness
        .run_in_subdir("repo", "git", &["checkout", "-b", "feature/auth"])
        .unwrap();
    fs::write(
        repo.join("src/auth.rs"),
        "pub fn verify(token: &str) -> bool { !token.is_empty() }\n",
    )
    .unwrap();
    fs::write(
        repo.join("README.md"),
        "# TarFS Git E2E\n\nAuth module added.\n",
    )
    .unwrap();
    harness.run_in_subdir("repo", "git", &["add", "."]).unwrap();
    harness
        .run_in_subdir("repo", "git", &["commit", "-m", "add auth module"])
        .unwrap();

    // 4. Switch back to main, add non-conflicting file, and merge feature/auth.
    harness
        .run_in_subdir("repo", "git", &["checkout", "main"])
        .unwrap();
    fs::write(
        repo.join("src/config.rs"),
        "pub const MAX_RETRIES: usize = 3;\n",
    )
    .unwrap();
    harness.run_in_subdir("repo", "git", &["add", "."]).unwrap();
    harness
        .run_in_subdir("repo", "git", &["commit", "-m", "add config"])
        .unwrap();
    harness
        .run_in_subdir("repo", "git", &["merge", "feature/auth", "--no-edit"])
        .unwrap();

    // 5. Repack loose objects into packfiles and prune temp files.
    harness
        .run_in_subdir("repo", "git", &["repack", "-ad"])
        .unwrap();

    // 6. Sync mount mutations into VFS, snapshot, and remount into a clean directory.
    let report = harness.sync_and_snapshot("git workflow snapshot").unwrap();
    assert!(report.files_committed > 0);
    harness.remount_fresh().unwrap();

    // 7. Verify git integrity, log, clean status, and merged files on the remounted tree.
    let status_out = harness
        .run_in_subdir("repo", "git", &["status", "--porcelain"])
        .unwrap();
    assert!(
        status_out.stdout.is_empty(),
        "expected clean git status after remount, got: {}",
        String::from_utf8_lossy(&status_out.stdout)
    );

    let log_out = harness
        .run_in_subdir("repo", "git", &["log", "--oneline"])
        .unwrap();
    let log_str = String::from_utf8_lossy(&log_out.stdout);
    assert!(log_str.contains("initial commit"), "log missing initial commit: {log_str}");
    assert!(log_str.contains("add auth module"), "log missing auth commit: {log_str}");
    assert!(log_str.contains("add config"), "log missing config commit: {log_str}");

    harness
        .run_in_subdir("repo", "git", &["fsck", "--full"])
        .unwrap();

    let remounted_repo = harness.mount_dir().join("repo");
    assert_file_text_contains(&remounted_repo.join("README.md"), "Auth module added.");
    assert_file_text_contains(&remounted_repo.join("src/auth.rs"), "pub fn verify");
    assert_file_text_contains(&remounted_repo.join("src/config.rs"), "MAX_RETRIES");
}
