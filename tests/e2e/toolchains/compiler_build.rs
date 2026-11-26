//! Cargo build & test toolchain E2E test (`e2e_cargo`).

use crate::common::command_exists;
use crate::common::harness::EphemeralVaultHarness;
use std::fs;
use std::process::Command;

#[test]
fn test_e2e_cargo_build_and_test_inside_mount() {
    if !command_exists("cargo") {
        eprintln!("Skipping cargo E2E test: cargo binary not found in PATH");
        return;
    }

    let mut harness = EphemeralVaultHarness::new("e2e-cargo-secret").unwrap();
    let app_dir = harness.mount_dir().join("test_app");

    // 1. Initialize a Cargo binary project inside the mount.
    harness
        .run_in_mount("cargo", &["init", "--bin", "test_app", "--name", "test_app"])
        .unwrap();

    fs::write(
        app_dir.join("src/math.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    fs::write(
        app_dir.join("src/main.rs"),
        r#"mod math;

fn main() {
    println!("tarfs-e2e-build-ok: {}", math::add(20, 22));
}

#[cfg(test)]
mod tests {
    use super::math;

    #[test]
    fn test_add() {
        assert_eq!(math::add(20, 22), 42);
    }
}
"#,
    )
    .unwrap();

    // Create a symlink inside the project to validate symlink preservation.
    #[cfg(unix)]
    std::os::unix::fs::symlink("src/math.rs", app_dir.join("math_link.rs")).unwrap();

    // 2. Build and test with target/ inside the mount so incremental artifacts hit TarFS.
    let target_dir = app_dir.join("target");
    let build_out = Command::new("cargo")
        .arg("build")
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(&app_dir)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "cargo build failed:\n{}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let test_out = Command::new("cargo")
        .arg("test")
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(&app_dir)
        .output()
        .unwrap();
    assert!(
        test_out.status.success(),
        "cargo test failed:\n{}",
        String::from_utf8_lossy(&test_out.stderr)
    );

    let bin_out = Command::new(target_dir.join("debug/test_app"))
        .output()
        .unwrap();
    assert!(bin_out.status.success());
    assert!(
        String::from_utf8_lossy(&bin_out.stdout).contains("tarfs-e2e-build-ok: 42"),
        "unexpected binary stdout: {}",
        String::from_utf8_lossy(&bin_out.stdout)
    );

    // 3. Snapshot and remount fresh to verify sources, symlinks, and build artifacts survive.
    harness.sync_and_snapshot("cargo build snapshot").unwrap();
    harness.remount_fresh().unwrap();

    let remounted_app = harness.mount_dir().join("test_app");
    let remounted_target = remounted_app.join("target");

    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(remounted_app.join("math_link.rs")).unwrap();
        assert!(meta.file_type().is_symlink(), "expected symlink to be preserved after remount");
    }

    let retest_out = Command::new("cargo")
        .arg("test")
        .env("CARGO_TARGET_DIR", &remounted_target)
        .current_dir(&remounted_app)
        .output()
        .unwrap();
    assert!(
        retest_out.status.success(),
        "cargo test after remount failed:\n{}",
        String::from_utf8_lossy(&retest_out.stderr)
    );

    let rebin_out = Command::new(remounted_target.join("debug/test_app"))
        .output()
        .unwrap();
    assert!(rebin_out.status.success());
    assert!(
        String::from_utf8_lossy(&rebin_out.stdout).contains("tarfs-e2e-build-ok: 42"),
        "unexpected binary stdout after remount"
    );
}
