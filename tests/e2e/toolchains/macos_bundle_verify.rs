//! macOS `.app` & `.appex` bundle integrity verification (`MACOS-BUG-1` & `MACOS-BUG-9`).

#[cfg(target_os = "macos")]
#[test]
fn test_macos_app_and_appex_bundle_integrity_when_built() {
    use std::path::PathBuf;
    use std::process::Command;

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let Some(workspace_root) = manifest_dir.parent().and_then(|p| p.parent()) else {
        return;
    };
    let app_bundle = workspace_root.join("macos-fskit-ext/Products/TarFS.app");
    if !app_bundle.exists() {
        eprintln!(
            "Skipping macOS bundle integrity test: {} not built yet",
            app_bundle.display()
        );
        return;
    }

    // 1. Verify TarFSApp executable matches Info.plist CFBundleExecutable (MACOS-BUG-1).
    let info_plist = app_bundle.join("Contents/Info.plist");
    assert!(info_plist.is_file(), "missing Contents/Info.plist");
    let plist_out = Command::new("plutil")
        .args([
            "-extract",
            "CFBundleExecutable",
            "raw",
            info_plist.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(plist_out.status.success(), "plutil failed on Info.plist");
    let exec_name = String::from_utf8_lossy(&plist_out.stdout).trim().to_string();
    let app_exec = app_bundle.join("Contents/MacOS").join(&exec_name);
    assert!(
        app_exec.is_file(),
        "CFBundleExecutable '{exec_name}' missing at {}",
        app_exec.display()
    );

    // 2. Verify every .appex under Extensions/ and PlugIns/ has a Mach-O executable matching CFBundleExecutable (MACOS-BUG-9).
    for subdir in ["Contents/Extensions", "Contents/PlugIns"] {
        let dir = app_bundle.join(subdir);
        if !dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("appex") {
                continue;
            }
            let appex_plist = path.join("Contents/Info.plist");
            assert!(appex_plist.is_file(), "missing {}", appex_plist.display());
            let out = Command::new("plutil")
                .args([
                    "-extract",
                    "CFBundleExecutable",
                    "raw",
                    appex_plist.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(out.status.success());
            let appex_exec_name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let appex_exec = path.join("Contents/MacOS").join(&appex_exec_name);
            assert!(
                appex_exec.is_file(),
                "missing .appex executable at {}",
                appex_exec.display()
            );

            let file_out = Command::new("file").arg(&appex_exec).output().unwrap();
            let file_desc = String::from_utf8_lossy(&file_out.stdout);
            assert!(
                file_desc.contains("Mach-O") && file_desc.contains("executable"),
                "expected Mach-O executable for {}, got: {file_desc}",
                appex_exec.display()
            );
        }
    }

    // 3. Verify `codesign --verify --deep --strict` succeeds.
    let sign_out = Command::new("codesign")
        .args(["--verify", "--deep", "--strict", app_bundle.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "codesign verify failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
}
