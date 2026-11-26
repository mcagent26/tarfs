//! Ephemeral vault, view, and mount supervisor for E2E tests.

use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use tarfs_mount::{LocalMountHandle, TarFsMount};
use tarfs_vfs::{SnapshotReport, TarFsView, VaultManager};
use tempfile::TempDir;

/// Isolated E2E test harness managing an ephemeral vault, cache, and live `LocalMountHandle`.
pub struct EphemeralVaultHarness {
    _root: TempDir,
    pub vault_dir: PathBuf,
    pub cache_dir: PathBuf,
    mount_dir: PathBuf,
    remount_counter: usize,
    passphrase: String,
    manager: Option<Arc<VaultManager>>,
    view: Option<Arc<TarFsView>>,
    mount: Option<LocalMountHandle>,
}

impl EphemeralVaultHarness {
    /// Initialize a fresh encrypted vault, open `"main"`, and mount it locally.
    pub fn new(passphrase: &str) -> Result<Self> {
        let root = tempfile::tempdir().context("create ephemeral E2E tempdir")?;
        let vault_dir = root.path().join("vault");
        let cache_dir = root.path().join("cache");
        let mount_dir = root.path().join("mnt_0");

        let manager = VaultManager::init_vault(
            vault_dir.clone(),
            cache_dir.clone(),
            passphrase,
            None,
        )
        .context("init ephemeral vault")?;
        let view = manager.open_view("main").context("open main view")?;
        let mount = LocalMountHandle::mount_local(view.clone(), mount_dir.clone())
            .context("mount local projection")?;

        Ok(Self {
            _root: root,
            vault_dir,
            cache_dir,
            mount_dir,
            remount_counter: 0,
            passphrase: passphrase.to_string(),
            manager: Some(manager),
            view: Some(view),
            mount: Some(mount),
        })
    }

    /// Root path of the active OS mount directory.
    pub fn mount_dir(&self) -> &Path {
        &self.mount_dir
    }

    /// Active VFS view.
    pub fn view(&self) -> &Arc<TarFsView> {
        self.view.as_ref().expect("view active")
    }

    /// Active `VaultManager`.
    #[allow(dead_code)]
    pub fn manager(&self) -> &Arc<VaultManager> {
        self.manager.as_ref().expect("manager active")
    }

    /// Active `LocalMountHandle`.
    pub fn mount(&self) -> &LocalMountHandle {
        self.mount.as_ref().expect("mount active")
    }

    /// Reconcile disk mutations from `mount_dir` into VFS CoW state and commit a snapshot.
    pub fn sync_and_snapshot(&self, message: &str) -> Result<SnapshotReport> {
        self.mount()
            .sync()
            .context("sync mount dir changes into VFS")?;
        self.view()
            .snapshot(message, false)
            .context("commit VFS snapshot")
    }

    /// Unmount the current projection, reopen the vault from disk, and remount into a fresh directory.
    ///
    /// This forces full reconstruction of the working tree from committed encrypted tar layers.
    pub fn remount_fresh(&mut self) -> Result<()> {
        if let Some(mount) = self.mount.take() {
            Box::new(mount)
                .unmount()
                .context("unmount before fresh remount")?;
        }
        self.view.take();
        self.manager.take();

        self.remount_counter += 1;
        let next_mount_dir = self._root.path().join(format!("mnt_{}", self.remount_counter));

        let manager = VaultManager::open_with_passphrase(
            self.vault_dir.clone(),
            self.cache_dir.clone(),
            &self.passphrase,
        )
        .context("reopen vault with passphrase")?;
        let view = manager.open_view("main").context("reopen main view")?;
        let mount = LocalMountHandle::mount_local(view.clone(), next_mount_dir.clone())
            .context("remount local projection")?;

        self.mount_dir = next_mount_dir;
        self.manager = Some(manager);
        self.view = Some(view);
        self.mount = Some(mount);
        Ok(())
    }

    /// Run a command inside the active mount directory and assert success.
    pub fn run_in_mount(&self, program: &str, args: &[&str]) -> Result<Output> {
        self.run_in_subdir("", program, args)
    }

    /// Run a command inside a subdirectory of the active mount directory and assert success.
    pub fn run_in_subdir(&self, subdir: &str, program: &str, args: &[&str]) -> Result<Output> {
        let cwd = if subdir.is_empty() {
            self.mount_dir.clone()
        } else {
            self.mount_dir.join(subdir)
        };
        let output = Command::new(program)
            .args(args)
            .current_dir(&cwd)
            .output()
            .with_context(|| format!("spawn `{program} {}` in {cwd:?}", args.join(" ")))?;

        if !output.status.success() {
            return Err(anyhow!(
                "`{program} {}` failed (status={:?}) in {cwd:?}\nstdout:\n{}\nstderr:\n{}",
                args.join(" "),
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            ));
        }
        Ok(output)
    }
}

impl Drop for EphemeralVaultHarness {
    fn drop(&mut self) {
        if let Some(mount) = self.mount.take() {
            let _ = Box::new(mount).unmount();
        }
    }
}
