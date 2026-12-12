//! SQLite-backed persistent state store (`<runtime_dir>/state.db`) for `tarfsd`.

use tarfs_crypto::sync::MutexExt;
use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use tarfs_tar::fsutil::create_dir_all_private;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrackedMountRecord {
    pub vault_id: String,
    pub view_name: String,
    pub vault_dir: String,
    pub cache_dir: String,
    pub mount_point: String,
    pub mount_backend: String,
    pub read_only: bool,
    pub updated_at: String,
}

pub struct DaemonStore {
    conn: Mutex<Connection>,
}

impl DaemonStore {
    /// Open (or create) `<runtime_dir>/state.db` with `0o700` dir / `0o600` file permissions and WAL mode.
    pub fn open(runtime_dir: &Path) -> Result<Self> {
        create_dir_all_private(runtime_dir)?;
        let db_path = runtime_dir.join("state.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("Failed to open daemon state DB {:?}", db_path))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if db_path.exists() {
                std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Ephemeral in-memory store for `DaemonState::default()` in isolated unit/API tests.
    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock_or_recover();
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS tracked_mounts (
                vault_id TEXT NOT NULL,
                view_name TEXT NOT NULL,
                vault_dir TEXT NOT NULL,
                cache_dir TEXT NOT NULL,
                mount_point TEXT NOT NULL,
                mount_backend TEXT NOT NULL,
                read_only INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (vault_id, view_name)
            );
            ",
        )?;
        Ok(())
    }

    pub fn upsert_mount(&self, rec: &TrackedMountRecord) -> Result<()> {
        let conn = self.conn.lock_or_recover();
        let now = if rec.updated_at.is_empty() {
            Utc::now().to_rfc3339()
        } else {
            rec.updated_at.clone()
        };
        conn.execute(
            "INSERT INTO tracked_mounts
             (vault_id, view_name, vault_dir, cache_dir, mount_point, mount_backend, read_only, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(vault_id, view_name) DO UPDATE SET
               vault_dir = excluded.vault_dir,
               cache_dir = excluded.cache_dir,
               mount_point = excluded.mount_point,
               mount_backend = excluded.mount_backend,
               read_only = excluded.read_only,
               updated_at = excluded.updated_at",
            params![
                rec.vault_id,
                rec.view_name,
                rec.vault_dir,
                rec.cache_dir,
                rec.mount_point,
                rec.mount_backend,
                if rec.read_only { 1i64 } else { 0i64 },
                now,
            ],
        )?;
        Ok(())
    }

    pub fn remove_mount(&self, vault_id: &str, view_name: &str) -> Result<bool> {
        let conn = self.conn.lock_or_recover();
        let rows = conn.execute(
            "DELETE FROM tracked_mounts WHERE vault_id = ?1 AND view_name = ?2",
            params![vault_id, view_name],
        )?;
        Ok(rows > 0)
    }

    pub fn list_mounts(&self) -> Result<Vec<TrackedMountRecord>> {
        let conn = self.conn.lock_or_recover();
        let mut stmt = conn.prepare(
            "SELECT vault_id, view_name, vault_dir, cache_dir, mount_point, mount_backend, read_only, updated_at
             FROM tracked_mounts
             ORDER BY updated_at DESC, vault_id ASC, view_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TrackedMountRecord {
                vault_id: row.get(0)?,
                view_name: row.get(1)?,
                vault_dir: row.get(2)?,
                cache_dir: row.get(3)?,
                mount_point: row.get(4)?,
                mount_backend: row.get(5)?,
                read_only: row.get::<_, i64>(6)? != 0,
                updated_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
