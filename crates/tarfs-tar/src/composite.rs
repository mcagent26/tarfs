//! Local SQLite composite index (`composite.db`): the flattened union view of one DAG head.

use anyhow::{ anyhow, Result };
use rusqlite::{ params, Connection, OptionalExtension };
use std::collections::HashMap;
use std::path::Path;

use crate::dag::LayerDag;
use crate::fsutil::create_dir_all_private;
use crate::types::{ normalize_rel_path, split_parent_name, LayerEntry };
use crate::validate::validate_rel_path;

pub struct CompositeIndexDb {
    conn: Connection,
}

impl CompositeIndexDb {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            create_dir_all_private(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS composite_entries (
                path TEXT PRIMARY KEY,
                parent_path TEXT NOT NULL,
                name TEXT NOT NULL,
                entry_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_parent_path ON composite_entries(parent_path);
            CREATE TABLE IF NOT EXISTS composite_meta (key TEXT PRIMARY KEY, value TEXT);",
        )?;
        Ok(Self { conn })
    }

    /// Flatten the DAG at `head_id` and atomically replace the index contents (one transaction).
    pub fn rebuild_from_dag(&mut self, dag: &LayerDag, head_id: Option<&str>) -> Result<()> {
        let tree = dag.materialize_tree(head_id)?;
        self.rebuild_from_tree_with_head(&tree, head_id)
    }

    /// Layer ID this index was last rebuilt for (`None` if never built or built for an empty view).
    pub fn built_for_head(&self) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM composite_meta WHERE key = 'head_layer_id'",
                [],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    pub fn rebuild_from_tree(&mut self, tree: &HashMap<String, LayerEntry>) -> Result<()> {
        self.rebuild_from_tree_with_head(tree, None)
    }

    fn rebuild_from_tree_with_head(
        &mut self,
        tree: &HashMap<String, LayerEntry>,
        head_id: Option<&str>,
    ) -> Result<()> {
        for (path, entry) in tree {
            validate_rel_path(path)?;
            if &entry.path != path {
                return Err(anyhow!("Tree key {path:?} != entry path {:?}", entry.path));
            }
        }
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM composite_entries", [])?;
        tx.execute(
            "INSERT OR REPLACE INTO composite_meta (key, value) VALUES ('head_layer_id', ?1)",
            params![head_id],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO composite_entries (path, parent_path, name, entry_json)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (path, entry) in tree {
                let (parent_path, name) = split_parent_name(path);
                let json = serde_json::to_string(entry)?;
                stmt.execute(params![path, parent_path, name, json])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_entry(&self, path: &str) -> Result<Option<LayerEntry>> {
        let norm = normalize_rel_path(path);
        let json_opt: Option<String> = self
            .conn
            .query_row(
                "SELECT entry_json FROM composite_entries WHERE path = ?1",
                params![norm],
                |row| row.get(0),
            )
            .optional()?;
        match json_opt {
            Some(j) => Ok(Some(serde_json::from_str(&j)?)),
            None => Ok(None),
        }
    }

    pub fn list_children(&self, dir_path: &str) -> Result<Vec<LayerEntry>> {
        let norm = normalize_rel_path(dir_path);
        let mut stmt = self.conn.prepare(
            "SELECT entry_json FROM composite_entries WHERE parent_path = ?1 ORDER BY name ASC",
        )?;
        let rows = stmt.query_map(params![norm], |row| {
            let j: String = row.get(0)?;
            Ok(j)
        })?;
        let mut out = Vec::new();
        for r in rows {
            let entry: LayerEntry = serde_json::from_str(&r?)?;
            out.push(entry);
        }
        Ok(out)
    }

    /// List all descendant entries whose path begins with `{dir_path}/`.
    pub fn list_descendants(&self, dir_path: &str) -> Result<Vec<LayerEntry>> {
        let norm = normalize_rel_path(dir_path);
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}/")
        };
        let mut out = Vec::new();
        if prefix.is_empty() {
            let mut stmt = self
                .conn
                .prepare("SELECT entry_json FROM composite_entries ORDER BY path ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for r in rows {
                let s = r?;
                let entry: LayerEntry = serde_json::from_str(&s)?;
                out.push(entry);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT entry_json FROM composite_entries WHERE substr(path, 1, length(?1)) = ?1 ORDER BY path ASC",
            )?;
            let rows = stmt.query_map(params![prefix], |row| row.get::<_, String>(0))?;
            for r in rows {
                let s = r?;
                let entry: LayerEntry = serde_json::from_str(&s)?;
                out.push(entry);
            }
        }
        Ok(out)
    }

    pub fn all_entries(&self) -> Result<HashMap<String, LayerEntry>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, entry_json FROM composite_entries")?;
        let rows = stmt.query_map([], |row| {
            let p: String = row.get(0)?;
            let j: String = row.get(1)?;
            Ok((p, j))
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let (p, j) = r?;
            map.insert(p, serde_json::from_str(&j)?);
        }
        Ok(map)
    }
}
