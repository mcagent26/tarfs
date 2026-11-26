//! SQLite WAL mode with concurrent reads and integrity verification E2E test (`e2e_sqlite`).

use crate::common::harness::EphemeralVaultHarness;
use rusqlite::{Connection, OpenFlags};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn test_e2e_sqlite_wal_10k_rows_concurrent_reads_and_remount() {
    let mut harness = EphemeralVaultHarness::new("e2e-sqlite-secret").unwrap();
    let db_path = harness.mount_dir().join("data.db");

    {
        let mut conn = Connection::open(&db_path).unwrap();
        conn.busy_timeout(Duration::from_secs(5)).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode=WAL;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        conn.execute_batch("PRAGMA synchronous=NORMAL;").unwrap();
        conn.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, payload TEXT NOT NULL, val INTEGER NOT NULL)",
            [],
        )
        .unwrap();

        // Spawn a concurrent reader while inserting 10,000 rows in 10 batched transactions.
        let done = Arc::new(AtomicBool::new(false));
        let done_reader = done.clone();
        let reader_db_path = db_path.clone();
        let reader_handle = std::thread::spawn(move || {
            let rconn = Connection::open_with_flags(
                &reader_db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
            )
            .unwrap();
            rconn.busy_timeout(Duration::from_secs(5)).unwrap();
            let mut last_count = 0i64;
            while !done_reader.load(Ordering::Acquire) {
                let count: i64 = rconn
                    .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))
                    .unwrap();
                assert!(count >= last_count, "monotonic read violated: {count} < {last_count}");
                last_count = count;
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        for batch in 0..10i64 {
            let tx = conn.transaction().unwrap();
            {
                let mut stmt = tx
                    .prepare("INSERT INTO items (id, payload, val) VALUES (?1, ?2, ?3)")
                    .unwrap();
                for offset in 1..=1000i64 {
                    let id = batch * 1000 + offset;
                    let payload = format!("row-payload-{id:05}");
                    stmt.execute(rusqlite::params![id, payload, id]).unwrap();
                }
            }
            tx.commit().unwrap();
        }

        done.store(true, Ordering::Release);
        reader_handle.join().unwrap();

        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let integrity: String = conn
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
    }

    // Snapshot and remount fresh to verify SQLite durability across tar layer persistence.
    harness.sync_and_snapshot("sqlite wal 10k rows").unwrap();
    harness.remount_fresh().unwrap();

    let remounted_db = harness.mount_dir().join("data.db");
    let conn = Connection::open(&remounted_db).unwrap();
    let integrity: String = conn
        .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");

    let (count, sum): (i64, i64) = conn
        .query_row("SELECT COUNT(*), COALESCE(SUM(val), 0) FROM items", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(count, 10_000);
    assert_eq!(sum, 10_000 * 10_001 / 2);
}
