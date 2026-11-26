//! Real-world developer toolchain E2E tests (Git, Cargo, SQLite WAL, Editor Semantics).

pub mod cli_daemon_workflow;
pub mod compiler_build;
pub mod daemon_http_e2e;
pub mod editor_semantics;
pub mod git_workflow;
pub mod macos_bundle_verify;
pub mod sqlite_wal;
