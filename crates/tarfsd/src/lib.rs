//! `tarfsd` library components: REST routing, daemon state, singleton lock, Unix domain socket listener, and embedded Web UI.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod auth;
pub mod routes;
pub mod singleton;
pub mod state;
pub mod store;
pub mod tasks;
pub mod tls;
pub mod unix_socket;
pub mod webui;

pub use auth::ApiAuth;
pub use routes::build_router;
pub use singleton::DaemonSingletonLock;
pub use state::DaemonState;
pub use tasks::{TaskExecStatus, TaskKind, TaskManager, TaskStatus};
pub use tls::{load_or_generate_tls_config, serve_https, serve_tls_stream, TlsMaterialInfo};
pub use unix_socket::{start_unix_socket_server, TransportKind, UnixServerHandle};
