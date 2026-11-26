//! `tarfs-cli` library components: command definitions, prompt handling, and domain submodules.

pub mod commands;
pub mod handlers;
pub mod prompt;

pub use commands::{Cli, Commands, KeychainSubcommand};
pub use handlers::run;
pub use prompt::prompt_passphrase;
