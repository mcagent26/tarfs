//! Shared test fixtures, mount harness, assertions, and fault injection helpers.

pub mod assertions;
pub mod fault_injector;
pub mod harness;

use std::process::Command;

/// Check whether an external CLI tool is available in `PATH`.
pub fn command_exists(program: &str) -> bool {
    Command::new("which")
        .arg(program)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}
