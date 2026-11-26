//! Non-echoing terminal passphrase prompt with zeroization.

use anyhow::Result;
use std::io::{self, Write};
use zeroize::Zeroizing;

/// Prompt for a passphrase on stderr with non-echoing terminal input if interactive.
/// The returned passphrase is wrapped in `Zeroizing` so memory is wiped on drop.
pub fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    #[cfg(unix)]
    {
        let tty_fd = libc::STDIN_FILENO;
        let is_tty = unsafe { libc::isatty(tty_fd) == 1 };
        if is_tty {
            let mut termios = std::mem::MaybeUninit::uninit();
            let rc = unsafe { libc::tcgetattr(tty_fd, termios.as_mut_ptr()) };
            if rc == 0 {
                let mut termios = unsafe { termios.assume_init() };
                let old_c_lflag = termios.c_lflag;
                termios.c_lflag &= !libc::ECHO;
                unsafe { libc::tcsetattr(tty_fd, libc::TCSANOW, &termios) };

                let mut password = Zeroizing::new(String::new());
                let res = io::stdin().read_line(&mut password);

                // Restore terminal echo
                termios.c_lflag = old_c_lflag;
                unsafe { libc::tcsetattr(tty_fd, libc::TCSANOW, &termios) };
                eprintln!();

                res?;
                let trimmed = password.trim_end_matches(['\r', '\n']).to_string();
                return Ok(Zeroizing::new(trimmed));
            }
        }
    }

    let mut password = Zeroizing::new(String::new());
    io::stdin().read_line(&mut password)?;
    let trimmed = password.trim_end_matches(['\r', '\n']).to_string();
    Ok(Zeroizing::new(trimmed))
}
