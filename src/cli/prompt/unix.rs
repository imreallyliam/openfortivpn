// SPDX-License-Identifier: GPL-3.0-or-later
use anyhow::{Context, Result, ensure};
use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use tokio::io::{Interest, unix::AsyncFd};

struct HiddenInput {
    tty: AsyncFd<File>,
    original: Termios,
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        // Discard any unfinished password before handing the terminal back to
        // the shell. This runs when the shutdown signal cancels the read.
        let _ = tcsetattr(self.tty.get_ref(), SetArg::TCSAFLUSH, &self.original);
        let _ = writeln!(self.tty.get_ref());
    }
}

pub(super) async fn terminal_secret(prompt: &str) -> Result<String> {
    read_secret(Path::new("/dev/tty"), prompt).await
}

async fn read_secret(path: &Path, prompt: &str) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open(path)
        .context("opening the controlling terminal")?;
    // SAFETY: the File owns its descriptor, which is never replaced or closed
    // while it is registered with the runtime.
    let tty = unsafe { AsyncFd::register(file)? };
    let original = tcgetattr(tty.get_ref())?;
    let mut hidden = original.clone();
    hidden
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ECHONL);
    hidden
        .local_flags
        .insert(LocalFlags::ICANON | LocalFlags::ISIG);
    tcsetattr(tty.get_ref(), SetArg::TCSANOW, &hidden)?;
    let input = HiddenInput { tty, original };
    write!(input.tty.get_ref(), "{prompt}")?;
    let mut secret = Vec::new();
    let mut chunk = [0; 512];
    loop {
        let n = input
            .tty
            .async_io(Interest::READABLE, |mut f| f.read(&mut chunk))
            .await?;
        ensure!(n != 0, "terminal closed during password entry");
        let bytes = &chunk[..n];
        secret.extend_from_slice(bytes.strip_suffix(b"\n").unwrap_or(bytes));
        ensure!(secret.len() <= 65536, "terminal input is too long");
        if bytes.ends_with(b"\n") {
            return String::from_utf8(secret).context("terminal input is not UTF-8");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::pty::openpty;
    use nix::unistd::ttyname;

    #[tokio::test]
    async fn cancelled_prompt_restores_pty() {
        let pty = openpty(None, None).unwrap();
        let path = ttyname(&pty.slave).unwrap();
        let original = tcgetattr(&pty.slave).unwrap();
        let task = tokio::spawn(async move { read_secret(&path, "Password: ").await });
        let mut master = File::from(pty.master);
        let (master, text) = tokio::task::spawn_blocking(move || {
            let mut text = [0; 10];
            master.read_exact(&mut text).unwrap();
            (master, text)
        })
        .await
        .unwrap();
        assert_eq!(&text, b"Password: ");
        assert!(
            !tcgetattr(&pty.slave)
                .unwrap()
                .local_flags
                .contains(LocalFlags::ECHO)
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(tcgetattr(&pty.slave).unwrap(), original);
        drop(master);
    }
}
