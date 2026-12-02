// SPDX-License-Identifier: GPL-3.0-or-later
use anyhow::{Context, Result, ensure};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::io::AsRawHandle;
use std::time::Duration;
use windows_sys::Win32::System::Console::{
    FlushConsoleInputBuffer, GetNumberOfConsoleInputEvents, INPUT_RECORD, KEY_EVENT,
    ReadConsoleInputW,
};

struct Console {
    input: File,
    output: File,
    completed: bool,
}

impl Drop for Console {
    fn drop(&mut self) {
        if !self.completed {
            // Discard queued password keystrokes before control returns to the shell.
            unsafe { FlushConsoleInputBuffer(self.input.as_raw_handle()) };
        }
        let _ = self.output.write_all(b"\r\n");
    }
}

pub(super) async fn terminal_secret(prompt: &str) -> Result<String> {
    let mut console = Console {
        input: OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")
            .context("opening the input console")?,
        output: OpenOptions::new()
            .write(true)
            .open("CONOUT$")
            .context("opening the output console")?,
        completed: false,
    };
    console.output.write_all(prompt.as_bytes())?;
    let mut secret: Vec<u16> = Vec::new();
    loop {
        // Read key events directly. Console line editing and echo apply to
        // ReadConsole/ReadFile, so the process need not change any console modes.
        let mut available = 0;
        if unsafe { GetNumberOfConsoleInputEvents(console.input.as_raw_handle(), &mut available) }
            == 0
        {
            return Err(io::Error::last_os_error()).context("checking the input console");
        }
        if available == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        let mut event = INPUT_RECORD::default();
        let mut count = 0;
        if unsafe { ReadConsoleInputW(console.input.as_raw_handle(), &mut event, 1, &mut count) }
            == 0
        {
            return Err(io::Error::last_os_error()).context("reading the input console");
        }
        if count == 0 || u32::from(event.EventType) != KEY_EVENT {
            continue;
        }
        // The W API and KEY_EVENT tag select the Unicode keyboard union fields.
        let key = unsafe { event.Event.KeyEvent };
        if key.bKeyDown == 0 {
            continue;
        }
        let ch = unsafe { key.uChar.UnicodeChar };
        for _ in 0..key.wRepeatCount {
            match ch {
                0 => {}
                3 => return Err(io::Error::from(io::ErrorKind::Interrupted).into()),
                10 | 13 => {
                    let value = String::from_utf16(&secret).context("invalid console input")?;
                    console.completed = true;
                    return Ok(value);
                }
                8 => {
                    if matches!(secret.pop(), Some(0xdc00..=0xdfff))
                        && matches!(secret.last(), Some(0xd800..=0xdbff))
                    {
                        secret.pop();
                    }
                }
                _ => {
                    ensure!(secret.len() < 65536, "console input is too long");
                    secret.push(ch);
                }
            }
        }
    }
}
