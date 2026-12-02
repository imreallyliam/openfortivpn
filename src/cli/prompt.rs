// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use anyhow::{Context, Result, bail, ensure};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode, utf8_percent_encode};
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

// Match the existing client's cache key encoding for pinentry frontends.
const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(super) async fn secret(
    pinentry: Option<&Path>,
    cache_key: &str,
    prompt: &'static str,
) -> Result<String> {
    if let Some(binary) = pinentry {
        return pinentry_secret(binary, cache_key, prompt).await;
    }
    terminal_secret(prompt).await
}

#[cfg(unix)]
use unix::terminal_secret;

#[cfg(windows)]
use windows::terminal_secret;

async fn pinentry_secret(binary: &Path, cache_key: &str, prompt: &str) -> Result<String> {
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting pinentry {}", binary.display()))?;
    let mut input = child.stdin.take().context("missing pinentry input")?;
    let mut output = BufReader::new(child.stdout.take().context("missing pinentry output")?);
    response(&mut output).await?;
    for (cmd, value) in [
        ("SETTITLE", "openfortivpn"),
        ("SETDESC", "VPN authentication"),
        ("SETKEYINFO", cache_key),
        ("SETPROMPT", prompt),
    ] {
        let line = format!("{cmd} {}\n", utf8_percent_encode(value, ESCAPE));
        ensure!(
            line.len() <= 1000,
            "{cmd} exceeds pinentry's command length limit"
        );
        input.write_all(line.as_bytes()).await?;
        response(&mut output).await?;
    }
    input.write_all(b"GETPIN\n").await?;
    let data = response(&mut output).await?;
    // EOF requests a clean exit from pinentry after the completed GETPIN.
    drop(input);
    ensure!(
        child.wait().await?.success(),
        "pinentry exited unsuccessfully"
    );
    String::from_utf8(data).context("pinentry returned invalid UTF-8")
}

async fn response(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        reader.take(1001).read_until(b'\n', &mut line).await?;
        let line = line
            .strip_suffix(b"\n")
            .context("incomplete pinentry response")?;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line == b"OK" || line.starts_with(b"OK ") {
            return Ok(data);
        }
        if let Some(part) = line.strip_prefix(b"D ") {
            data.extend(percent_decode(part));
            ensure!(data.len() <= 64 * 1024, "pinentry response is too large");
        } else if line.starts_with(b"ERR ") {
            bail!("pinentry cancelled or rejected the request");
        } else if !(line.starts_with(b"S ") || line.starts_with(b"#")) {
            bail!("unexpected pinentry response");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn assuan_response_handles_fragments_and_escaped_data() {
        let mut stream = &b"S INFO\nD a+b%25\nD c%0Ad\nOK\n"[..];
        assert_eq!(response(&mut stream).await.unwrap(), b"a+b%c\nd");
        let mut cancelled = &b"ERR 83886179 cancelled\n"[..];
        assert!(response(&mut cancelled).await.is_err());
    }
}
