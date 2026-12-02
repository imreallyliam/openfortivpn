// SPDX-License-Identifier: GPL-3.0-or-later
use anyhow::{Context, Result, bail};
use form_urlencoded::Serializer;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

pub(super) fn authenticate(host: &str, port: u16, realm: &str, listen_port: u16) -> Result<String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, listen_port))
        .with_context(|| format!("opening SAML callback on 127.0.0.1:{listen_port}"))?;
    listener.set_nonblocking(true)?;
    let mut query = Serializer::new(String::new());
    query.append_pair("redirect", "1");
    if !realm.is_empty() {
        query.append_pair("realm", realm);
    }
    let login = query.finish();
    eprintln!("Open https://{host}:{port}/remote/saml/start?{login} in your browser to sign in.");
    let deadline = Instant::now() + Duration::from_secs(300);
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                if let Ok(Some(id)) = callback(&mut stream) {
                    return Ok(id);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e).context("accepting the SAML redirect"),
        }
    }
    bail!("timed out waiting for the browser's SAML redirect")
}

fn callback(stream: &mut TcpStream) -> io::Result<Option<String>> {
    // Read through the header terminator so closing the socket after the response
    // doesn't reset browsers which are still sending their request headers.
    let mut reader = BufReader::new(stream.take(16 * 1024));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let token = callback_id(&line);
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        if line == "\r\n" {
            break;
        }
    }
    let (status, body) = if token.is_some() {
        ("200 OK", "SAML login received. You may close this window.")
    } else {
        ("400 Bad Request", "Invalid SAML callback.")
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    Ok(token)
}

fn callback_id(line: &str) -> Option<String> {
    let mut parts = line.strip_suffix("\r\n")?.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let query = parts.next()?.strip_prefix("/?")?;
    if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return None;
    }
    let mut pairs = form_urlencoded::parse(query.as_bytes()).filter(|(key, _)| key == "id");
    let (_, id) = pairs.next()?;
    if id.is_empty()
        || id.len() > 1024
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || pairs.next().is_some()
    {
        return None;
    }
    Some(id.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_loopback_callback_path_with_one_valid_id() {
        assert_eq!(
            callback_id("GET /?id=abc-123 HTTP/1.1\r\n").as_deref(),
            Some("abc-123")
        );
        for req in [
            "POST /?id=hello HTTP/1.1\r\n",
            "GET //other/?id=abc HTTP/1.1\r\n",
            "GET /?id=abc%0d%0a HTTP/1.1\r\n",
            "GET /?id= HTTP/1.1\r\n",
            "GET /?id=aaa&id=bbb HTTP/1.1\r\n",
        ] {
            assert!(callback_id(req).is_none());
        }
    }
}
