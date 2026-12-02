// SPDX-License-Identifier: GPL-3.0-or-later
use std::{io, str, time::Duration};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use super::tls::{Endpoint, Stream};

const HEADER_LIMIT: usize = 32 * 1024;
const BODY_LIMIT: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) struct Response {
    pub(super) status: u16,
    pub(super) cookies: Vec<String>,
    pub(super) body: Vec<u8>,
    reusable: bool,
}

impl Response {
    pub(super) fn success(&self) -> Result<()> {
        self.check_status(|status| status == 200)
    }

    fn check_status(&self, allowed: impl FnOnce(u16) -> bool) -> Result<()> {
        ensure!(
            allowed(self.status),
            "gateway returned HTTP {}",
            self.status
        );
        ensure!(
            !String::from_utf8_lossy(&self.body)
                .contains("<!--sslvpnerrmsgkey=sslvpn_login_permission_denied-->"),
            "VPN access denied"
        );
        Ok(())
    }
}

async fn line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    remaining: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    ensure!(remaining >= 2, "gateway HTTP headers exceed limit");
    let n = reader.take(remaining as u64).read_until(b'\n', out).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "gateway closed HTTP connection",
        )
        .into());
    }
    ensure!(
        n >= 2 && out.ends_with(b"\r\n"),
        "truncated or overlong gateway HTTP line"
    );
    Ok(())
}

async fn chunked<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut field = Vec::new();
    loop {
        field.clear();
        line(reader, 1024, &mut field).await?;
        // FortiGate can pad chunk sizes with spaces (including SAML replies).
        // Allow only trailing HTTP whitespace, also before a chunk extension.
        let size = str::from_utf8(&field[..field.len() - 2])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        ensure!(
            !size.is_empty() && size.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid HTTP chunk size"
        );
        let size = usize::from_str_radix(size, 16)?;
        if size == 0 {
            let mut trailers = Vec::new();
            loop {
                let before = trailers.len();
                line(reader, HEADER_LIMIT - before, &mut trailers).await?;
                if trailers.len() == before + 2 {
                    break;
                }
            }
            return Ok(body);
        }
        ensure!(
            size <= BODY_LIMIT - body.len(),
            "gateway response body exceeds limit"
        );
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..]).await?;
        let mut end = [0; 2];
        reader.read_exact(&mut end).await?;
        ensure!(end == *b"\r\n", "invalid HTTP chunk terminator");
    }
}

async fn response<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Response> {
    let mut head = Vec::new();
    loop {
        let before = head.len();
        line(reader, HEADER_LIMIT - before, &mut head).await?;
        if head.len() == before + 2 {
            break;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut parsed = httparse::Response::new(&mut headers);
    ensure!(
        parsed.parse(&head)?.is_complete(),
        "incomplete HTTP response"
    );
    let status = parsed.code.context("missing HTTP status")?;
    let mut length: Option<usize> = None;
    let mut is_chunked = false;
    let mut close = parsed.version != Some(1);
    let mut cookies = Vec::new();
    for header in parsed.headers.iter() {
        if header.name.eq_ignore_ascii_case("Content-Length") {
            ensure!(length.is_none(), "duplicate HTTP Content-Length");
            let n = str::from_utf8(header.value)?.trim();
            ensure!(
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()),
                "invalid HTTP Content-Length"
            );
            length = Some(n.parse()?);
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            ensure!(
                !is_chunked && header.value.eq_ignore_ascii_case(b"chunked"),
                "unsupported HTTP transfer encoding"
            );
            is_chunked = true;
        } else if header.name.eq_ignore_ascii_case("Connection") {
            close |= str::from_utf8(header.value)?
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"));
        } else if header.name.eq_ignore_ascii_case("Set-Cookie") {
            let value = str::from_utf8(header.value)?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if let Some(value) = value.strip_prefix("SVPNCOOKIE=").filter(|s| !s.is_empty()) {
                validate_cookie(value)?;
                cookies.push(value.to_owned());
            }
        }
    }
    ensure!(
        !(length.is_some() && is_chunked),
        "ambiguous HTTP response framing"
    );
    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if is_chunked {
        chunked(reader).await?
    } else if let Some(len) = length {
        ensure!(len <= BODY_LIMIT, "gateway response body exceeds limit");
        let mut body = vec![0; len];
        reader.read_exact(&mut body).await?;
        body
    } else {
        close = true;
        let mut body = Vec::new();
        reader
            .take((BODY_LIMIT + 1) as u64)
            .read_to_end(&mut body)
            .await?;
        ensure!(
            body.len() <= BODY_LIMIT,
            "gateway response body exceeds limit"
        );
        body
    };
    Ok(Response {
        status,
        cookies,
        body,
        reusable: !close,
    })
}

fn closed_stream(error: &anyhow::Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|err| {
        matches!(
            err.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
        )
    })
}

fn validate_cookie(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 16 * 1024
            && value
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b';' | b',' | b'"' | b'\\')),
        "invalid SVPNCOOKIE"
    );
    Ok(())
}

pub(super) fn local_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && !path.starts_with("//")
            && path.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'),
        "gateway supplied an invalid request path"
    );
    Ok(())
}

fn request_head(
    endpoint: &Endpoint,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    size: usize,
) -> Result<String> {
    local_path(path)?;
    ensure!(
        [&endpoint.authority, &endpoint.user_agent]
            .iter()
            .all(|value| value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())),
        "invalid HTTP header value"
    );
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nContent-Type: application/x-www-form-urlencoded\r\n",
        endpoint.authority, endpoint.user_agent
    );
    if let Some(cookie) = cookie {
        validate_cookie(cookie)?;
        head.push_str(&format!("Cookie: SVPNCOOKIE={cookie}\r\n"));
    }
    head.push_str(&format!("Content-Length: {size}\r\n\r\n"));
    Ok(head)
}

pub(super) struct Http<'a> {
    endpoint: &'a Endpoint,
    stream: Option<Stream>,
}

impl<'a> Http<'a> {
    pub(super) fn new(endpoint: &'a Endpoint, stream: Option<Stream>) -> Self {
        Self { endpoint, stream }
    }

    pub(super) fn into_stream(self) -> Option<Stream> {
        self.stream
    }

    async fn take_stream(&mut self) -> Result<Stream> {
        match self.stream.take() {
            Some(stream) => Ok(stream),
            None => self.endpoint.connect().await,
        }
    }

    pub(super) async fn request(
        &mut self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        form: &str,
    ) -> Result<Response> {
        let head = request_head(self.endpoint, method, path, cookie, form.len())?;
        let mut stream = self.take_stream().await?;
        let run = async {
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(form.as_bytes()).await?;
            stream.flush().await?;
            response(&mut stream).await
        };
        let res = timeout(REQUEST_TIMEOUT, run)
            .await
            .context("gateway HTTP request timed out")??;
        if res.reusable {
            self.stream = Some(stream);
        }
        Ok(res)
    }

    pub(super) async fn allocate(&mut self, cookie: &str) -> Result<()> {
        for path in ["/remote/index", "/remote/fortisslvpn"] {
            let reused = self.stream.is_some();
            let res = match self.request("GET", path, Some(cookie), "").await {
                Err(error) if reused && closed_stream(&error) => {
                    // FortiOS can retire a previously persistent connection without
                    // announcing Connection: close. Only these allocation GETs replay.
                    self.request("GET", path, Some(cookie), "").await
                }
                result => result,
            }
            .with_context(|| format!("GET {path}"))?;
            // These portal probes can return 401/403 when web mode is disabled,
            // even for a session allowed to use tunnel mode. Like the C client,
            // continue to the authoritative configuration request, which must
            // return HTTP 200 and valid VPN XML. Still reject explicit VPN denial
            // markers, and never follow portal redirects.
            res.check_status(|status| matches!(status, 200..=399 | 401 | 403))
                .with_context(|| format!("GET {path}"))?;
        }
        Ok(())
    }

    pub(super) async fn tunnel(mut self, cookie: &str) -> Result<Stream> {
        validate_cookie(cookie)?;
        let mut stream = self.take_stream().await?;
        let request = format!(
            "GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: sslvpn\r\nCookie: SVPNCOOKIE={cookie}\r\n\r\n"
        );
        timeout(REQUEST_TIMEOUT, async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .context("tunnel request timed out")??;
        // A successful FortiGate switches straight to binary PPP. The reader
        // (including any already buffered bytes) belongs to the PPP engine now.
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn decodes_chunks_without_consuming_the_next_message() {
        let mut reader = &b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nSet-Cookie: other=x\r\nset-cookie: SVPNCOOKIE=value=; secure\r\n\r\n3;ext=a\r\nab\n\r\n2\r\ncd\r\n0\r\nX-Trailer: y\r\n\r\nPPP"[..];
        let res = response(&mut reader).await.unwrap();
        assert_eq!(res.body, b"ab\ncd");
        assert_eq!(res.cookies, ["value="]);
        assert_eq!(reader, b"PPP");
    }

    #[tokio::test]
    async fn decodes_space_padded_gateway_chunks() {
        // FortiGate pads chunk sizes with spaces, including on SAML responses.
        // Check extensions, the final chunk, and the next response boundary too.
        let mut reader = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: SVPNCOOKIE=value=; Secure\r\n\r\n5   \r\nret=1\r\n000A \t;ext=a\r\n0123456789\r\n0 \t\r\nX-Trailer: y\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"[..];
        let res = response(&mut reader).await.unwrap();
        assert_eq!(res.body, b"ret=10123456789");
        assert_eq!(res.cookies, ["value="]);
        assert!(res.reusable);
        let next = response(&mut reader).await.unwrap();
        assert_eq!(next.status, 204);
        assert!(next.body.is_empty());
        assert!(reader.is_empty());
    }

    #[tokio::test]
    async fn rejects_invalid_chunk_sizes_even_with_padding() {
        for size in [
            "", "   ", "\t", " 1", "\t1", "1 0", "1\t0", "+1", "-1", "0x1", "1g ", "1\x0b",
            "1\x0c", "1\r", "1\u{a0}",
        ] {
            let data = format!("{size}\r\nx\r\n0\r\n\r\n");
            let error = chunked(&mut data.as_bytes()).await.unwrap_err();
            assert_eq!(error.to_string(), "invalid HTTP chunk size", "{size:?}");
        }
        for size in ["200001 ", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF "] {
            let data = format!("{size}\r\n");
            assert!(chunked(&mut data.as_bytes()).await.is_err(), "{size:?}");
        }
    }

    #[tokio::test]
    async fn refuses_ambiguous_or_truncated_bodies() {
        for data in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ntiny"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10   \r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1   \r\nx!!0\r\n\r\n",
        ] {
            assert!(response(&mut &data[..]).await.is_err());
        }
    }
}
