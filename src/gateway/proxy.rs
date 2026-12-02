// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, net::Ipv4Addr};

use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) struct Proxy {
    pub host: String,
    pub port: u16,
}

fn first_env(names: &[&str]) -> Result<Option<String>> {
    for name in names {
        if let Some(value) = env::var_os(name) {
            let value = value
                .into_string()
                .ok()
                .context("invalid proxy environment encoding")?;
            if !value.trim().is_empty() {
                return Ok(Some(value));
            }
        }
    }
    Ok(None)
}

fn bypass(host: &str, port: u16, no_proxy: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ip = host.parse::<Ipv4Addr>().ok();
    if host == "localhost" || host.ends_with(".localhost") || ip.is_some_and(|ip| ip.is_loopback())
    {
        return true;
    }
    no_proxy.split(',').map(str::trim).any(|rule| {
        let rule = rule.to_ascii_lowercase();
        if rule == "*" {
            return true;
        }
        let rule = match rule.rsplit_once(':') {
            Some((name, value)) if value.parse::<u16>() == Ok(port) => name,
            Some(_) => return false,
            None => &rule,
        };
        if let Some((net, bits)) = rule.split_once('/') {
            return match (ip, net.parse::<Ipv4Addr>(), bits.parse::<u32>()) {
                (Some(ip), Ok(net), Ok(bits)) => {
                    (u32::from(ip) ^ u32::from(net)).leading_zeros() >= bits
                }
                _ => false,
            };
        }
        let name = rule.strip_prefix("*.").unwrap_or(rule).trim_matches('.');
        !name.is_empty()
            && (host == name
                || (ip.is_none()
                    && host
                        .strip_suffix(name)
                        .is_some_and(|prefix| prefix.ends_with('.'))))
    })
}

impl Proxy {
    pub(super) fn for_gateway(host: &str, port: u16) -> Result<Option<Self>> {
        let exclusions = first_env(&["no_proxy", "NO_PROXY"])?;
        if bypass(host, port, exclusions.as_deref().unwrap_or("")) {
            return Ok(None);
        }
        first_env(&["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"])?
            .map(|value| Self::parse(value.trim()))
            .transpose()
    }

    fn parse(value: &str) -> Result<Self> {
        let uri = if value.contains("://") {
            url::Url::parse(value)
        } else {
            url::Url::parse(&format!("http://{value}"))
        }
        .context("invalid HTTP proxy URL")?;
        ensure!(
            uri.scheme() == "http",
            "the VPN client requires a plain HTTP CONNECT proxy"
        );
        ensure!(
            uri.username().is_empty() && uri.password().is_none(),
            "authenticated HTTP proxies are unsupported"
        );
        ensure!(
            uri.path() == "/" && uri.query().is_none() && uri.fragment().is_none(),
            "unexpected path, query, or fragment in proxy URL"
        );
        let host = uri
            .host_str()
            .context("missing HTTP proxy host")?
            .to_owned();
        let port = uri
            .port_or_known_default()
            .context("missing HTTP proxy port")?;
        ensure!(port != 0, "invalid HTTP proxy port");
        Ok(Self { host, port })
    }
}

/// Keep the buffered reader for TLS so that bytes following the CONNECT
/// response are preserved. The caller's TCP / TLS connection timeout covers
/// the entire exchange.
pub(super) async fn establish(
    stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    authority: &str,
) -> Result<()> {
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut limited = stream.take(16 * 1024);
    let mut head = Vec::new();
    loop {
        let length = limited.read_until(b'\n', &mut head).await?;
        ensure!(
            length >= 2 && head.ends_with(b"\r\n"),
            "invalid or overlong HTTP proxy response"
        );
        if length == 2 {
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut headers);
            ensure!(
                response.parse(&head)?.is_complete(),
                "incomplete HTTP proxy response"
            );
            let status = response.code.context("missing HTTP proxy status")?;
            if (100..200).contains(&status) {
                head.clear();
                continue;
            }
            ensure!(
                (200..300).contains(&status),
                "HTTP proxy refused CONNECT (status {status})"
            );
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[test]
    fn proxy_rules_match_whole_domains_ips_cidrs_and_optional_ports() {
        for (host, port, list, expected) in [
            ("LOCALHOST.", 443, "", true),
            ("127.5.4.3", 443, "", true),
            ("vpn.example.org", 8443, ".example.org:8443", true),
            ("vpn.example.org", 443, ".example.org:8443", false),
            ("notexample.org", 443, "example.org", false),
            ("10.42.1.1", 443, "10.42.0.0/16", true),
            ("10.2.1.1", 443, "10.42.0.0/16", false),
            ("corp.example", 443, "*", true),
        ] {
            assert_eq!(bypass(host, port, list), expected);
        }
        let proxy = Proxy::parse("http://proxy.example:3128/").unwrap();
        assert_eq!((proxy.host.as_str(), proxy.port), ("proxy.example", 3128));
        assert!(Proxy::parse("socks5://p:1080").is_err());
        let error = Proxy::parse("http://user:secret@p/")
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("secret"));
    }

    #[tokio::test]
    async fn connect_preserves_tunnel_bytes_and_uses_the_vpn_authority() {
        let (client, proxy) = tokio::io::duplex(512);
        let mut proxy = BufReader::new(proxy);
        let server = tokio::spawn(async move {
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                assert_ne!(proxy.read_until(b'\n', &mut req).await.unwrap(), 0);
            }
            assert_eq!(
                req,
                b"CONNECT vpn.example:8443 HTTP/1.1\r\nHost: vpn.example:8443\r\n\r\n"
            );
            proxy
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nnext")
                .await
                .unwrap();
        });
        let mut socket = BufReader::new(client);
        establish(&mut socket, "vpn.example:8443").await.unwrap();
        let mut next = [0; 4];
        socket.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"next");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_proxy_failure_even_if_headers_contain_200() {
        let (client, mut proxy) = tokio::io::duplex(512);
        proxy
            .write_all(b"HTTP/1.1 407 Authentication required\r\nX-Code: 200\r\n\r\n")
            .await
            .unwrap();
        let error = establish(&mut BufReader::new(client), "vpn.example:443")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("407"));
    }
}
