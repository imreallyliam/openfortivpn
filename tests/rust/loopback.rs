// SPDX-License-Identifier: GPL-3.0-or-later
//! A FortiGate-shaped TLS peer. The peer builds its own wire records so a
//! matching encoder/decoder bug in the client cannot make the test pass.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::{TlsAcceptor, rustls, server::TlsStream};

use crate::{cli::Config, gateway, ppp};

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const DNS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
const XML: &str = r#"<sslvpn-tunnel><assigned-addr ipv4="192.0.2.1"/>
<dns ip="192.0.2.53"/><split-tunnel-info><addr ip="192.0.2.0" mask="255.255.255.0"/>
</split-tunnel-info></sslvpn-tunnel>"#;
const BODY: &[u8] = b"tunnel test";
const PEER_PORT: u16 = 39393;
type Socket = BufReader<TlsStream<TcpStream>>;

struct Gateway {
    listener: TcpListener,
    tls: TlsAcceptor,
    ca: tempfile::NamedTempFile,
    fingerprint: String,
}

impl Gateway {
    async fn new() -> Result<Self> {
        let mut params = CertificateParams::new(Vec::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca = tempfile::NamedTempFile::new()?;
        std::fs::write(ca.path(), params.self_signed(&ca_key)?.pem())?;
        let issuer = Issuer::new(params, ca_key);
        let key = KeyPair::generate()?;
        let cert = CertificateParams::new(vec!["127.0.0.1".into()])?.signed_by(&key, &issuer)?;
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
        Ok(Self {
            listener: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?,
            tls: Arc::new(tls).into(),
            ca,
            fingerprint: format!("{:x}", Sha256::digest(cert.der().as_ref())),
        })
    }

    fn config(&self) -> Result<Config> {
        Config::from_args(&[
            "vpn",
            &self.listener.local_addr()?.to_string(),
            "-u",
            "tester",
            "-p",
            "p&=+",
            "--ca-file",
            self.ca.path().to_str().context("invalid temporary path")?,
            "--no-dns",
        ])
    }

    async fn accept(&self) -> Result<Socket> {
        let (tcp, _) = self.listener.accept().await?;
        Ok(BufReader::new(self.tls.accept(tcp).await?))
    }

    async fn login(&self) -> Result<Socket> {
        let mut login = self.accept().await?;
        let form = request(&mut login, "POST /remote/logincheck", false).await?;
        let fields: HashMap<_, _> = form_urlencoded::parse(&form).collect();
        assert_eq!(fields["username"], "tester");
        assert_eq!(fields["credential"], "p&=+");
        reply(
            &mut login,
            "Set-Cookie: SVPNCOOKIE=loopback==; path=/; Secure\r\n",
            "ret=1",
        )
        .await?;
        Ok(login)
    }

    async fn logout(&self) -> Result<()> {
        let mut logout = self.accept().await?;
        request(&mut logout, "GET /remote/logout", true).await?;
        reply(&mut logout, "", "").await
    }

    async fn saml_login(&self) -> Result<Socket> {
        let mut socket = self.accept().await?;
        let body = request(&mut socket, "GET /remote/saml/auth_id?id=saml-test", false).await?;
        assert!(body.is_empty());
        // FortiGate pads hexadecimal chunk sizes with spaces on SAML responses.
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: SVPNCOOKIE=loopback==; path=/; Secure\r\n\r\n5   \r\nret=1\r\n0\r\n\r\n")
            .await?;
        socket.flush().await?;
        Ok(socket)
    }

    async fn serve(&self, port: u16) -> Result<()> {
        let mut login = self.login().await?;
        request(&mut login, "GET /remote/index", true).await?;
        login
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /portal\r\nContent-Length: 0\r\n\r\n")
            .await?;
        login.flush().await?;
        // The gateway silently expires the keepalive before the second allocation
        // probe. The next connection must continue allocation with the same cookie.
        login.shutdown().await?;
        drop(login);
        let mut allocation = self.accept().await?;
        request(&mut allocation, "GET /remote/fortisslvpn", true).await?;
        reply(&mut allocation, "", "").await?;
        drop(allocation);

        self.serve_tunnel(port).await
    }

    async fn serve_tunnel(&self, port: u16) -> Result<()> {
        let mut tunnel = self.accept().await?;
        request(&mut tunnel, "GET /remote/fortisslvpn_xml", true).await?;
        reply(&mut tunnel, "", XML).await?;
        request(&mut tunnel, "GET /remote/sslvpn-tunnel", true).await?;
        negotiate(&mut tunnel, 0xc021, &[]).await?;
        negotiate(&mut tunnel, 0x8021, &[3, 6, 192, 0, 2, 2]).await?;

        let mut incoming = vec![0x00, 0x21];
        incoming.extend(datagram(PEER, PEER_PORT, CLIENT, port));
        send(&mut tunnel, &incoming).await?;
        let response = read(&mut tunnel).await?;
        ensure!(response.starts_with(&[0, 0x21]), "expected IPv4 reply");
        let ip = &response[2..];
        assert_eq!(&ip[12..16], &CLIENT.octets());
        assert_eq!(&ip[16..20], &PEER.octets());
        assert_eq!(ip[9], 17);
        let udp = &ip[usize::from(ip[0] & 15) * 4..];
        assert_eq!(&udp[0..2], &port.to_be_bytes());
        assert_eq!(&udp[2..4], &PEER_PORT.to_be_bytes());
        assert_eq!(&udp[8..], BODY);
        send(&mut tunnel, &[0xc0, 0x21, 5, 10, 0, 4]).await?;
        assert_eq!(read(&mut tunnel).await?, [0xc0, 0x21, 6, 10, 0, 4]);

        self.logout().await
    }
}

async fn request(stream: &mut Socket, expected: &str, authenticated: bool) -> Result<Vec<u8>> {
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    assert_eq!(line, format!("{expected} HTTP/1.1\r\n"));
    let mut size = 0;
    let mut has_cookie = false;
    loop {
        line.clear();
        ensure!(
            stream.read_line(&mut line).await? > 0,
            "incomplete HTTP headers"
        );
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.trim_end().split_once(':').context("invalid header")?;
        if name.eq_ignore_ascii_case("content-length") {
            size = value.trim().parse()?;
        }
        if name.eq_ignore_ascii_case("cookie") {
            assert_eq!(value.trim(), "SVPNCOOKIE=loopback==");
            has_cookie = true;
        }
    }
    assert_eq!(has_cookie, authenticated);
    let mut body = vec![0; size];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

async fn reply(stream: &mut Socket, headers: &str, body: &str) -> Result<()> {
    reply_with_status(stream, "200 OK", headers, body).await
}

async fn reply_with_status(
    stream: &mut Socket,
    status: &str,
    headers: &str,
    body: &str,
) -> Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn read(stream: &mut Socket) -> Result<Vec<u8>> {
    let total = stream.read_u16().await?;
    assert_eq!(stream.read_u16().await?, 0x5050);
    let size = stream.read_u16().await?;
    assert_eq!(usize::from(total), usize::from(size) + 6);
    let mut bytes = vec![0; usize::from(size)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn send(stream: &mut Socket, bytes: &[u8]) -> Result<()> {
    let size = u16::try_from(bytes.len())?;
    stream.write_u16(size + 6).await?;
    stream.write_u16(0x5050).await?;
    stream.write_u16(size).await?;
    stream.write_all(bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn negotiate(stream: &mut Socket, protocol: u16, options: &[u8]) -> Result<()> {
    let mut request = read(stream).await?;
    assert_eq!(&request[..2], &protocol.to_be_bytes());
    assert_eq!(request[2], 1);
    request[2] = 2;
    send(stream, &request).await?;
    let mut peer_request = protocol.to_be_bytes().to_vec();
    peer_request.extend([1, 42, 0, (4 + options.len()) as u8]);
    peer_request.extend(options);
    send(stream, &peer_request).await?;
    peer_request[2] = 2;
    assert_eq!(read(stream).await?, peer_request);
    Ok(())
}

// Construct a valid IPv4/UDP datagram that can also be delivered through an
// actual TUN adapter to a local UDP socket in the privileged smoke test.
fn datagram(src: Ipv4Addr, from: u16, dst: Ipv4Addr, to: u16) -> Vec<u8> {
    let mut ip = vec![
        0x45,
        0,
        0,
        (28 + BODY.len()) as u8,
        0,
        0,
        0,
        0,
        64,
        17,
        0,
        0,
    ];
    ip.extend(src.octets());
    ip.extend(dst.octets());
    let sum: u32 = ip
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u32::from(u16::from_be_bytes(*p)))
        .sum();
    let checksum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    ip.extend(from.to_be_bytes());
    ip.extend(to.to_be_bytes());
    ip.extend(((8 + BODY.len()) as u16).to_be_bytes());
    ip.extend([0; 2]);
    ip.extend(BODY);
    ip
}

async fn memory_tunnel(
    mut stream: gateway::TunnelStream,
    network: gateway::NetworkConfig,
    port: u16,
) -> Result<()> {
    assert_eq!(network.gateway, Ipv4Addr::LOCALHOST);
    assert_eq!(network.address, Some(CLIENT));
    assert_eq!(network.routes, [(Ipv4Addr::new(192, 0, 2, 0), 24)]);
    assert_eq!(network.dns, [DNS]);
    let mut link = ppp::Ppp::new(network.address, false);
    ppp::write_record(&mut stream, &link.start()).await?;
    loop {
        let frame = ppp::read_record(&mut stream).await?;
        for event in link.receive(&frame)? {
            match event {
                ppp::Event::Send(frame) => ppp::write_record(&mut stream, &frame).await?,
                ppp::Event::Up { address, peer, .. } => assert_eq!((address, peer), (CLIENT, PEER)),
                ppp::Event::Ipv4(packet) => {
                    assert_eq!(packet, datagram(PEER, PEER_PORT, CLIENT, port));
                    ppp::write_record(
                        &mut stream,
                        &link.ipv4(&datagram(CLIENT, port, PEER, PEER_PORT))?,
                    )
                    .await?;
                }
                ppp::Event::Closed => return Ok(()),
            }
        }
    }
}

#[tokio::test]
async fn authenticated_tunnel_round_trip() -> Result<()> {
    let mock = Gateway::new().await?;
    round_trip(&mock, &mock.config()?).await
}

#[tokio::test]
async fn saml_login_accepts_padded_chunk_sizes() -> Result<()> {
    let mock = Gateway::new().await?;
    let mut config = mock.config()?;
    config.saml_session_id = Some("saml-test".into());
    let server = async {
        let _socket = mock.saml_login().await?;
        // Verify the resulting session sends its cookie on a subsequent request.
        mock.logout().await
    };
    let client = async {
        let session = gateway::login(&config).await?;
        session.logout().await
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn saml_tunnel_survives_disabled_web_portal() -> Result<()> {
    for status in ["401 Unauthorized", "403 Forbidden"] {
        let mock = Gateway::new().await?;
        let mut config = mock.config()?;
        config.saml_session_id = Some("saml-test".into());
        let server = async {
            let mut socket = mock.saml_login().await?;
            for path in ["GET /remote/index", "GET /remote/fortisslvpn"] {
                request(&mut socket, path, true).await?;
                reply_with_status(&mut socket, status, "", "Web portal disabled").await?;
            }
            drop(socket);
            mock.serve_tunnel(39394).await
        };
        let client = async {
            let mut session = gateway::login(&config).await?;
            let (stream, network) = session.establish().await?;
            memory_tunnel(stream, network, 39394).await?;
            session.logout().await
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::try_join!(server, client)
        })
        .await??;
    }
    Ok(())
}

async fn expect_no_further_request(socket: &mut Socket) -> Result<()> {
    let mut byte = [0];
    match socket.read(&mut byte).await {
        Ok(0) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        result => anyhow::bail!("client sent a request after access was denied: {result:?}"),
    }
}

#[tokio::test]
async fn disabled_web_portal_does_not_hide_tunnel_configuration_denial() -> Result<()> {
    let mock = Gateway::new().await?;
    let config = mock.config()?;
    let server = async {
        let mut socket = mock.login().await?;
        for path in ["GET /remote/index", "GET /remote/fortisslvpn"] {
            request(&mut socket, path, true).await?;
            reply_with_status(&mut socket, "403 Forbidden", "", "Web portal disabled").await?;
        }
        drop(socket);
        let mut socket = mock.accept().await?;
        request(&mut socket, "GET /remote/fortisslvpn_xml", true).await?;
        reply_with_status(&mut socket, "403 Forbidden", "", "Tunnel access denied").await?;
        expect_no_further_request(&mut socket).await
    };
    let client = async {
        let mut session = gateway::login(&config).await?;
        let error = session
            .establish()
            .await
            .err()
            .context("accepted denied tunnel")?;
        let message = format!("{error:#}");
        ensure!(message.contains("GET /remote/fortisslvpn_xml"), "{message}");
        ensure!(message.contains("gateway returned HTTP 403"), "{message}");
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn allocation_still_rejects_explicit_permission_denial() -> Result<()> {
    let mock = Gateway::new().await?;
    let config = mock.config()?;
    let server = async {
        let mut socket = mock.login().await?;
        request(&mut socket, "GET /remote/index", true).await?;
        reply_with_status(
            &mut socket,
            "403 Forbidden",
            "",
            "<!--sslvpnerrmsgkey=sslvpn_login_permission_denied-->",
        )
        .await?;
        expect_no_further_request(&mut socket).await
    };
    let client = async {
        let mut session = gateway::login(&config).await?;
        let error = session
            .establish()
            .await
            .err()
            .context("accepted denied allocation")?;
        let message = format!("{error:#}");
        ensure!(message.contains("GET /remote/index"), "{message}");
        ensure!(message.contains("VPN access denied"), "{message}");
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn trusted_leaf_fingerprint_allows_private_gateway() -> Result<()> {
    let mock = Gateway::new().await?;
    let mut config = mock.config()?;
    config.ca_file = None;
    config.trusted_certs = vec![mock.fingerprint.clone()];
    round_trip(&mock, &config).await
}

async fn round_trip(mock: &Gateway, config: &Config) -> Result<()> {
    let client = async {
        let mut session = gateway::login(config).await?;
        let (stream, network) = session.establish().await?;
        memory_tunnel(stream, network, 39394).await?;
        session.logout().await
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(mock.serve(39394), client)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn rejects_untrusted_gateway_before_authentication() -> Result<()> {
    let mock = Gateway::new().await?;
    let mut config = mock.config()?;
    let other_gateway = Gateway::new().await?;
    config.ca_file = Some(other_gateway.ca.path().to_owned());
    assert_rejected(&mock, &config).await?;
    config.trusted_certs = vec![other_gateway.fingerprint.clone()];
    assert_rejected(&mock, &config).await
}

async fn assert_rejected(mock: &Gateway, config: &Config) -> Result<()> {
    let server = async {
        ensure!(
            mock.accept().await.is_err(),
            "server accepted untrusted TLS session"
        );
        Ok(())
    };
    let client = async {
        let err = gateway::login(config)
            .await
            .err()
            .context("accepted an untrusted gateway")?;
        ensure!(
            format!("{err:#}").to_lowercase().contains("certificate"),
            "unexpected error: {err:#}"
        );
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server, client)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn shutdown_during_allocation_logs_out() -> Result<()> {
    let mock = Gateway::new().await?;
    let config = mock.config()?;
    let (interrupt, interrupted) = tokio::sync::oneshot::channel();
    let server = async {
        let mut socket = mock.login().await?;
        request(&mut socket, "GET /remote/index", true).await?;
        // Withhold the allocation response: logout must use a fresh connection.
        interrupt.send(()).expect("client still running");
        mock.logout().await
    };
    let shutdown = async { interrupted.await.map_err(std::io::Error::other) };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(server, crate::run_until(config, shutdown))
    })
    .await??;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a real TUN adapter, network configuration privileges and the free 192.0.2.0/24 test network"]
async fn native_adapter_udp_round_trip() -> Result<()> {
    let mock = Gateway::new().await?;
    let config = mock.config()?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    let port = socket.local_addr()?.port();
    let echo = async {
        let mut payload = [0; 128];
        let (length, peer) = socket.recv_from(&mut payload).await?;
        assert_eq!(peer, SocketAddr::from((PEER, PEER_PORT)));
        assert_eq!(&payload[..length], BODY);
        socket.send_to(&payload[..length], peer).await?;
        Ok(())
    };
    let client = crate::run_until(config, std::future::pending());
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::try_join!(mock.serve(port), client, echo)
    })
    .await??;
    Ok(())
}
