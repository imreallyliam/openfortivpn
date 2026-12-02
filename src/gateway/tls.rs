// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fmt, fs::File, io::BufReader, net::SocketAddrV4, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use tokio::{io::BufReader as AsyncBufReader, net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
        client::{
            WebPkiServerVerifier,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        crypto::{CryptoProvider, ring, verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};

use super::proxy::{self, Proxy};
use crate::cli::Config;

pub type Stream = AsyncBufReader<TlsStream<AsyncBufReader<TcpStream>>>;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

// A pinned leaf is an explicit exception to CA/hostname validation, matching
// trusted-cert in the C client. Both paths still verify the TLS handshake signature.
struct Verifier {
    standard: Option<Arc<WebPkiServerVerifier>>,
    pins: Vec<String>,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateVerifier")
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = format!("{:x}", Sha256::digest(leaf.as_ref()));
        if self.pins.contains(&digest) {
            return Ok(ServerCertVerified::assertion());
        }
        if let Some(standard) = &self.standard {
            return standard.verify_server_cert(leaf, intermediates, name, ocsp, now);
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn pem(path: &Path) -> Result<BufReader<File>> {
    Ok(BufReader::new(
        File::open(path).with_context(|| format!("opening {}", path.display()))?,
    ))
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let chain = rustls_pemfile::certs(&mut pem(path)?).collect::<Result<Vec<_>, _>>()?;
    ensure!(
        !chain.is_empty(),
        "no PEM certificate found in {}",
        path.display()
    );
    Ok(chain)
}

fn connector(cfg: &Config) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if let Some(file) = &cfg.ca_file {
        for cert in certificates(file)? {
            roots.add(cert).context("invalid CA certificate")?;
        }
    }
    let provider = Arc::new(ring::default_provider());
    let standard = if roots.is_empty() {
        ensure!(
            !cfg.trusted_certs.is_empty(),
            "no trusted CA certificates available"
        );
        None
    } else {
        Some(
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()?,
        )
    };
    let verifier = Arc::new(Verifier {
        standard,
        pins: cfg.trusted_certs.clone(),
        provider: provider.clone(),
    });
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let tls = match (&cfg.user_cert, &cfg.user_key) {
        (Some(cert), Some(key)) => {
            let chain = certificates(cert)?;
            let key = rustls_pemfile::private_key(&mut pem(key)?)?
                .context("expected an unencrypted PEM client private key")?;
            builder.with_client_auth_cert(chain, key)?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => bail!("client authentication requires both user-cert and user-key"),
    };
    Ok(TlsConnector::from(Arc::new(tls)))
}

// Remember the exact peer that authenticated. Route protection and all further
// connections (including logout) must refer to the same transport gateway.
pub(super) struct Endpoint {
    pub(super) addr: SocketAddrV4,
    name: ServerName<'static>,
    connector: TlsConnector,
    use_proxy: bool,
    pub(super) authority: String,
    pub(super) user_agent: String,
}

impl Endpoint {
    pub(super) async fn open(cfg: &Config) -> Result<(Self, Stream)> {
        let name = ServerName::try_from(cfg.host.clone()).context("invalid TLS server name")?;
        let connector = connector(cfg)?;
        let proxy = Proxy::for_gateway(&cfg.host, cfg.port)?;
        let (transport_host, transport_port) = match &proxy {
            Some(proxy) => (proxy.host.as_str(), proxy.port),
            None => (cfg.host.as_str(), cfg.port),
        };
        let peers = timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((transport_host, transport_port)),
        )
        .await
        .context("transport endpoint name resolution timed out")??;
        let mut last = None;
        for peer in peers {
            let std::net::SocketAddr::V4(addr) = peer else {
                continue;
            };
            let endpoint = Self {
                addr,
                name: name.clone(),
                connector: connector.clone(),
                use_proxy: proxy.is_some(),
                authority: format!("{}:{}", cfg.host, cfg.port),
                user_agent: cfg.user_agent.clone(),
            };
            match endpoint.connect().await {
                Ok(stream) => return Ok((endpoint, stream)),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("transport endpoint has no IPv4 address")))
    }

    pub(super) async fn connect(&self) -> Result<Stream> {
        timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect(self.addr)
                .await
                .context("connecting to transport endpoint")?;
            tcp.set_nodelay(true)?;
            let mut tcp = AsyncBufReader::new(tcp);
            if self.use_proxy {
                proxy::establish(&mut tcp, &self.authority).await?;
            }
            let tls = self
                .connector
                .connect(self.name.clone(), tcp)
                .await
                .context("TLS handshake with VPN gateway")?;
            Ok(AsyncBufReader::new(tls))
        })
        .await
        .context("VPN gateway connection timed out")?
    }
}
