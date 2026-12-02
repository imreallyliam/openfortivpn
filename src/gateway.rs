// SPDX-License-Identifier: GPL-3.0-or-later
mod auth;
mod http;
mod proxy;
mod routes;
mod tls;

use std::net::Ipv4Addr;

use anyhow::{Context, Result, ensure};

use crate::cli::Config;
use http::Http;
use tls::Endpoint;
pub use tls::Stream as TunnelStream;

#[derive(Debug)]
pub struct NetworkConfig {
    pub gateway: Ipv4Addr,
    pub address: Option<Ipv4Addr>,
    pub routes: Vec<(Ipv4Addr, u8)>,
    pub dns: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
}

fn add_domains(domains: &mut Vec<String>, value: &str) -> Result<()> {
    for name in value.split([';', ',', ' ']).filter(|name| !name.is_empty()) {
        let name = name.strip_suffix('.').unwrap_or(name);
        ensure!(
            !name.is_empty()
                && name.len() <= 253
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                }),
            "invalid VPN DNS search domain"
        );
        let name = name.to_ascii_lowercase();
        if !domains.contains(&name) {
            domains.push(name);
        }
    }
    Ok(())
}

impl NetworkConfig {
    fn parse(bytes: &[u8], gateway: Ipv4Addr) -> Result<Self> {
        let doc = roxmltree::Document::parse(std::str::from_utf8(bytes)?)
            .context("invalid VPN configuration XML")?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("sslvpn-tunnel"),
            "gateway did not return an SSL VPN configuration"
        );
        let mut cfg = Self {
            gateway,
            address: None,
            routes: Vec::new(),
            dns: Vec::new(),
            domains: Vec::new(),
        };
        let mut excluded = Vec::new();
        // Older appliances place these elements directly in the root. Modern
        // ones use separate ipv4 and ipv6 sections with the same element names.
        let ipv4 = root
            .children()
            .find(|n| n.has_tag_name("ipv4"))
            .unwrap_or(root);
        for node in ipv4.children().filter(|n| n.is_element()) {
            if node.has_tag_name("assigned-addr") {
                if let Some(ip) = node.attribute("ipv4") {
                    cfg.address = Some(ip.parse().context("invalid assigned IPv4 address")?);
                }
            } else if node.has_tag_name("dns") {
                if let Some(domain) = node.attribute("domain") {
                    add_domains(&mut cfg.domains, domain)?;
                }
                if let Some(ip) = node.attribute("ip") {
                    let dns: Ipv4Addr = ip.parse().context("invalid VPN DNS address")?;
                    if !dns.is_unspecified() && !cfg.dns.contains(&dns) {
                        cfg.dns.push(dns);
                    }
                }
            } else if node.has_tag_name("split-tunnel-info") {
                let target = match node.attribute("negate") {
                    None | Some("0" | "false") => &mut cfg.routes,
                    Some("1" | "true") => &mut excluded,
                    Some(_) => anyhow::bail!("unrecognized split route negate flag"),
                };
                for entry in node.children().filter(|n| n.has_tag_name("addr")) {
                    let ip = entry
                        .attribute("ip")
                        .context("split route without address")?
                        .parse::<Ipv4Addr>()?;
                    let mask = entry
                        .attribute("mask")
                        .context("split route without mask")?
                        .parse::<Ipv4Addr>()?;
                    let mask = u32::from(mask);
                    ensure!(
                        (!mask) & (!mask).wrapping_add(1) == 0,
                        "non-contiguous split route netmask"
                    );
                    let route = (
                        Ipv4Addr::from(u32::from(ip) & mask),
                        mask.leading_ones() as u8,
                    );
                    target.push(route);
                }
            }
        }
        cfg.routes.sort_unstable();
        cfg.routes.dedup();
        if !excluded.is_empty() {
            cfg.routes = routes::subtract(cfg.routes, excluded)?;
        }
        Ok(cfg)
    }
}

pub struct Session {
    endpoint: Endpoint,
    cookie: String,
    login_stream: Option<TunnelStream>,
}

impl Session {
    pub async fn establish(&mut self) -> Result<(TunnelStream, NetworkConfig)> {
        {
            let mut http = Http::new(&self.endpoint, self.login_stream.take());
            http.allocate(&self.cookie)
                .await
                .context("requesting VPN allocation")?;
        }
        // FortiOS expects a fresh TLS connection after the allocation requests.
        let mut http = Http::new(&self.endpoint, None);
        let res = http
            .request("GET", "/remote/fortisslvpn_xml", Some(&self.cookie), "")
            .await
            .context("GET /remote/fortisslvpn_xml")?;
        res.success().context("GET /remote/fortisslvpn_xml")?;
        let net = NetworkConfig::parse(&res.body, *self.endpoint.addr.ip())?;
        let stream = http.tunnel(&self.cookie).await?;
        Ok((stream, net))
    }

    pub async fn logout(&self) -> Result<()> {
        let mut http = Http::new(&self.endpoint, None);
        let res = http
            .request("GET", "/remote/logout", Some(&self.cookie), "")
            .await?;
        ensure!(
            (200..400).contains(&res.status),
            "gateway logout returned HTTP {}",
            res.status
        );
        Ok(())
    }
}

pub async fn login(cfg: &Config) -> Result<Session> {
    let (endpoint, stream) = Endpoint::open(cfg).await?;
    let mut http = Http::new(&endpoint, Some(stream));
    let cookie = auth::login(&mut http, cfg)
        .await
        .context("authenticating to VPN gateway")?;
    let login_stream = http.into_stream();
    Ok(Session {
        endpoint,
        cookie,
        login_stream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_only_ipv4_split_routes_and_normalizes_their_network() {
        let xml = br#"<sslvpn-tunnel><ipv4><assigned-addr ipv4="10.9.0.1"/><dns ip="10.0.0.53" domain="Corp.Example;dev.corp.example., corp.example"/>
        <split-tunnel-info><addr ip="10.1.2.3" mask="255.255.0.0"/></split-tunnel-info>
        <other><addr ip="0.0.0.0" mask="0.0.0.0"/></other></ipv4>
        <ipv6><split-tunnel-info><addr ipv6="::" prefix-len="1"/></split-tunnel-info></ipv6></sslvpn-tunnel>"#;
        let cfg = NetworkConfig::parse(xml, Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(cfg.routes, [(Ipv4Addr::new(10, 1, 0, 0), 16)]);
        assert_eq!(cfg.dns, [Ipv4Addr::new(10, 0, 0, 53)]);
        assert_eq!(cfg.domains, ["corp.example", "dev.corp.example"]);
    }

    #[test]
    fn rejects_invalid_routes_and_login_pages() {
        for data in [
            &br#"<sslvpn-tunnel><split-tunnel-info><addr ip="10.0.0.0" mask="255.0.255.0"/></split-tunnel-info></sslvpn-tunnel>"#[..],
            br#"<sslvpn-tunnel><dns domain="-x"/></sslvpn-tunnel>"#,
            br#"<sslvpn-tunnel><dns domain="corp&#10;example"/></sslvpn-tunnel>"#,
            b"<html><body>Login</body></html>",
        ] {
            assert!(NetworkConfig::parse(data, Ipv4Addr::LOCALHOST).is_err());
        }
    }
}
