// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Adapter, DnsSettings, op};
use anyhow::{Context, Result};
use std::net::Ipv4Addr;

fn add_route(adapter: &mut Adapter, args: &[&str]) -> Result<()> {
    let mut add = op("ip", &["-4", "route", "add"])?;
    let mut del = op("ip", &["-4", "route", "del"])?;
    add.command.args(args);
    del.command.args(args);
    adapter.apply(add, del)
}

pub(super) fn protect_gateway(adapter: &mut Adapter, gateway: Ipv4Addr) -> Result<()> {
    let host = gateway.to_string();
    let cidr = format!("{host}/32");
    if !op("ip", &["-4", "route", "show", "exact", &cidr])?
        .run()?
        .trim()
        .is_empty()
    {
        // An existing host route already takes precedence over VPN prefixes.
        return Ok(());
    }
    let route = op("ip", &["-4", "route", "get", &host])?.run()?;
    let fields: Vec<_> = route.split_whitespace().collect();
    let field = |name: &str| fields.windows(2).find(|w| w[0] == name).map(|w| w[1]);
    let dev = field("dev").context("gateway route is missing its interface")?;
    match field("via") {
        Some(hop) => add_route(adapter, &[&cidr, "via", hop, "dev", dev]),
        None => add_route(adapter, &[&cidr, "dev", dev]),
    }
}

pub(super) fn add_network(adapter: &mut Adapter, cidr: &str, interface: &str) -> Result<()> {
    add_route(adapter, &[cidr, "dev", interface])
}

pub(super) fn set_dns(
    adapter: &mut Adapter,
    interface: &str,
    _: Ipv4Addr,
    dns: &DnsSettings,
) -> Result<()> {
    let resolved = (|| -> Result<()> {
        let mut domains = op("resolvectl", &["domain", interface])?;
        if !dns.servers.is_empty() {
            domains.command.arg("~.");
        }
        domains.command.args(&dns.domains);
        let revert = op("resolvectl", &["revert", interface])?;
        if dns.servers.is_empty() {
            return adapter.apply(domains, revert);
        }
        let mut set = op("resolvectl", &["dns", interface])?;
        set.command
            .args(dns.servers.iter().map(ToString::to_string));
        adapter.apply(set, revert)?;
        domains.run()?;
        Ok(())
    })();
    if let Err(resolved_error) = resolved {
        let mut set = op("resolvconf", &["-a", interface])
            .with_context(|| format!("no usable DNS manager (resolvectl: {resolved_error:#})"))?;
        let mut profile = dns
            .servers
            .iter()
            .map(|addr| format!("nameserver {addr}\n"))
            .collect::<String>();
        if !dns.domains.is_empty() {
            profile.push_str(&format!("search {}\n", dns.domains.join(" ")));
        }
        set.input = Some(profile);
        return adapter.apply(set, op("resolvconf", &["-d", interface])?);
    }
    Ok(())
}
