// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Adapter, DnsSettings, Operation, op};
use anyhow::{Context, Result};
use std::net::Ipv4Addr;

fn add_route(adapter: &mut Adapter, args: &[&str]) -> Result<()> {
    let mut add = op("route", &["-n", "add"])?;
    let mut del = op("route", &["-n", "delete"])?;
    add.command.args(args);
    del.command.args(args);
    adapter.apply(add, del)
}

pub(super) fn protect_gateway(adapter: &mut Adapter, gateway: Ipv4Addr) -> Result<()> {
    let host = gateway.to_string();
    let route = op("route", &["-n", "get", "-inet", &host])?.run()?;
    let field = |name: &str| {
        route
            .lines()
            .filter_map(|line| line.trim().split_once(':'))
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.trim())
    };
    let flags = field("flags").unwrap_or("").trim_matches(['<', '>']);
    if flags.split(',').any(|flag| flag == "HOST") && flags.split(',').any(|flag| flag == "STATIC")
    {
        return Ok(());
    }
    if let Some(hop) = field("gateway").and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        add_route(adapter, &["-host", &host, &hop.to_string()])
    } else {
        let interface = field("interface").context("gateway route is missing its interface")?;
        add_route(adapter, &["-host", &host, "-interface", interface])
    }
}

pub(super) fn add_network(adapter: &mut Adapter, cidr: &str, interface: &str) -> Result<()> {
    add_route(adapter, &["-net", cidr, "-interface", interface])
}

fn scutil(script: String) -> Result<Operation> {
    let mut operation = op("scutil", &[])?;
    operation.input = Some(format!("open\n{script}\nclose\n"));
    Ok(operation)
}

pub(super) fn set_dns(
    adapter: &mut Adapter,
    interface: &str,
    local: Ipv4Addr,
    dns: &DnsSettings,
) -> Result<()> {
    // A session-specific service avoids modifying other services' DNS settings.
    let service = format!(
        "State:/Network/Service/openfortivpn-{interface}-{}",
        std::process::id()
    );
    adapter.apply(
        scutil(format!(
            "d.init\nd.add InterfaceName {interface}\nd.add Addresses * {local}\nd.add SubnetMasks * 255.255.255.255\nset {service}/IPv4"
        ))?,
        scutil(format!("remove {service}/IPv4"))?,
    )?;
    let mut script = String::from("d.init\n");
    if !dns.servers.is_empty() {
        let servers = dns
            .servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        script.push_str(&format!("d.add ServerAddresses * {servers}\nd.add SupplementalMatchDomains * \"\"\nd.add SearchOrder # 1\n"));
    }
    if !dns.domains.is_empty() {
        script.push_str(&format!(
            "d.add SearchDomains * {}\n",
            dns.domains.join(" ")
        ));
    }
    script.push_str(&format!("set {service}/DNS"));
    adapter.apply(scutil(script)?, scutil(format!("remove {service}/DNS"))?)
}
