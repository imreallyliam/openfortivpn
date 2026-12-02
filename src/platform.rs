#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix::Adapter;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Adapter;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
compile_error!(
    "The Rust tunnel currently supports Windows, Linux and macOS. See the README for the legacy Unix build."
);

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use anyhow::{Result, ensure};

#[derive(Default)]
pub struct DnsSettings {
    pub servers: Vec<Ipv4Addr>,
    pub domains: Vec<String>,
}

struct Routes {
    networks: Vec<(Ipv4Addr, u8)>,
    protect_gateway: bool,
}

impl Routes {
    fn new(gateway: Ipv4Addr, routes: &[(Ipv4Addr, u8)]) -> Result<Self> {
        let mut networks = BTreeSet::new();
        let mut protect_gateway = false;
        for &(address, prefix) in routes {
            ensure!(prefix <= 32, "invalid IPv4 route prefix /{prefix}");
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let network = Ipv4Addr::from(u32::from(address) & mask);
            if network == gateway && prefix == 32 {
                continue;
            }
            protect_gateway |= network == Ipv4Addr::from(u32::from(gateway) & mask);
            if prefix == 0 {
                // Preserve the physical default, including changes made by DHCP.
                networks.extend([(Ipv4Addr::UNSPECIFIED, 1), (Ipv4Addr::new(128, 0, 0, 0), 1)]);
            } else {
                networks.insert((network, prefix));
            }
        }
        Ok(Self {
            networks: networks.into_iter().collect(),
            protect_gateway,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_the_transport_route_under_full_and_split_tunnels() {
        let gateway = Ipv4Addr::new(198, 51, 100, 12);
        let vpn = Ipv4Addr::new(10, 1, 2, 3);
        let split = Routes::new(
            gateway,
            &[(vpn, 8), (Ipv4Addr::new(10, 0, 0, 0), 8), (gateway, 32)],
        )
        .unwrap();
        assert!(!split.protect_gateway);
        assert_eq!(split.networks, [(Ipv4Addr::new(10, 0, 0, 0), 8)]);
        let full = Routes::new(gateway, &[(Ipv4Addr::UNSPECIFIED, 0)]).unwrap();
        assert!(full.protect_gateway);
        assert_eq!(
            full.networks,
            [(Ipv4Addr::UNSPECIFIED, 1), (Ipv4Addr::new(128, 0, 0, 0), 1)]
        );
        assert!(
            Routes::new(gateway, &[(gateway, 24)])
                .unwrap()
                .protect_gateway
        );
        assert!(Routes::new(gateway, &[(vpn, 33)]).is_err());
    }
}
