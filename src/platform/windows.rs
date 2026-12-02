use std::future::poll_fn;
use std::io;
use std::net::Ipv4Addr;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;

use anyhow::{Context, Result, ensure};
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, GetLastError, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
    DeleteIpForwardEntry2, GetBestRoute2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    SetInterfaceDnsSettings,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, NlroManual, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::core::GUID;

use super::{DnsSettings, Routes};

pub struct Adapter {
    // Drop the routes while the interface and its index still exist.
    routes: OwnedRoutes,
    device: AsyncDevice,
    dns_interface: Option<GUID>,
}

impl Adapter {
    pub fn open(
        gateway: Ipv4Addr,
        local: Ipv4Addr,
        _peer: Ipv4Addr,
        mtu: u16,
        routes: &[(Ipv4Addr, u8)],
        dns: &DnsSettings,
    ) -> Result<Self> {
        ensure!(local != gateway, "VPN assigned the outer gateway's address");
        let plan = Routes::new(gateway, routes)?;
        let mut installed = OwnedRoutes::default();
        if plan.protect_gateway {
            // Capture the current path before creating the adapter or any VPN routes.
            installed.protect_gateway(gateway)?;
        }

        // Never load an elevated process's driver from the caller's working directory.
        let dll = std::env::current_exe()?.with_file_name("wintun.dll");
        ensure!(
            dll.is_file(),
            "install the matching Wintun DLL at {}",
            dll.display()
        );
        let device = DeviceBuilder::new()
            // Leave the name unassigned so tun-rs creates a fresh adapter per session.
            .description("openfortivpn")
            .wintun_file(
                dll.to_str()
                    .context("invalid Unicode in Wintun DLL path")?
                    .to_owned(),
            )
            // Wintun exchanges IP packets directly. A destination here would install an
            // unconditional default route even in split-tunnel or --no-routes mode.
            .ipv4(local, 32, None)
            .mtu_v4(mtu)
            .metric(1)
            .enable(true)
            .build_async()
            .context("create Wintun adapter (run as Administrator and check DLL architecture)")?;

        let mut adapter = Self {
            routes: installed,
            device,
            dns_interface: None,
        };
        let index = adapter.device.if_index()?;
        for (addr, len) in plan.networks {
            let row = route(index, addr, len, sockaddr(Ipv4Addr::UNSPECIFIED));
            adapter
                .routes
                .add(row)
                .with_context(|| format!("install VPN route {addr}/{len}"))?;
        }
        if !dns.servers.is_empty() || !dns.domains.is_empty() {
            let luid = adapter.device.if_luid()?;
            let mut guid = GUID::default();
            // SAFETY: both arguments refer to valid, live buffers.
            check_status(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
            adapter.dns_interface = Some(guid);
            set_dns(guid, dns).context("set DNS on Wintun adapter")?;
        }
        Ok(adapter)
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| self.device.poll_recv(cx, buf)).await
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.device.send(packet).await? != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short Wintun packet write",
            ));
        }
        Ok(())
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        if let Some(guid) = self.dns_interface
            && let Err(error) = set_dns(guid, &DnsSettings::default())
        {
            eprintln!("could not clear Wintun DNS settings: {error}");
        }
    }
}

fn check_status(status: u32) -> io::Result<()> {
    match status {
        NO_ERROR => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn set_dns(guid: GUID, dns: &DnsSettings) -> io::Result<()> {
    let servers = dns
        .servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut servers: Vec<u16> = servers.encode_utf16().chain(Some(0)).collect();
    let mut domains: Vec<u16> = dns
        .domains
        .join(",")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // Both fields are scoped to our newly created interface. Empty strings restore automatic DNS.
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST),
        NameServer: servers.as_mut_ptr(),
        SearchList: domains.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: both fields point to NUL-terminated UTF-16 buffers valid throughout this call.
    check_status(unsafe { SetInterfaceDnsSettings(guid, &settings) })
}

fn sockaddr(addr: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.octets()),
                },
            },
            ..Default::default()
        },
    }
}

fn best_route(addr: Ipv4Addr) -> io::Result<MIB_IPFORWARD_ROW2> {
    let mut best = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    // SAFETY: both output buffers are writable and the destination is a live IPv4 address.
    let status = unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            &sockaddr(addr),
            0,
            &mut best,
            &mut source,
        )
    };
    check_status(status)?;
    Ok(best)
}

fn route(index: u32, address: Ipv4Addr, len: u8, next_hop: SOCKADDR_INET) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: row is an initialized, writable Windows route structure.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sockaddr(address);
    row.DestinationPrefix.PrefixLength = len;
    row.SitePrefixLength = 0;
    row.NextHop = next_hop;
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.Origin = NlroManual;
    row
}

// The external /32 outlives the adapter if left in the routing table. Hold a per-gateway
// lease so a second session cannot borrow that row and then lose it during our teardown.
#[derive(Default)]
struct OwnedRoutes {
    rows: Vec<MIB_IPFORWARD_ROW2>,
    gateway_lease: Option<OwnedHandle>,
}

impl OwnedRoutes {
    fn protect_gateway(&mut self, gateway: Ipv4Addr) -> Result<()> {
        let name: Vec<_> = format!("Global\\openfortivpn-route-{gateway}\0")
            .encode_utf16()
            .collect();
        // SAFETY: name is NUL-terminated. The new handle is transferred to OwnedHandle below.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        // SAFETY: called immediately after CreateMutexW on this thread.
        let status = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(io::Error::from_raw_os_error(status as i32))
                .context("reserve gateway route");
        }
        // SAFETY: CreateMutexW returned an owned, non-null handle.
        self.gateway_lease = Some(unsafe { OwnedHandle::from_raw_handle(handle) });
        ensure!(
            status != ERROR_ALREADY_EXISTS,
            "another tunnel is managing routes for {gateway}"
        );

        let best = best_route(gateway).context("look up the active route to the VPN gateway")?;
        if best.DestinationPrefix.PrefixLength < 32 {
            self.add(route(best.InterfaceIndex, gateway, 32, best.NextHop))
                .context("protect the TLS connection's route")?;
        }
        Ok(())
    }

    fn add(&mut self, row: MIB_IPFORWARD_ROW2) -> io::Result<()> {
        // SAFETY: row contains an initialized IPv4 destination and next hop.
        match unsafe { CreateIpForwardEntry2(&row) } {
            NO_ERROR => self.rows.push(row),
            ERROR_OBJECT_ALREADY_EXISTS => {}
            status => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        Ok(())
    }
}

impl Drop for OwnedRoutes {
    fn drop(&mut self) {
        // Remove the external /32 last, after all VPN prefixes that cover it.
        for row in self.rows.iter().rev() {
            // SAFETY: only rows successfully created by this instance are recorded.
            let status = unsafe { DeleteIpForwardEntry2(row) };
            if status != NO_ERROR && status != ERROR_NOT_FOUND {
                eprintln!(
                    "could not remove VPN route: {}",
                    io::Error::from_raw_os_error(status as i32)
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, UdpSocket};
    use std::time::Duration;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeInterfaceDnsSettings, GetInterfaceDnsSettings,
    };

    fn check_interface_dns(guid: GUID, server: Ipv4Addr, domain: &str) -> Result<()> {
        let mut settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            ..Default::default()
        };
        // SAFETY: the OS writes a settings struct containing its own NUL-terminated strings.
        check_status(unsafe { GetInterfaceDnsSettings(guid, &mut settings) })?;
        let matches = |text: *const u16, expected: &str| {
            !text.is_null()
                && expected
                    .encode_utf16()
                    .chain(Some(0))
                    .enumerate()
                    .all(|(i, c)| {
                        // SAFETY: iteration stops on the first mismatch or the terminating NUL.
                        unsafe { *text.add(i) == c }
                    })
        };
        let valid = matches(settings.NameServer, &server.to_string())
            && matches(settings.SearchList, domain);
        // SAFETY: GetInterfaceDnsSettings successfully initialized these allocations.
        unsafe { FreeInterfaceDnsSettings(&mut settings) };
        ensure!(
            valid,
            "Windows did not report the configured VPN DNS server and search list"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires elevation and the official wintun.dll beside the test executable"]
    async fn wintun_adapter_smoke() -> Result<()> {
        let local = Ipv4Addr::new(192, 0, 2, 17);
        let gateway = Ipv4Addr::new(198, 51, 100, 7);
        let remote = Ipv4Addr::new(198, 51, 100, 10);
        let old_route = best_route(gateway)?;
        let adapter = Adapter::open(
            gateway,
            local,
            Ipv4Addr::UNSPECIFIED,
            1400,
            &[(remote, 24)],
            &DnsSettings {
                servers: vec![remote],
                domains: vec!["vpn.example".into()],
            },
        )?;
        let index = adapter.device.if_index()?;
        check_interface_dns(adapter.dns_interface.unwrap(), remote, "vpn.example")?;
        assert!(adapter.device.addresses()?.contains(&IpAddr::V4(local)));
        assert_eq!(adapter.device.mtu()?, 1400);
        assert_eq!(best_route(remote)?.InterfaceIndex, index);
        let protected = best_route(gateway)?;
        assert_eq!(protected.InterfaceIndex, old_route.InterfaceIndex);
        assert_eq!(protected.DestinationPrefix.PrefixLength, 32);

        let socket = UdpSocket::bind((local, 0))?;
        let payload = b"openfortivpn-wintun-smoke";
        socket.send_to(payload, (remote, 39247))?;
        let mut buf = [0; 2048];
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let len = adapter.recv(&mut buf).await?;
                if buf[..len].ends_with(payload) {
                    assert_eq!(&buf[16..20], &remote.octets());
                    return Ok::<_, io::Error>(());
                }
            }
        })
        .await??;

        drop(socket);
        drop(adapter);
        assert_ne!(best_route(remote)?.InterfaceIndex, index);
        let restored = best_route(gateway)?;
        assert_eq!(
            restored.DestinationPrefix.PrefixLength,
            old_route.DestinationPrefix.PrefixLength
        );
        assert_eq!(restored.InterfaceIndex, old_route.InterfaceIndex);
        Ok(())
    }
}
