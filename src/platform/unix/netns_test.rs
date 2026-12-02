// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Adapter, op};
use anyhow::{Result, ensure};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::{net::UdpSocket, time::timeout};
use tun_rs::DeviceBuilder;

/// Run in a fresh namespace with `unshare -Urn` (or `sudo unshare -n`).
#[tokio::test]
#[ignore = "requires a fresh Linux network namespace and /dev/net/tun"]
async fn linux_packet_roundtrip_and_route_cleanup() -> Result<()> {
    let links = op("ip", &["-o", "link", "show"])?.run()?;
    ensure!(
        links.lines().count() == 1
            && links.contains(": lo: ")
            && op("ip", &["-4", "route", "show"])?.run()?.trim().is_empty(),
        "run this test inside a fresh network namespace"
    );
    let _uplink = DeviceBuilder::new()
        .name("ofv-test-uplink")
        .ipv4("192.0.2.1", 24, None)
        .build_sync()?;
    op(
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            "192.0.2.2",
            "dev",
            "ofv-test-uplink",
        ],
    )?
    .run()?;
    let routes = || op("ip", &["-4", "route", "show"])?.run();
    let before = routes()?;
    let gateway = "198.51.100.23".parse()?;
    let local = "10.17.0.1".parse()?;
    let peer = "10.17.0.2".parse()?;
    let full_tunnel = [(Ipv4Addr::UNSPECIFIED, 0)];
    let adapter = Adapter::open(
        gateway,
        local,
        peer,
        1400,
        &full_tunnel,
        &Default::default(),
    )?;
    let outer_route = op("ip", &["-4", "route", "get", &gateway.to_string()])?.run()?;
    assert!(outer_route.contains("via 192.0.2.2 dev ofv-test-uplink"));
    assert!(routes()?.contains("128.0.0.0/1"));

    // Send a UDP datagram using normal kernel routing, then return it through TUN.
    let socket = UdpSocket::bind((local, 0)).await?;
    let destination = "203.0.113.19:50000";
    socket.send_to(b"vpn packet", destination).await?;
    let mut packet = [0u8; 1500];
    let n = timeout(Duration::from_secs(2), async {
        loop {
            let n = adapter.recv(&mut packet).await?;
            // A freshly enabled interface may first emit IPv6 router solicitations.
            if n >= 28 && packet[0] >> 4 == 4 && packet[9] == 17 {
                return std::io::Result::Ok(n);
            }
        }
    })
    .await??;
    assert_eq!(&packet[28..n], b"vpn packet");
    // Exchanging the addresses and ports preserves both checksums.
    for i in 12..16 {
        packet.swap(i, i + 4);
    }
    packet.swap(20, 22);
    packet.swap(21, 23);
    adapter.send(&packet[..n]).await?;
    let mut data = [0u8; 32];
    let (length, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut data)).await??;
    assert_eq!(&data[..length], b"vpn packet");
    assert_eq!(source, destination.parse()?);
    drop(adapter);
    assert_eq!(before, routes()?);

    // The last network conflicts with the uplink's existing connected route.
    let conflicting = [(Ipv4Addr::UNSPECIFIED, 0), ("192.0.2.0".parse()?, 24)];
    assert!(
        Adapter::open(
            gateway,
            local,
            peer,
            1400,
            &conflicting,
            &Default::default()
        )
        .is_err()
    );
    assert_eq!(before, routes()?);
    Ok(())
}
