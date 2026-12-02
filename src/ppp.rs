// SPDX-License-Identifier: GPL-3.0-or-later
//! PPP over Fortinet's length-prefixed TLS records. HDLC escaping, address /
//! control fields and an FCS only exist on the legacy pppd serial interface.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const IPV4: u16 = 0x0021;
const IPCP: u16 = 0x8021;
const LCP: u16 = 0xc021;
const HEADER: usize = 6;
const CLIENT_MRU: u16 = 1354; // Same as the pppd configuration.
const DEFAULT_MRU: u16 = 1500;
const DEFAULT_PEER: Ipv4Addr = Ipv4Addr::new(169, 254, 2, 1);
const MAX_ATTEMPTS: u8 = 40;

const REQUEST: u8 = 1;
const ACK: u8 = 2;
const NAK: u8 = 3;
const REJECT: u8 = 4;
const TERMINATE_REQUEST: u8 = 5;
const TERMINATE_ACK: u8 = 6;
const CODE_REJECT: u8 = 7;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;
const DISCARD_REQUEST: u8 = 11;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

/// Run this to completion once started. Cancelling after a partial read loses
/// the record boundary.
pub async fn read_record(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0u8; HEADER];
    reader.read_exact(&mut header).await?;
    if &header == b"HTTP/1" {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "gateway returned HTTP instead of a tunnel; check tunnel-mode access and realm",
        ));
    }
    let total = u16::from_be_bytes([header[0], header[1]]) as usize;
    let size = u16::from_be_bytes([header[4], header[5]]) as usize;
    if header[2..4] != *b"PP" || size == 0 || size + HEADER != total {
        return Err(invalid("invalid Fortinet tunnel record header"));
    }

    let mut frame = vec![0; size];
    reader.read_exact(&mut frame).await?;
    Ok(frame)
}

pub async fn write_record(writer: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> io::Result<()> {
    if frame.is_empty() || frame.len() > u16::MAX as usize - HEADER {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid PPP frame size",
        ));
    }
    let mut record = Vec::with_capacity(HEADER + frame.len());
    record.extend_from_slice(&((HEADER + frame.len()) as u16).to_be_bytes());
    record.extend_from_slice(b"PP");
    record.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    record.extend_from_slice(frame);
    writer.write_all(&record).await?;
    writer.flush().await
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Send(Vec<u8>),
    Up {
        address: Ipv4Addr,
        peer: Ipv4Addr,
        dns: Vec<Ipv4Addr>,
        mtu: u16,
    },
    Ipv4(Vec<u8>),
    Closed,
}

fn control(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6 + data.len());
    frame.extend_from_slice(&protocol.to_be_bytes());
    frame.extend_from_slice(&[code, id]);
    frame.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    frame.extend_from_slice(data);
    frame
}

fn options(mut data: &[u8]) -> io::Result<Vec<&[u8]>> {
    let mut result = Vec::new();
    while !data.is_empty() {
        let size = *data.get(1).ok_or_else(|| invalid("truncated PPP option"))? as usize;
        if size < 2 || size > data.len() {
            return Err(invalid("invalid PPP option length"));
        }
        let (option, rest) = data.split_at(size);
        result.push(option);
        data = rest;
    }
    Ok(result)
}

fn option(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut data = vec![kind, (value.len() + 2) as u8];
    data.extend_from_slice(value);
    data
}

fn ip_value(value: &[u8]) -> Ipv4Addr {
    Ipv4Addr::new(value[0], value[1], value[2], value[3])
}

fn ipv4_datagram(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let header_size = (packet[0] as usize & 0x0f) * 4;
    let size = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if header_size < 20 || header_size > size {
        return None;
    }
    packet.get(..size)
}

/// Encapsulate one IP datagram for an open IPCP link.
pub fn ipv4_frame(packet: &[u8], mtu: u16) -> io::Result<Vec<u8>> {
    let packet = ipv4_datagram(packet).ok_or_else(|| invalid("invalid IPv4 datagram"))?;
    if packet.len() > usize::from(mtu) {
        return Err(invalid("IPv4 datagram exceeds negotiated MTU"));
    }
    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&IPV4.to_be_bytes());
    frame.extend_from_slice(packet);
    Ok(frame)
}

// LCP and IPCP each require two independent Configure-Acks. Keep the exact
// request so stale identifiers and altered Configure-Acks can't open the link.
struct Negotiation {
    protocol: u16,
    id: u8,
    requested: Vec<Vec<u8>>,
    local_acked: bool,
    peer_acked: Option<Vec<u8>>,
    attempts: u8,
}

impl Negotiation {
    fn new(protocol: u16, requested: Vec<Vec<u8>>) -> Self {
        Self {
            protocol,
            requested,
            id: 1,
            local_acked: false,
            peer_acked: None,
            attempts: 0,
        }
    }

    fn request(&self) -> Vec<u8> {
        control(self.protocol, REQUEST, self.id, &self.requested.concat())
    }

    fn retry(&mut self) -> io::Result<Vec<u8>> {
        if self.attempts >= MAX_ATTEMPTS {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "PPP configuration did not converge",
            ));
        }
        self.attempts += 1;
        Ok(self.request())
    }

    fn complete(&self) -> bool {
        self.local_acked && self.peer_acked.is_some()
    }

    fn local_option(&self, kind: u8) -> Option<&[u8]> {
        self.requested
            .iter()
            .find(|opt| opt[0] == kind)
            .map(|opt| &opt[2..])
    }

    fn change_request(&mut self, code: u8, data: &[u8]) -> io::Result<Vec<u8>> {
        for suggested in options(data)? {
            let kind = suggested[0];
            let Some(i) = self.requested.iter().position(|opt| opt[0] == kind) else {
                continue;
            };
            if code == REJECT {
                if suggested != self.requested[i] {
                    return Err(invalid("Configure-Reject does not match requested option"));
                }
                if self.protocol == IPCP && kind == 3 {
                    return Err(invalid("gateway refused IPCP address negotiation"));
                }
                self.requested.remove(i);
            } else {
                if suggested.len() != self.requested[i].len() {
                    return Err(invalid("Configure-Nak contains an invalid option"));
                }
                if self.protocol == LCP && kind == 1 {
                    let mru = u16::from_be_bytes([suggested[2], suggested[3]]);
                    if mru < 128 {
                        return Err(invalid("gateway proposed an unusable MRU"));
                    }
                }
                self.requested[i] = suggested.to_vec();
            }
        }
        self.id = self.id.wrapping_add(1);
        self.local_acked = false;
        self.retry()
    }
}

pub struct Ppp {
    lcp: Negotiation,
    ipcp: Negotiation,
    peer: Ipv4Addr,
    peer_mru: u16,
    up: bool,
    reject_id: u8,
}

impl Ppp {
    pub fn new(address: Option<Ipv4Addr>, request_dns: bool) -> Self {
        // A magic number identifies looped-back LCP traffic. It is not a secret.
        let magic = (RandomState::new().hash_one(0u8) as u32).max(1);
        let lcp = Negotiation::new(
            LCP,
            vec![
                option(1, &CLIENT_MRU.to_be_bytes()),
                option(5, &magic.to_be_bytes()),
            ],
        );
        let mut requested = vec![option(
            3,
            &address.unwrap_or(Ipv4Addr::UNSPECIFIED).octets(),
        )];
        if request_dns {
            requested.push(option(129, &[0; 4]));
            requested.push(option(131, &[0; 4]));
        }
        Self {
            lcp,
            ipcp: Negotiation::new(IPCP, requested),
            peer: DEFAULT_PEER,
            peer_mru: DEFAULT_MRU,
            up: false,
            reject_id: 0,
        }
    }

    pub fn start(&self) -> Vec<u8> {
        self.lcp.request()
    }

    /// Call on the negotiation timer (typically every three seconds).
    pub fn timeout(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.up {
            return Ok(None);
        }
        let state = if self.lcp.complete() {
            &mut self.ipcp
        } else {
            &mut self.lcp
        };
        // If only the peer request is missing, repeat ours so a dropped
        // exchange can recover. Both directions still have to acknowledge.
        state.retry().map(Some)
    }

    #[cfg(test)]
    pub fn ipv4(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        if !self.up {
            return Err(io::Error::new(ErrorKind::NotConnected, "IPCP is not open"));
        }
        ipv4_frame(packet, self.peer_mru)
    }

    pub fn receive(&mut self, frame: &[u8]) -> io::Result<Vec<Event>> {
        let (&first, rest) = frame
            .split_first()
            .ok_or_else(|| invalid("empty PPP packet"))?;
        let (protocol, data) = if first & 1 == 1 {
            (u16::from(first), rest)
        } else {
            let (&second, data) = rest
                .split_first()
                .ok_or_else(|| invalid("missing PPP protocol"))?;
            (u16::from_be_bytes([first, second]), data)
        };
        let mut events = Vec::new();
        match protocol {
            IPV4 if self.up => {
                if let Some(datagram) = ipv4_datagram(data) {
                    events.push(Event::Ipv4(datagram.to_vec()));
                }
            }
            LCP => self.receive_control(protocol, data, &mut events)?,
            IPCP if self.lcp.complete() => self.receive_control(protocol, data, &mut events)?,
            IPV4 | IPCP => {} // Silently discard until the lower layer opens.
            _ if self.lcp.complete() => {
                let mut rejected = protocol.to_be_bytes().to_vec();
                let length = data.len().min(self.peer_mru as usize - 6);
                rejected.extend_from_slice(&data[..length]);
                events.push(self.reject(PROTOCOL_REJECT, &rejected));
            }
            _ => {}
        }
        Ok(events)
    }

    fn reject(&mut self, code: u8, data: &[u8]) -> Event {
        self.reject_id = self.reject_id.wrapping_add(1);
        Event::Send(control(LCP, code, self.reject_id, data))
    }

    fn receive_control(
        &mut self,
        protocol: u16,
        packet: &[u8],
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        if packet.len() < 4 {
            return Err(invalid("truncated PPP control header"));
        }
        let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        let data = packet
            .get(4..length)
            .ok_or_else(|| invalid("invalid PPP control length"))?;
        let (code, id) = (packet[0], packet[1]);
        match code {
            REQUEST | ACK | NAK | REJECT => self.configure(protocol, code, id, data, events)?,
            TERMINATE_REQUEST => {
                events.push(Event::Send(control(protocol, TERMINATE_ACK, id, &[])));
                events.push(Event::Closed);
            }
            TERMINATE_ACK => {}
            ECHO_REQUEST if protocol == LCP && self.lcp.complete() && data.len() >= 4 => {
                let magic = self.lcp.local_option(5).unwrap_or(&[0; 4]);
                let mut reply = data[..data.len().min(self.peer_mru as usize - 4)].to_vec();
                reply[..4].copy_from_slice(magic);
                events.push(Event::Send(control(LCP, ECHO_REPLY, id, &reply)));
            }
            ECHO_REQUEST | ECHO_REPLY | DISCARD_REQUEST if protocol == LCP => {}
            PROTOCOL_REJECT if protocol == LCP => {
                if data.len() >= 2
                    && matches!(u16::from_be_bytes([data[0], data[1]]), LCP | IPCP | IPV4)
                {
                    return Err(invalid("gateway rejected a required PPP protocol"));
                }
            }
            CODE_REJECT => {
                if data.first().is_some_and(|code| (1..=7).contains(code)) {
                    return Err(invalid("gateway rejected a required PPP control code"));
                }
            }
            _ => {
                self.reject_id = self.reject_id.wrapping_add(1);
                let rejected = &packet[..length.min(self.peer_mru as usize - 4)];
                events.push(Event::Send(control(
                    protocol,
                    CODE_REJECT,
                    self.reject_id,
                    rejected,
                )));
            }
        }
        Ok(())
    }

    fn configure(
        &mut self,
        protocol: u16,
        code: u8,
        id: u8,
        data: &[u8],
        events: &mut Vec<Event>,
    ) -> io::Result<()> {
        let was_lcp_open = self.lcp.complete();
        let state = if protocol == LCP {
            &self.lcp
        } else {
            &self.ipcp
        };
        if state.complete() {
            if code == REQUEST {
                // The peer can retransmit when our Ack was lost.
                if state.peer_acked.as_deref() != Some(data) {
                    return Err(invalid(
                        "gateway requested PPP renegotiation; reconnect the tunnel",
                    ));
                }
                events.push(Event::Send(control(protocol, ACK, id, data)));
            }
            return Ok(());
        }
        if code == REQUEST {
            let (reply_code, reply_data) = self.peer_request(protocol, data)?;
            let state = if protocol == LCP {
                &mut self.lcp
            } else {
                &mut self.ipcp
            };
            state.peer_acked = (reply_code == ACK).then(|| data.to_vec());
            events.push(Event::Send(control(protocol, reply_code, id, &reply_data)));
        } else {
            let state = if protocol == LCP {
                &mut self.lcp
            } else {
                &mut self.ipcp
            };
            if id != state.id {
                return Ok(());
            }
            if code == ACK {
                if data == state.requested.concat() {
                    state.local_acked = true;
                }
            } else if !state.local_acked {
                events.push(Event::Send(state.change_request(code, data)?));
            }
        }
        if !was_lcp_open && self.lcp.complete() {
            events.push(Event::Send(self.ipcp.request()));
        }
        if !self.up && self.ipcp.complete() {
            let address = self
                .ipcp
                .local_option(3)
                .map(ip_value)
                .filter(|ip| !ip.is_unspecified())
                .ok_or_else(|| invalid("gateway did not assign an IPv4 address"))?;
            let dns = [129, 131]
                .into_iter()
                .filter_map(|kind| self.ipcp.local_option(kind))
                .map(ip_value)
                .filter(|ip| !ip.is_unspecified())
                .collect();
            events.push(Event::Up {
                address,
                peer: self.peer,
                dns,
                mtu: self.peer_mru.min(CLIENT_MRU),
            });
            self.up = true;
        }
        Ok(())
    }

    fn peer_request(&mut self, protocol: u16, data: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let mut reject = Vec::new();
        let mut nak = Vec::new();
        let mut peer_mru = DEFAULT_MRU;
        let mut peer = DEFAULT_PEER;
        for opt in options(data)? {
            match (protocol, opt[0], &opt[2..]) {
                (LCP, 1, &[a, b]) => {
                    peer_mru = u16::from_be_bytes([a, b]);
                    if peer_mru < 128 {
                        nak.extend(option(1, &CLIENT_MRU.to_be_bytes()));
                    }
                }
                // ACCM is only meaningful on asynchronous serial links.
                (LCP, 2, &[_, _, _, _]) => {}
                (LCP, 5, magic @ [_, _, _, _]) => {
                    if self.lcp.local_option(5) == Some(magic) {
                        let other: Vec<_> = magic.iter().map(|byte| !byte).collect();
                        nak.extend(option(5, &other));
                    }
                }
                (IPCP, 3, addr @ [_, _, _, _]) => {
                    peer = ip_value(addr);
                    if peer.is_unspecified() {
                        nak.extend(option(3, &DEFAULT_PEER.octets()));
                    }
                }
                (IPCP, 129 | 131, [_, _, _, _]) => {}
                _ => reject.extend_from_slice(opt),
            }
        }
        if !reject.is_empty() {
            return Ok((REJECT, reject));
        }
        if !nak.is_empty() {
            return Ok((NAK, nak));
        }
        if protocol == LCP {
            self.peer_mru = peer_mru;
        } else {
            self.peer = peer;
        }
        Ok((ACK, data.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(mut request: Vec<u8>) -> Vec<u8> {
        request[2] = ACK;
        request
    }

    fn open_lcp(link: &mut Ppp) -> Vec<u8> {
        assert!(link.receive(&ack(link.start())).unwrap().is_empty());
        let peer = control(LCP, REQUEST, 180, &[1, 4, 5, 20]); // peer MRU = 1300
        let events = link.receive(&peer).unwrap();
        assert_eq!(events[0], Event::Send(ack(peer)));
        match &events[1] {
            Event::Send(request) => request.clone(),
            event => panic!("expected IPCP request, received {event:?}"),
        }
    }

    #[tokio::test]
    async fn blocked_tls_write_does_not_stop_incoming_ip_or_lose_terminate_ack() {
        use tokio::io::duplex;
        use tokio::sync::oneshot;
        use tokio::time::{Duration, timeout};

        let mut link = Ppp::new(Some(Ipv4Addr::new(192, 0, 2, 1)), false);
        let ipcp = open_lcp(&mut link);
        link.receive(&control(IPCP, REQUEST, 2, &[])).unwrap();
        let events = link.receive(&ack(ipcp)).unwrap();
        let [Event::Up { mtu, .. }] = events.as_slice() else {
            panic!("IPCP failed to open");
        };
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[3] = 20;
        let frame = link.ipv4(&ip).unwrap();
        let (client, mut peer) = duplex(16); // Smaller than one IPv4 record.
        let (reader, writer) = tokio::io::split(client);
        let (injected, delivered) = oneshot::channel();
        let mut injected = Some(injected);
        let mut outgoing = Some(ip);
        let relay = crate::relay(
            reader,
            writer,
            link,
            *mtu,
            async |buf: &mut [u8]| match outgoing.take() {
                Some(ip) => {
                    buf[..ip.len()].copy_from_slice(&ip);
                    Ok(ip.len())
                }
                None => std::future::pending().await,
            },
            async |packet: &[u8]| {
                assert_eq!(packet, ip);
                injected.take().unwrap().send(()).unwrap();
                Ok(())
            },
        );
        let gateway = async {
            // A partial read leaves the outbound writer blocked. Only drain the
            // remaining bytes after the reverse packet reaches the adapter.
            let mut header = [0; HEADER];
            peer.read_exact(&mut header).await.unwrap();
            write_record(&mut peer, &frame).await.unwrap();
            delivered.await.unwrap();
            let mut remaining = vec![0; frame.len()];
            peer.read_exact(&mut remaining).await.unwrap();
            assert_eq!(remaining, frame);
            write_record(&mut peer, &control(LCP, TERMINATE_REQUEST, 42, &[]))
                .await
                .unwrap();
            assert_eq!(
                read_record(&mut peer).await.unwrap(),
                control(LCP, TERMINATE_ACK, 42, &[])
            );
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(relay, gateway)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[test]
    fn negotiate_address_dns_and_transfer_ipv4() {
        let mut link = Ppp::new(None, true);
        let ipcp = open_lcp(&mut link);
        let peer = control(IPCP, REQUEST, 25, &[]);
        assert_eq!(
            link.receive(&peer).unwrap(),
            vec![Event::Send(ack(peer.clone()))]
        );

        let offered = [3, 6, 10, 20, 30, 40, 129, 6, 10, 20, 0, 53];
        let reply = link
            .receive(&control(IPCP, NAK, ipcp[3], &offered))
            .unwrap();
        let Event::Send(request) = &reply[0] else {
            panic!("expected updated request")
        };
        assert_ne!(request[3], ipcp[3]);
        // An ACK for the previous request or with changed options cannot open IPCP.
        assert!(link.receive(&ack(ipcp)).unwrap().is_empty());
        assert!(
            link.receive(&control(IPCP, ACK, request[3], &offered))
                .unwrap()
                .is_empty()
        );

        let events = link.receive(&ack(request.clone())).unwrap();
        assert_eq!(
            events,
            vec![Event::Up {
                address: Ipv4Addr::new(10, 20, 30, 40),
                peer: DEFAULT_PEER,
                dns: vec![Ipv4Addr::new(10, 20, 0, 53)],
                mtu: 1300,
            }]
        );
        assert_eq!(link.receive(&peer).unwrap(), vec![Event::Send(ack(peer))]);
        assert_eq!(link.timeout().unwrap(), None);

        let mut packet = vec![0u8; 20];
        packet[..4].copy_from_slice(&[0x45, 0, 0, 20]);
        let frame = link.ipv4(&packet).unwrap();
        assert_eq!(&frame[..2], &[0, 0x21]);
        assert_eq!(link.receive(&frame).unwrap(), vec![Event::Ipv4(packet)]);
        assert!(link.receive(&[0, 0x21, 0x45]).unwrap().is_empty());
    }

    #[test]
    fn rejects_unknown_options_and_removes_rejected_dns() {
        let mut link = Ppp::new(Some(Ipv4Addr::new(10, 0, 0, 4)), true);
        let request = control(LCP, REQUEST, 8, &[1, 4, 5, 220, 7, 2, 99, 3, 1]);
        assert_eq!(
            link.receive(&request).unwrap(),
            vec![Event::Send(control(LCP, REJECT, 8, &[7, 2, 99, 3, 1])),]
        );
        let ipcp = open_lcp(&mut link);
        let secondary_dns = &ipcp[ipcp.len() - 6..];
        let reply = link
            .receive(&control(IPCP, REJECT, ipcp[3], secondary_dns))
            .unwrap();
        let Event::Send(retry) = &reply[0] else {
            panic!("expected IPCP Configure-Request")
        };
        assert_eq!(&retry[6..], &ipcp[6..ipcp.len() - 6]);
        assert!(
            link.receive(&control(IPCP, REJECT, retry[3], &ipcp[6..12]))
                .is_err()
        );
    }

    #[test]
    fn replies_to_echo_terminate_and_unknown_protocols() {
        let mut link = Ppp::new(None, false);
        open_lcp(&mut link);
        let Event::Send(echo) = &link
            .receive(&control(LCP, ECHO_REQUEST, 77, &[1, 2, 3, 4, 5]))
            .unwrap()[0]
        else {
            panic!("expected Echo-Reply")
        };
        assert_eq!(&echo[..6], &[0xc0, 0x21, ECHO_REPLY, 77, 0, 9]);
        assert_eq!(&echo[6..10], link.lcp.local_option(5).unwrap());
        assert_eq!(echo[10], 5);

        let unknown = [0x80, 0x57, REQUEST, 1, 0, 4]; // IPv6CP
        let events = link.receive(&unknown).unwrap();
        let Event::Send(reject) = &events[0] else {
            panic!("expected Protocol-Reject")
        };
        assert_eq!(reject[2], PROTOCOL_REJECT);
        assert_eq!(&reject[6..], &unknown);
        assert_eq!(
            link.receive(&control(LCP, TERMINATE_REQUEST, 3, &[]))
                .unwrap(),
            vec![
                Event::Send(control(LCP, TERMINATE_ACK, 3, &[])),
                Event::Closed
            ]
        );
    }

    #[test]
    fn malformed_controls_and_nonresponsive_gateways_fail() {
        let mut link = Ppp::new(None, false);
        assert!(link.receive(&[0xc0]).is_err());
        assert!(link.receive(&[0xc0, 0x21, REQUEST, 1, 0, 2]).is_err());
        assert!(link.receive(&control(LCP, REQUEST, 1, &[9, 255])).is_err());
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(link.timeout().unwrap().unwrap(), link.start());
        }
        assert_eq!(link.timeout().unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn fortinet_records_survive_fragmented_and_coalesced_reads() {
        let packet = [0xc0, 0x21, REQUEST, 9, 0, 4];
        let mut bytes = Vec::new();
        write_record(&mut bytes, &packet).await.unwrap();
        assert_eq!(&bytes[..6], &[0, 12, 0x50, 0x50, 0, 6]);
        bytes.extend_from_within(..);
        let (mut reader, mut writer) = tokio::io::duplex(2);
        let write = tokio::spawn(async move { writer.write_all(&bytes).await.unwrap() });
        assert_eq!(read_record(&mut reader).await.unwrap(), packet);
        assert_eq!(read_record(&mut reader).await.unwrap(), packet);
        write.await.unwrap();
        assert_eq!(
            read_record(&mut reader).await.unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn rejects_http_and_inconsistent_record_lengths() {
        let mut http = &b"HTTP/1.1 403 Forbidden"[..];
        assert_eq!(
            read_record(&mut http).await.unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        for bad in [
            b"\x00\x06PP\x00\x00",
            b"\x00\x09PP\x00\x02",
            b"\x00\x08QP\x00\x02",
        ] {
            assert!(read_record(&mut &bad[..]).await.is_err());
        }
        assert!(
            write_record(&mut Vec::new(), &vec![0; u16::MAX as usize])
                .await
                .is_err()
        );
    }
}
