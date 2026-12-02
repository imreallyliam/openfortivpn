mod cli;
mod gateway;
mod platform;
mod ppp;

#[cfg(test)]
#[path = "../tests/rust/loopback.rs"]
mod loopback;

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{self, Instant, MissedTickBehavior};

use cli::Config;
use gateway::{NetworkConfig, TunnelStream};
use platform::{Adapter, DnsSettings};
use ppp::{Event, Ppp};

fn routes<'a>(config: &Config, network: &'a NetworkConfig) -> &'a [(Ipv4Addr, u8)] {
    if !config.set_routes {
        &[]
    } else if network.routes.is_empty() {
        &[(Ipv4Addr::UNSPECIFIED, 0)]
    } else {
        &network.routes
    }
}

fn dns_settings(config: &Config, network: &NetworkConfig, negotiated: &[Ipv4Addr]) -> DnsSettings {
    if !config.set_dns {
        return DnsSettings::default();
    }
    let mut servers = network.dns.clone();
    for &server in negotiated {
        if !server.is_unspecified() && !servers.contains(&server) {
            servers.push(server);
        }
    }
    DnsSettings {
        servers,
        domains: network.domains.clone(),
    }
}

async fn forward(stream: TunnelStream, network: NetworkConfig, config: &Config) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    if config.verbosity > 0 {
        eprintln!("Authenticated. Negotiating PPP with {}.", network.gateway);
    }
    let mut link = Ppp::new(network.address, config.pppd_use_peerdns);
    ppp::write_record(&mut writer, &link.start()).await?;
    let retry = Duration::from_secs(3);
    let mut timer = time::interval_at(Instant::now() + retry, retry);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (adapter, mtu) = 'negotiate: loop {
        // A TLS read can stop partway through the six-byte header or payload.
        // Keep this future alive across negotiation timer ticks.
        let incoming = ppp::read_record(&mut reader);
        tokio::pin!(incoming);
        let record = loop {
            tokio::select! {
                result = &mut incoming => break result.context("reading a gateway record")?,
                _ = timer.tick() => {
                    if let Some(frame) = link.timeout()? {
                        ppp::write_record(&mut writer, &frame).await?;
                    }
                }
            }
        };
        for event in link.receive(&record)? {
            match event {
                Event::Send(frame) => ppp::write_record(&mut writer, &frame).await?,
                Event::Up {
                    address,
                    peer,
                    dns,
                    mtu,
                } => {
                    let routes = routes(config, &network);
                    let dns = dns_settings(config, &network, &dns);
                    let adapter = Adapter::open(network.gateway, address, peer, mtu, routes, &dns)
                        .context("configuring the tunnel adapter")?;
                    if config.verbosity >= 0 {
                        eprintln!(
                            "Tunnel up at {address} (MTU {mtu}). Press Ctrl+C to disconnect."
                        );
                    }
                    if config.verbosity > 0 {
                        eprintln!(
                            "VPN routes: {routes:?}. VPN DNS servers: {:?}.",
                            dns.servers
                        );
                    }
                    break 'negotiate (adapter, mtu);
                }
                Event::Ipv4(_) => anyhow::bail!("IP packet arrived before IPCP opened"),
                Event::Closed => return Ok(()),
            }
        }
    };
    relay(
        reader,
        writer,
        link,
        mtu,
        async |buf| adapter.recv(buf).await,
        async |packet| adapter.send(packet).await,
    )
    .await
}

async fn relay(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut link: Ppp,
    mtu: u16,
    mut read_adapter: impl AsyncFnMut(&mut [u8]) -> io::Result<usize>,
    mut write_adapter: impl AsyncFnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    // Only control replies cross this channel. IP traffic in either direction
    // can keep moving when the other direction is blocked by its receiver.
    let (replies, mut control) = mpsc::channel::<Vec<u8>>(16);
    let inbound = async move {
        loop {
            let record = ppp::read_record(&mut reader)
                .await
                .context("reading a gateway record")?;
            for event in link.receive(&record)? {
                match event {
                    Event::Send(frame) => replies
                        .send(frame)
                        .await
                        .context("sending PPP control reply")?,
                    Event::Ipv4(packet) => write_adapter(&packet)
                        .await
                        .context("writing to the tunnel adapter")?,
                    Event::Up { .. } => {
                        anyhow::bail!("gateway reopened IPCP while the tunnel was active")
                    }
                    Event::Closed => return Ok(()),
                }
            }
        }
    };
    let outbound = async move {
        let mut packet = vec![0; u16::MAX as usize];
        loop {
            let frame = tokio::select! {
                biased;
                frame = control.recv() => match frame {
                    Some(frame) => frame,
                    // The peer closed the link. All queued replies, including its
                    // Terminate-Ack, have now been written and flushed.
                    None => return Ok(()),
                },
                result = read_adapter(&mut packet) => {
                    let size = result.context("reading the tunnel adapter")?;
                    ensure!(size != 0, "tunnel adapter closed");
                    // A newly enabled adapter can emit IPv6 neighbor discovery.
                    if packet[0] >> 4 != 4 {
                        continue;
                    }
                    ppp::ipv4_frame(&packet[..size], mtu)?
                }
            };
            ppp::write_record(&mut writer, &frame)
                .await
                .context("writing a gateway record")?;
        }
    };
    tokio::try_join!(inbound, outbound)?;
    Ok(())
}

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = term.recv() => Ok(()),
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let mut ctrl_c = windows::ctrl_c()?;
        let mut ctrl_break = windows::ctrl_break()?;
        let mut close = windows::ctrl_close()?;
        let mut logoff = windows::ctrl_logoff()?;
        let mut shutdown = windows::ctrl_shutdown()?;
        tokio::select! {
            _ = ctrl_c.recv() => {}
            _ = ctrl_break.recv() => {}
            _ = close.recv() => {}
            _ = logoff.recv() => {}
            _ = shutdown.recv() => {}
        }
        Ok(())
    }
}

async fn run_until(
    mut config: Config,
    shutdown: impl Future<Output = io::Result<()>>,
) -> Result<()> {
    tokio::pin!(shutdown);
    // Install signal handlers before the prompt changes terminal settings.
    tokio::select! {
        biased;
        result = &mut shutdown => return Ok(result?),
        result = config.prompt_password_if_missing() => result?,
    }
    loop {
        if config.verbosity > 0 {
            eprintln!("Connecting to {}:{}.", config.host, config.port);
        }
        let connection = tokio::select! {
            result = &mut shutdown => return Ok(result?),
            result = gateway::login(&config) => result,
        };
        let outcome = match connection {
            Ok(mut session) => {
                let tunnel = async {
                    let (stream, network) = session.establish().await?;
                    forward(stream, network, &config).await
                };
                let (result, interrupted) = tokio::select! {
                    result = &mut shutdown => (result.map_err(anyhow::Error::from), true),
                    result = tunnel => (result, false),
                };
                // The tunnel and its routes are gone before the new logout connection.
                match time::timeout(Duration::from_secs(5), session.logout()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => eprintln!("Gateway logout failed: {error:#}"),
                    Err(_) => eprintln!("Gateway logout timed out."),
                }
                if interrupted {
                    return result;
                }
                result
            }
            Err(error) => Err(error),
        };
        if config.persistent == 0 {
            return outcome;
        }
        if let Err(error) = outcome {
            eprintln!("{error:#}");
        }
        if config.verbosity >= 0 {
            eprintln!("Reconnecting in {} seconds.", config.persistent);
        }
        tokio::select! {
            result = &mut shutdown => return Ok(result?),
            _ = time::sleep(Duration::from_secs(config.persistent)) => {}
        }
    }
}

fn main() -> Result<()> {
    let config = Config::load()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting async runtime")?
        .block_on(run_until(config, shutdown_signal()))
}
