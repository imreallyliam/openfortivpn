// SPDX-License-Identifier: GPL-3.0-or-later
//! Native layer-3 interfaces. Each change to the host network has an inverse
//! registered immediately, including changes made during a failed setup.
use super::DnsSettings;
use anyhow::{Context, Result, bail, ensure};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use tun_rs::{AsyncDevice, DeviceBuilder};

#[cfg(target_os = "linux")]
#[path = "unix/linux.rs"]
mod host;
#[cfg(target_os = "macos")]
#[path = "unix/macos.rs"]
mod host;

/// Use system-owned tool directories even when invoked via sudo.
fn command(name: &str) -> Result<Command> {
    for dir in [
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/bin",
        "/run/current-system/sw/bin",
    ] {
        let path = Path::new(dir).join(name);
        if path.is_file() {
            let mut cmd = Command::new(path);
            cmd.env("LC_ALL", "C");
            return Ok(cmd);
        }
    }
    bail!("system command {name} is unavailable")
}

struct Operation {
    command: Command,
    input: Option<String>,
}

impl Operation {
    fn run(&mut self) -> Result<String> {
        let cmd = &mut self.command;
        cmd.stdin(if self.input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn().with_context(|| format!("cannot run {cmd:?}"))?;
        let wrote = match (&self.input, child.stdin.take()) {
            (Some(input), Some(mut stdin)) => stdin.write_all(input.as_bytes()),
            _ => Ok(()),
        };
        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Darwin route and scutil can report an error and still exit with 0.
        // Successful noninteractive scutil mutations produce no output.
        let mac_error = cfg!(target_os = "macos")
            && match Path::new(cmd.get_program())
                .file_name()
                .and_then(|f| f.to_str())
            {
                Some("route") => !stderr.trim().is_empty(),
                Some("scutil") => !stdout.trim().is_empty() || !stderr.trim().is_empty(),
                _ => false,
            };
        ensure!(
            output.status.success() && !mac_error,
            "{cmd:?} failed ({}): {} {}",
            output.status,
            stderr.trim(),
            stdout.trim()
        );
        wrote.with_context(|| format!("feeding {cmd:?}"))?;
        Ok(stdout.into_owned())
    }
}

fn op(name: &str, args: &[&str]) -> Result<Operation> {
    let mut command = command(name)?;
    command.args(args);
    Ok(Operation {
        command,
        input: None,
    })
}

pub struct Adapter {
    device: AsyncDevice,
    undo: Vec<Operation>,
}

impl Adapter {
    pub fn open(
        gateway: Ipv4Addr,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        mtu: u16,
        routes: &[(Ipv4Addr, u8)],
        dns: &DnsSettings,
    ) -> Result<Self> {
        ensure!(
            gateway != local,
            "gateway and VPN interface address coincide"
        );
        let routes = super::Routes::new(gateway, routes)?;
        let destination = if peer.is_unspecified() || gateway == peer {
            local
        } else {
            peer
        };
        let builder = DeviceBuilder::new()
            .ipv4(local, 32, Some(destination))
            .mtu(mtu);
        #[cfg(target_os = "macos")]
        let builder = builder.associate_route(false);
        let device = builder
            .build_async()
            .context("opening the VPN interface (requires network administrator privileges)")?;
        let name = device.name()?;
        let mut adapter = Self {
            device,
            undo: Vec::new(),
        };
        if routes.protect_gateway {
            host::protect_gateway(&mut adapter, gateway)?;
        }
        for (net, prefix) in routes.networks {
            host::add_network(&mut adapter, &format!("{net}/{prefix}"), &name)?;
        }
        if !dns.servers.is_empty() || !dns.domains.is_empty() {
            host::set_dns(&mut adapter, &name, local, dns)
                .context("installing VPN DNS (use --no-dns to configure DNS separately)")?;
        }
        Ok(adapter)
    }

    fn apply(&mut self, mut change: Operation, inverse: Operation) -> Result<()> {
        change.run()?;
        self.undo.push(inverse);
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.device.recv(buf).await
    }

    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        let written = self.device.send(packet).await?;
        if written != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short TUN packet write",
            ));
        }
        Ok(())
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        for mut operation in self.undo.drain(..).rev() {
            if let Err(error) = operation.run() {
                eprintln!("VPN network cleanup: {error:#}");
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "unix/netns_test.rs"]
mod netns_test;
