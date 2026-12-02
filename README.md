# openfortivpn

openfortivpn connects to Fortinet SSL VPN gateways. The Rust client negotiates PPP over TLS and carries IPv4 packets between the gateway and a native tunnel interface. It uses Wintun on Windows, TUN on Linux, and utun on macOS.

## Build

Install stable Rust and a C toolchain for the TLS cryptography dependency. On Windows, use the Rust MSVC toolchain and Visual Studio Build Tools with **Desktop development with C++**. On macOS, install the Xcode Command Line Tools.

```sh
cargo build --release --locked
```

### Windows

The native client requires Windows 10 version 2004 (build 19041) or later, including Windows 11.

1. Download the official [Wintun 0.14.1 archive](https://www.wintun.net/). Its published SHA-256 is `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
2. Copy the DLL matching the executable's architecture (for x64, `wintun/bin/amd64/wintun.dll`) next to `target\release\openfortivpn.exe`. Keep the executable and DLL in an administrator-controlled directory when installing them.
3. Open an elevated PowerShell and connect.

```powershell
.\target\release\openfortivpn.exe vpn.example.com:8443 --username alice
```

### Linux and macOS

On Linux, enable `/dev/net/tun` and install iproute2. VPN DNS configuration requires either systemd-resolved with `resolvectl` or `resolvconf`. macOS uses the system's `route` and `scutil` utilities.

```sh
sudo ./target/release/openfortivpn vpn.example.com:8443 --username alice
```

## Connect

Enter the password at the prompt, or use `--pinentry PROGRAM` for password and one-time code prompts. For SAML login, use `--saml-login` and open the printed URL in your browser. An external sign-in helper can supply a session cookie on standard input using `--cookie-on-stdin`. Press Ctrl+C to close the tunnel and release its routes and DNS settings.

The client reads `%ProgramData%\openfortivpn\config` on Windows and `/etc/openfortivpn/config` on Unix. Select another profile with `-c FILE`. Command-line options take precedence. For example, a profile for a private gateway CA might contain

```ini
host = vpn.example.com
port = 8443
username = alice
realm = staff
ca-file = /path/to/vpn-ca.pem
```

The client verifies the gateway against the operating system's CA store and any additional certificates in the supplied PEM CA file. The `trusted-cert` option accepts an explicitly trusted SHA-256 fingerprint of the DER-encoded gateway certificate. PEM client certificates use `--user-cert` and `--user-key`.

Gateway split routes apply automatically. A full tunnel uses two IPv4 /1 routes to keep the original default route intact. Use `--no-routes` or `--no-dns` to manage these settings separately. IPv6 traffic continues to use the host's existing routing. Run `openfortivpn --help` for the Rust client's supported options.

For networks that require an HTTP CONNECT proxy, set `HTTPS_PROXY` or `ALL_PROXY` to `http://host:port`. Use `NO_PROXY` for hosts that should connect directly. The client verifies the gateway certificate through the proxy.

## Test

```sh
cargo test --locked
```

The ordinary test suite runs without administrator privileges. It includes a loopback TLS gateway that exercises login, tunnel negotiation, and IPv4 transfer. Privileged adapter tests exercise the operating system's packet and routing interfaces separately.

## Legacy Unix client

The original autotools build and its man page remain available for FreeBSD, OpenSSL engine/PKCS#11 smartcards, encrypted client keys, custom pppd plugins and scripts, and other Unix-specific behavior. See the [legacy client documentation](doc/legacy-client.md) for package installation, the C build, and its full option list.
