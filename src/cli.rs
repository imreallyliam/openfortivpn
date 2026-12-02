// SPDX-License-Identifier: GPL-3.0-or-later
mod prompt;
mod saml;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead};
use std::net::Ipv6Addr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Parser)]
#[command(
    name = "openfortivpn",
    version,
    about = "Connect to a Fortinet SSL VPN",
    args_override_self = true
)]
struct Args {
    /// VPN gateway as HOST[:PORT]. The default port is 443.
    #[arg(value_name = "HOST[:PORT]")]
    gateway: Option<String>,
    /// Read a key = value configuration file. An empty path disables the default file.
    #[arg(short, long, value_name = "FILE")]
    config: Option<OsString>,
    /// VPN account name.
    #[arg(short, long)]
    username: Option<String>,
    /// VPN password. Omit this option to use the hidden terminal prompt.
    #[arg(short, long)]
    password: Option<String>,
    /// Obtain passwords and OTPs from this pinentry executable.
    #[arg(long, value_name = "PROGRAM")]
    pinentry: Option<PathBuf>,
    /// Increase verbosity. May be repeated.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Decrease verbosity. May be repeated.
    #[arg(short, long, action = clap::ArgAction::Count)]
    quiet: u8,
    /// Authentication realm.
    #[arg(long)]
    realm: Option<String>,
    /// One-time password for a gateway challenge.
    #[arg(short, long)]
    otp: Option<String>,
    /// Wait this many seconds before sending an OTP.
    #[arg(long, value_name = "SECONDS")]
    otp_delay: Option<u32>,
    /// Request an OTP instead of a FortiToken Mobile push.
    #[arg(long)]
    no_ftm_push: bool,
    /// Use an existing SVPNCOOKIE, with or without the SVPNCOOKIE= prefix.
    #[arg(long, conflicts_with_all = ["cookie_on_stdin", "saml_login"])]
    cookie: Option<String>,
    /// Read one SVPNCOOKIE from standard input.
    #[arg(long, conflicts_with = "saml_login")]
    cookie_on_stdin: bool,
    /// Wait for a browser SAML redirect on the loopback interface (default port 8020).
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "8020", value_name = "PORT")]
    saml_login: Option<NonZeroU16>,
    /// Verify the gateway using a PEM CA bundle.
    #[arg(long, value_name = "FILE")]
    ca_file: Option<PathBuf>,
    /// Accept this SHA-256 gateway certificate fingerprint if ordinary verification fails. Repeatable.
    #[arg(long, value_name = "SHA256", value_parser = fingerprint)]
    trusted_cert: Vec<String>,
    /// PEM client certificate chain.
    #[arg(long, value_name = "FILE")]
    user_cert: Option<PathBuf>,
    /// Unencrypted PEM private key corresponding to the client certificate.
    #[arg(long, value_name = "FILE")]
    user_key: Option<PathBuf>,
    /// User-Agent header to send to the gateway.
    #[arg(long)]
    user_agent: Option<String>,
    /// Install VPN routes (0 or 1, default 1).
    #[arg(long, value_name = "BOOL", value_parser = boolean, overrides_with = "no_routes")]
    set_routes: Option<bool>,
    /// Skip VPN route installation.
    #[arg(long, overrides_with = "set_routes")]
    no_routes: bool,
    /// Install VPN DNS servers (0 or 1, default 1).
    #[arg(long, value_name = "BOOL", value_parser = boolean, overrides_with = "no_dns")]
    set_dns: Option<bool>,
    /// Skip VPN DNS configuration.
    #[arg(long, overrides_with = "set_dns")]
    no_dns: bool,
    /// Accepted for profile compatibility. The Rust client always preserves the existing default route.
    #[arg(long, value_name = "BOOL", value_parser = boolean)]
    half_internet_routes: Option<bool>,
    /// Request DNS servers during PPP negotiation (0 or 1).
    #[arg(long, value_name = "BOOL", value_parser = boolean, overrides_with = "pppd_no_peerdns")]
    pppd_use_peerdns: Option<bool>,
    /// Skip PPP peer DNS requests.
    #[arg(long, overrides_with = "pppd_use_peerdns")]
    pppd_no_peerdns: bool,
    /// Retry disconnected sessions after this many seconds (default 0, disabled).
    #[arg(long, value_name = "SECONDS")]
    persistent: Option<u32>,
}

// Deliberately avoid Debug on types holding passwords, tokens or cookies.
pub struct Config {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    ask_password: bool,
    pinentry: Option<PathBuf>,
    pub verbosity: i8,
    pub realm: String,
    pub otp: Option<String>,
    pub otp_delay: u64,
    pub no_ftm_push: bool,
    pub cookie: Option<String>,
    pub saml_session_id: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub trusted_certs: Vec<String>,
    pub user_cert: Option<PathBuf>,
    pub user_key: Option<PathBuf>,
    pub user_agent: String,
    pub set_routes: bool,
    pub set_dns: bool,
    pub pppd_use_peerdns: bool,
    pub persistent: u64,
}

impl Config {
    async fn prompt(&self, key_suffix: &str, label: &'static str) -> Result<String> {
        let key = format!(
            "{}_{}_{}_{}",
            self.username, self.realm, self.host, key_suffix
        );
        prompt::secret(self.pinentry.as_deref(), &key, label).await
    }

    pub async fn prompt_password_if_missing(&mut self) -> Result<()> {
        if self.ask_password {
            self.password = self.prompt("password", "VPN account password: ").await?;
            self.ask_password = false;
        }
        Ok(())
    }

    pub async fn prompt_otp(&self, key_suffix: &str) -> Result<String> {
        let token = match &self.otp {
            Some(otp) => otp.clone(),
            None => self.prompt(key_suffix, "One-time password: ").await?,
        };
        ensure!(!token.is_empty(), "one-time password is empty");
        Ok(token)
    }

    #[cfg(test)]
    pub(crate) fn from_args(args: &[&str]) -> Result<Self> {
        Args::try_parse_from(args)?.resolve(Profile::default())
    }

    pub fn load() -> Result<Self> {
        let args = Args::parse();
        let profile = Profile::load(args.config.as_deref().map(Path::new))?;
        args.resolve(profile)
    }
}

fn boolean(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => Err("expected 0, 1, false or true".into()),
    }
}

fn fingerprint(value: &str) -> Result<String, String> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("expected 64 hexadecimal digits".into())
    }
}

fn endpoint(input: &str, default_port: u16) -> Result<(String, u16)> {
    ensure!(
        !(input.starts_with('[') || input.parse::<Ipv6Addr>().is_ok()),
        "IPv6 gateway addresses are unsupported; use an IPv4 address or hostname"
    );
    let (host, port) = input
        .split_once(':')
        .map_or((input, None), |(h, p)| (h, Some(p)));
    ensure!(
        !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "expected a gateway hostname or IPv4 address"
    );
    let port = port
        .map(str::parse::<NonZeroU16>)
        .transpose()
        .context("invalid gateway port (expected 1-65535)")?;
    Ok((host.to_owned(), port.map_or(default_port, NonZeroU16::get)))
}

#[derive(Default)]
struct Profile {
    values: BTreeMap<String, String>,
    pins: Vec<String>,
}

impl Profile {
    fn load(path: Option<&Path>) -> Result<Self> {
        let default = default_config_path();
        let explicit = path.is_some();
        let path = path.unwrap_or(&default);
        if path.as_os_str().is_empty() {
            return Ok(Self::default());
        }
        let contents = match fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !explicit => {
                return Ok(Self::default());
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Self::parse(&contents).with_context(|| format!("reading {}", path.display()))
    }

    fn parse(contents: &str) -> Result<Self> {
        let mut profile = Self::default();
        for (i, line) in contents.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("expected key = value on line {}", i + 1))?;
            let (key, value) = (key.trim(), value.trim());
            ensure!(
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "invalid option name on line {}",
                i + 1
            );
            if key == "trusted-cert" {
                profile.pins.push(
                    fingerprint(value)
                        .map_err(|_| anyhow::anyhow!("invalid trusted-cert on line {}", i + 1))?,
                );
            } else {
                profile.values.insert(key.to_owned(), value.to_owned());
            }
        }
        Ok(profile)
    }

    fn value(&mut self, key: &str) -> Option<String> {
        self.values.remove(key)
    }

    fn number<T: FromStr>(&mut self, key: &str) -> Result<Option<T>> {
        self.value(key)
            .map(|v| {
                v.parse()
                    .map_err(|_| anyhow::anyhow!("invalid value for {key}"))
            })
            .transpose()
    }

    fn flag(&mut self, key: &str) -> Result<Option<bool>> {
        self.value(key)
            .map(|v| boolean(&v).map_err(|msg| anyhow::anyhow!("{key}: {msg}")))
            .transpose()
    }

    fn path(&mut self, key: &str) -> Option<PathBuf> {
        self.value(key).map(PathBuf::from)
    }
}

#[cfg(windows)]
fn default_config_path() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("openfortivpn").join("config")
}

#[cfg(not(windows))]
fn default_config_path() -> PathBuf {
    PathBuf::from("/etc/openfortivpn/config")
}

impl Args {
    fn resolve(self, mut profile: Profile) -> Result<Config> {
        let gateway = self
            .gateway
            .or(profile.value("host"))
            .context("specify a VPN gateway or set host in the configuration file")?;
        let default_port: Option<NonZeroU16> = profile.number("port")?;
        let (host, port) = endpoint(&gateway, default_port.map_or(443, NonZeroU16::get))?;
        let username = self
            .username
            .or(profile.value("username"))
            .unwrap_or_default();
        let password = self.password.or(profile.value("password"));
        let pinentry = self
            .pinentry
            .or(profile.path("pinentry"))
            .filter(|p| !p.as_os_str().is_empty());
        let verbosity = (i16::from(self.verbose) - i16::from(self.quiet)).clamp(-128, 127) as i8;
        let realm = self.realm.or(profile.value("realm")).unwrap_or_default();
        let otp = self.otp.or(profile.value("otp"));
        let otp_delay = self
            .otp_delay
            .or(profile.number("otp-delay")?)
            .unwrap_or(0)
            .into();
        let no_ftm_push = profile.flag("no-ftm-push")?.unwrap_or(false) || self.no_ftm_push;
        let profile_saml = profile.number("saml-login")?;
        let saml_port = self.saml_login.or(profile_saml);
        let ca_file = self.ca_file.or(profile.path("ca-file"));
        let user_cert = self.user_cert.or(profile.path("user-cert"));
        let user_key = self.user_key.or(profile.path("user-key"));
        ensure!(
            user_cert.is_some() == user_key.is_some(),
            "specify both user-cert and user-key for PEM client authentication"
        );
        let user_agent = self
            .user_agent
            .or(profile.value("user-agent"))
            .unwrap_or_else(|| "Mozilla/5.0 SV1".into());
        ensure!(
            !user_agent.is_empty() && user_agent.bytes().all(|b| (b' '..=b'~').contains(&b)),
            "invalid user-agent"
        );
        let trusted_certs = if self.trusted_cert.is_empty() {
            std::mem::take(&mut profile.pins)
        } else {
            self.trusted_cert
        };
        let set_routes = self
            .set_routes
            .or(self.no_routes.then_some(false))
            .or(profile.flag("set-routes")?)
            .unwrap_or(true);
        let set_dns = self
            .set_dns
            .or(self.no_dns.then_some(false))
            .or(profile.flag("set-dns")?)
            .unwrap_or(true);
        // All platforms keep the physical default route when a VPN requests /0.
        let _ = self
            .half_internet_routes
            .or(profile.flag("half-internet-routes")?);
        let pppd_use_peerdns = self
            .pppd_use_peerdns
            .or(self.pppd_no_peerdns.then_some(false))
            .or(profile.flag("pppd-use-peerdns")?)
            .unwrap_or(false);
        let persistent = self
            .persistent
            .or(profile.number("persistent")?)
            .unwrap_or(0)
            .into();
        if let Some(key) = profile.values.keys().next() {
            bail!("unsupported configuration option '{key}' in the Rust client");
        }
        let cookie = if self.cookie_on_stdin {
            Some(read_cookie(io::stdin().lock())?)
        } else {
            self.cookie.map(|s| cookie_value(&s)).transpose()?
        };
        // An explicit cookie can override a default SAML login from a profile.
        let saml_session_id = if cookie.is_none() {
            saml_port
                .map(|p| saml::authenticate(&host, port, &realm, p.get()))
                .transpose()?
        } else {
            None
        };
        let interactive_login = cookie.is_none() && saml_session_id.is_none();
        ensure!(
            !interactive_login || !username.is_empty() || user_cert.is_some(),
            "specify a username, client certificate, session cookie, or SAML login"
        );
        let ask_password = password.is_none() && interactive_login && !username.is_empty();
        Ok(Config {
            host,
            port,
            username,
            password: password.unwrap_or_default(),
            pinentry,
            ask_password,
            verbosity,
            realm,
            otp,
            otp_delay,
            no_ftm_push,
            cookie,
            saml_session_id,
            ca_file,
            trusted_certs,
            user_cert,
            user_key,
            user_agent,
            set_routes,
            set_dns,
            pppd_use_peerdns,
            persistent,
        })
    }
}

fn cookie_value(line: &str) -> Result<String> {
    let value = line.strip_prefix("SVPNCOOKIE=").unwrap_or(line);
    ensure!(
        !value.is_empty()
            && value.len() <= 4096
            && value
                .bytes()
                .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)),
        "expected a valid SVPNCOOKIE value (maximum 4096 bytes)"
    );
    Ok(value.to_owned())
}

fn read_cookie(reader: impl BufRead) -> Result<String> {
    // Allow for the prefix, CRLF terminator and one byte beyond the limit.
    let mut line = String::new();
    reader
        .take(4096 + 14)
        .read_line(&mut line)
        .context("reading SVPNCOOKIE from standard input")?;
    let value = line.strip_suffix('\n').unwrap_or(&line);
    cookie_value(value.strip_suffix('\r').unwrap_or(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_and_command_line_precedence() {
        let old_pin = "1".repeat(64);
        let new_pin = "F".repeat(64);
        let profile = Profile::parse(&format!("# profile\r\nhost = original\r\nport=8443\r\nusername=account\npassword=abc=def\nset-dns=1\nset-routes=0\ntrusted-cert={old_pin}\n")).unwrap();
        let args = Args::try_parse_from([
            "vpn",
            "example.org",
            "--no-dns",
            "--set-dns=1",
            "--no-dns",
            "--set-routes=1",
            "--trusted-cert",
            &new_pin,
        ])
        .unwrap();
        let cfg = args.resolve(profile).unwrap();
        assert_eq!((cfg.host.as_str(), cfg.port), ("example.org", 8443));
        assert_eq!(cfg.username, "account");
        assert_eq!(cfg.password, "abc=def");
        assert!(!cfg.set_dns);
        assert!(cfg.set_routes);
        assert_eq!(cfg.trusted_certs, vec![new_pin.to_lowercase()]);
    }

    #[test]
    fn explicit_empty_profile_and_password_disable_defaults_and_prompt() {
        let args =
            Args::try_parse_from(["vpn", "gateway", "-c", "", "-u", "user", "-p", ""]).unwrap();
        let profile = Profile::load(args.config.as_deref().map(Path::new)).unwrap();
        let config = args.resolve(profile).unwrap();
        assert!(!config.ask_password);
        assert!(config.password.is_empty());
    }

    #[test]
    fn cookies_accept_prefix_and_windows_line_endings() {
        assert_eq!(read_cookie(&b"SVPNCOOKIE=abc==\r\n"[..]).unwrap(), "abc==");
        assert!(cookie_value("abc;token=x").is_err());
        assert!(read_cookie(&b""[..]).is_err());
        assert!(read_cookie(&vec![b'a'; 6000][..]).is_err());
    }

    #[test]
    fn rejects_unsupported_config_without_disclosing_value() {
        let profile = Profile::parse("pem-passphrase = mysecret").unwrap();
        let args = Args::try_parse_from(["vpn", "gateway", "--cookie=valid"]).unwrap();
        let error = args.resolve(profile).err().unwrap().to_string();
        assert!(error.contains("pem-passphrase"));
        assert!(!error.contains("mysecret"));
    }

    #[test]
    fn validates_gateway_and_ports() {
        assert!(endpoint("[::1]:8443", 443).is_err());
        assert_eq!(endpoint("host", 443).unwrap(), ("host".into(), 443));
        for value in [
            "host:0",
            "host:65536",
            "host/path",
            "host\r\nheader",
            "[::1]foo",
        ] {
            assert!(endpoint(value, 443).is_err());
        }
    }
}
