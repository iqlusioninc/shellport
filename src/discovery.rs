//! Enumerate candidate endpoints through the installed Tailscale client.
//!
//! `Online` describes a peer's control-plane connection. Neither the name
//! nor that flag proves the peer runs ShellGuard or establishes its identity.
//! Select the address locally and leave authentication to ShellGuard.

use std::{
    collections::{HashMap, HashSet},
    io::{self, Read},
    net::IpAddr,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub name: String,
    pub addr: IpAddr,
    pub online: bool,
}

/// A ShellGuard handshake is directed at one device. Apply the same checks
/// to the picker and to explicit hosts, including IPv4-mapped IPv6 addresses.
pub(crate) fn destination(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        None
    } else {
        Some(ip)
    }
}

/// Run on a worker. An explicit executable overrides all launcher defaults.
pub fn discover(command: Option<&Path>) -> Result<Vec<Endpoint>> {
    let (reader, mut child) = launch(command)?;
    let result = read_status(reader, &mut child);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    parse(&result?)
}

fn launch(command: Option<&Path>) -> Result<(UnixStream, Child)> {
    let defaults = [
        Path::new("tailscale"),
        #[cfg(target_os = "macos")]
        Path::new("/usr/local/bin/tailscale"),
        #[cfg(target_os = "macos")]
        Path::new("/opt/homebrew/bin/tailscale"),
        #[cfg(target_os = "macos")]
        Path::new("/Applications/Tailscale.app/Contents/MacOS/Tailscale"),
    ];
    let programs = match &command {
        Some(path) => std::slice::from_ref(path),
        None => &defaults,
    };
    for &program in programs {
        // A socket pair lets us put a deadline on stdout without blocking
        // on a full pipe or leaving a reader thread behind after a timeout.
        let (reader, writer) = UnixStream::pair()?;
        let spawned = Command::new(program)
            .args(["status", "--json"])
            // macOS can use the GUI executable as the CLI.
            .env("TAILSCALE_BE_CLI", "1")
            .stdin(Stdio::null())
            .stdout(OwnedFd::from(writer))
            .stderr(Stdio::null())
            .spawn();
        match spawned {
            Ok(child) => return Ok((reader, child)),
            Err(e) if command.is_none() && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("launch {}", program.display())),
        }
    }
    bail!("Tailscale CLI not found. Install Tailscale or specify its executable.")
}

fn read_status(mut reader: UnixStream, child: &mut Child) -> Result<Vec<u8>> {
    const MAX_BYTES: usize = 16 * 1024 * 1024;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    reader.set_read_timeout(Some(Duration::from_millis(100)))?;
    while Instant::now() < deadline {
        match reader.read(&mut buf) {
            Ok(0) => {
                // The command may close stdout before it exits.
                if let Some(status) = child.try_wait()? {
                    ensure!(
                        status.success(),
                        "tailscale status --json failed ({status})"
                    );
                    return Ok(data);
                }
                thread::sleep(Duration::from_millis(2));
            }
            Ok(n) => {
                ensure!(
                    data.len() + n <= MAX_BYTES,
                    "Tailscale status exceeds 16 MiB"
                );
                data.extend_from_slice(&buf[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e).context("read Tailscale status"),
        }
    }
    bail!("tailscale status --json timed out after 5 seconds")
}

// Project only the fields we need from tailscale/ipn/ipnstate.Status.
// The Peer map can be null. Self, public endpoints, and advertised
// subnet routes are deliberately absent from this projection.
#[derive(Deserialize)]
struct Status {
    #[serde(rename = "BackendState")]
    state: Option<String>,
    #[serde(rename = "Peer")]
    peers: Option<HashMap<String, Peer>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Peer {
    #[serde(rename = "DNSName")]
    dns_name: String,
    host_name: String,
    #[serde(rename = "TailscaleIPs")]
    addresses: Option<Vec<IpAddr>>,
    online: bool,
}

pub(super) fn label(name: &str) -> Option<&str> {
    let name = name.trim().trim_end_matches('.');
    // A peer label must occupy one line and cannot change the direction
    // of adjacent UI text. Preserve ordinary Unicode host names.
    let invalid = |c: char| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    (!name.is_empty() && name.len() <= 253 && !name.contains(invalid)).then_some(name)
}

// Keep peer labels distinct from navigation controls, including
// the single-digit labels used when the window becomes narrow.
fn local_tab(name: &str) -> bool {
    let first = name.split_ascii_whitespace().next().unwrap_or_default();
    [
        "Activity", "Jobs", "Terminal", "Output", "Actions", "O", "Network", "N",
    ]
    .iter()
    .any(|word| first.eq_ignore_ascii_case(word))
        || matches!(name.as_bytes(), [b'0'..=b'9'])
}

// Used for a direct host and the fallback when two short names match.
pub(super) fn route_title(route: &str) -> String {
    if local_tab(route) {
        format!("Host {route}")
    } else {
        route.into()
    }
}

/// Format a tab once, from the local destination and the picker's snapshot.
/// Never use the resulting name to resolve an address or select a pairing.
pub(crate) fn tab_host(target: &str, peers: &[Endpoint]) -> Option<String> {
    // Match the last '@' used by the login parser. Leave a bare IPv6
    // literal intact, including its final group.
    let host = target.rsplit('@').next()?;
    let host = if let Some(ip) = host.strip_prefix('[') {
        ip.split_once(']')?.0
    } else if let Some((name, port)) = host.split_once(':')
        && !port.contains(':')
    {
        name
    } else {
        host
    };
    let host = label(host)?;
    let name = if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = ip.to_canonical();
        // The picker connects by IP. Recover its display name even when
        // the user types that address with a different port via Ctrl-L.
        if ip.is_loopback() {
            return Some("localhost".into());
        } else if let Some(peer) = peers.iter().find(|peer| peer.addr == ip) {
            if peer.name.parse::<IpAddr>().is_ok() {
                return Some(ip.to_string());
            }
            peer.name.as_str()
        } else {
            return Some(ip.to_string());
        }
    } else if host.to_ascii_lowercase().ends_with(".ts.net") {
        host
    } else {
        return Some(route_title(host));
    };

    // A remote machine can be called "localhost" or "jobs". In that
    // case keep the explicit destination instead of the suggested name.
    let short = name.split('.').next()?.trim();
    if short.is_empty() || short.eq_ignore_ascii_case("localhost") || local_tab(short) {
        return Some(host.to_owned());
    }
    Some(short.to_owned())
}

fn parse(json: &[u8]) -> Result<Vec<Endpoint>> {
    let status: Status = serde_json::from_slice(json).context("invalid Tailscale status JSON")?;
    match status.state.as_deref() {
        Some("Running" | "Starting") | None => {}
        Some("NeedsLogin") => bail!("Sign in to Tailscale to list peers."),
        Some("NeedsMachineAuth") => bail!("Approve this device in Tailscale to list peers."),
        _ => bail!("Connect Tailscale to list peers."),
    }

    let mut result = Vec::new();
    for peer in status.peers.unwrap_or_default().into_values() {
        let Some(addr) = peer
            .addresses
            .unwrap_or_default()
            .into_iter()
            .filter_map(destination)
            .min_by_key(|ip| (ip.is_ipv6(), *ip))
        else {
            continue;
        };
        let name = label(&peer.dns_name)
            .or_else(|| label(&peer.host_name))
            .map_or_else(|| addr.to_string(), str::to_owned);
        result.push(Endpoint {
            name,
            addr,
            online: peer.online,
        });
    }

    result.sort_unstable_by(|a, b| (!a.online, &a.name, a.addr).cmp(&(!b.online, &b.name, b.addr)));
    let mut seen = HashSet::new();
    result.retain(|peer| seen.insert(peer.addr));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_are_local_to_the_tab() -> Result<()> {
        let peers = parse(br#"{"Peer":{
            "a":{"DNSName":"build-2.tail123.ts.net.","HostName":"build","TailscaleIPs":["100.64.0.5"]},
            "b":{"HostName":"backup","TailscaleIPs":["fd7a:115c:a1e0::7"]},
            "c":{"TailscaleIPs":["100.64.0.8"]}
        }}"#)?;
        for (target, expected) in [
            ("100.64.0.5", "build-2"),
            ("dev@example.org@100.64.0.5:2222", "build-2"),
            ("[fd7a:115c:a1e0::7]:2222", "backup"),
            ("100.64.0.8", "100.64.0.8"),
            ("100.64.0.9:2222", "100.64.0.9"),
            ("dev@build-2.tail123.TS.NET.:2222", "build-2"),
            ("dev@build.example.org:1234", "build.example.org"),
            ("dev@[fe80::1%3]:2222", "fe80::1%3"),
            ("2001:db8::42", "2001:db8::42"),
            ("[::1]", "localhost"),
        ] {
            assert_eq!(
                tab_host(target, &peers).as_deref(),
                Some(expected),
                "{target}"
            );
        }
        assert!(peers.iter().any(|p| p.name == "build-2.tail123.ts.net"));
        assert_eq!(tab_host("bad\u{202e}name:2222", &peers), None);
        Ok(())
    }

    #[test]
    fn a_peer_cannot_name_its_tab_after_a_different_address_or_a_local_tab() {
        for name in [
            "localhost.tail.ts.net",
            "Jobs",
            "Activity.tail.ts.net",
            "Output.tail.ts.net",
            "Network.tail.ts.net",
            "n",
            "O",
            "Actions",
            "aCTiviTy",
            "0",
            "Terminal",
            "Terminal 2",
            "3",
            "127.0.0.1",
        ] {
            let peer = Endpoint {
                name: name.into(),
                addr: "100.64.0.7".parse().unwrap(),
                online: true,
            };
            assert_eq!(
                tab_host("100.64.0.7", &[peer]).as_deref(),
                Some("100.64.0.7")
            );
        }
    }

    #[test]
    fn explicit_hosts_do_not_impersonate_local_navigation() {
        for host in [
            "Activity", "0", "Jobs", "Terminal", "output", "o", "Actions", "Network", "N",
        ] {
            assert_eq!(tab_host(host, &[]), Some(format!("Host {host}")));
        }
        assert_eq!(
            tab_host("user@activity.tail.ts.net:22", &[]).as_deref(),
            Some("activity.tail.ts.net")
        );
    }

    #[test]
    fn only_peers_with_tailnet_ips_in_stable_order() -> Result<()> {
        let status = r#"{
            "BackendState":"Running",
            "Self":{"TailscaleIPs":["100.64.0.1"]},
            "Peer":{
                "n1":{"HostName":"other", "DNSName":"dev.example.ts.net.",
                      "Online":true, "TailscaleIPs":["fd7a:115c:a1e0::1","100.64.0.3"]},
                "n2":{"HostName":"backup", "Online":false, "TailscaleIPs":["100.64.0.4"]},
                "n3":{"HostName":"dev.example.ts.net", "Online":true, "TailscaleIPs":["100.64.0.2"]},
                "n4":{"HostName":"unused", "TailscaleIPs":null, "PrimaryRoutes":["10.0.0.0/8"]},
                "n5":{"HostName":"münchen", "Online":true, "TailscaleIPs":["fd7a:115c:a1e0::7"]},
                "n6":{"HostName":"duplicate", "Online":false, "TailscaleIPs":["100.64.0.2"]}
            }
        }"#;
        let endpoints = parse(status.as_bytes())?;
        assert_eq!(endpoints.len(), 4);
        assert_eq!(endpoints[0].addr, IpAddr::from([100, 64, 0, 2]));
        assert_eq!(endpoints[1].addr, IpAddr::from([100, 64, 0, 3]));
        assert_eq!(endpoints[1].name, "dev.example.ts.net");
        assert_eq!(endpoints[2].name, "münchen");
        assert!(endpoints[2].addr.is_ipv6());
        assert!(!endpoints[3].online);
        Ok(())
    }

    #[test]
    fn ignore_non_destinations_and_deduplicate_mapped_addresses() -> Result<()> {
        let endpoints = parse(
            br#"{"Peer":{
            "bad":{"TailscaleIPs":["0.0.0.0","::","255.255.255.255","::ffff:224.0.0.1"]},
            "v6":{"TailscaleIPs":["::ffff:100.64.0.8"],"Online":true},
            "v4":{"TailscaleIPs":["100.64.0.8"]}
        }}"#,
        )?;
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].addr, IpAddr::from([100, 64, 0, 8]));
        assert!(endpoints[0].online);
        Ok(())
    }

    #[test]
    fn unprintable_labels_fall_back_to_address() -> Result<()> {
        let endpoints = parse(br#"{"Peer":{"n":{"DNSName":"bad\nname","HostName":"a\u202eb","TailscaleIPs":["100.64.0.2"]}}}"#)?;
        assert_eq!(endpoints[0].name, "100.64.0.2");
        Ok(())
    }

    #[test]
    fn empty_and_unavailable_are_different() -> Result<()> {
        assert!(parse(br#"{"BackendState":"Running","Peer":null}"#)?.is_empty());
        assert!(parse(br#"{"BackendState":"NeedsLogin","Peer":null}"#).is_err());
        assert!(parse(b"not JSON").is_err());
        Ok(())
    }
}
