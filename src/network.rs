//! The trusted window owns one service offer. It can show a description,
//! decline by dropping the offer, or issue a single bounded launch plan.
//! Only the child loads credentials and runs the ShellGuard adapter.

mod process;

use crate::{Wake, routes::Routes, session::Options};
use anyhow::{Context, Result, ensure};
use clap::ArgGroup;
use std::{
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

pub use process::{Running, State};

#[derive(Clone, Default, clap::Args)]
#[command(next_help_heading = "Network", group(ArgGroup::new("service_kind").args(["local", "remote", "upload", "download"])))]
pub(crate) struct Selection {
    /// Review one experimental service. Omit HOST to open only Network.
    #[arg(long, value_name = "USER@IP:PORT",
        requires_all = ["network_dir", "network_identity", "name", "service_kind"],
        conflicts_with_all = ["status","inspect","observe","list","activity_demo","session","resume"])]
    network: Option<String>,
    /// Separate device pairing directory for this service.
    #[arg(long, requires = "network")]
    network_dir: Option<PathBuf>,
    /// Explicit service signing key. No fallback to the terminal identity.
    #[arg(long, requires = "network")]
    network_identity: Option<PathBuf>,
    /// Service certificate [default: NETWORK_IDENTITY-cert.pub].
    #[arg(long, requires = "network")]
    network_certificate: Option<PathBuf>,
    /// Exact service label agreed with the operator of sgd network.
    #[arg(long, requires = "network")]
    name: Option<String>,
    /// Maximum local service lifetime including setup [default: 90].
    #[arg(long, requires = "network", value_parser = clap::value_parser!(u64).range(1..=86400))]
    lease_seconds: Option<u64>,
    /// Listen on this computer and connect on the server.
    #[arg(short='L', requires = "network", value_name = "127.0.0.1:PORT:127.0.0.1:PORT", value_parser=ports)]
    local: Option<(u16, u16)>,
    /// Listen on the server and connect on this computer.
    #[arg(short='R', requires = "network", value_name = "127.0.0.1:PORT:127.0.0.1:PORT", value_parser=ports)]
    remote: Option<(u16, u16)>,
    /// Local source file to send.
    #[arg(long, requires_all = ["network","bytes"], value_name="PATH")]
    upload: Option<PathBuf>,
    /// New local destination. Never overwrite an existing file.
    #[arg(long, requires_all = ["network","bytes"], value_name="PATH")]
    download: Option<PathBuf>,
    /// Exact file length agreed in advance.
    #[arg(long, requires = "network", conflicts_with_all=["local","remote"])]
    bytes: Option<u64>,
    #[arg(skip)]
    spent: Arc<AtomicBool>,
}

fn ports(spec: &str) -> Result<(u16, u16)> {
    let (listen, target) = spec
        .strip_prefix("127.0.0.1:")
        .and_then(|s| s.split_once(":127.0.0.1:"))
        .context("expected 127.0.0.1:PORT:127.0.0.1:PORT")?;
    let target = target.parse()?;
    ensure!(target != 0, "missing backend port");
    Ok((listen.parse()?, target))
}

/// Pure display data. Editing a copy cannot affect the offer or plan.
///
/// ```compile_fail
/// fn forge(info: shellport::network::Summary) {
///     let _ = info.grant(shellport::network::Lease::Full);
/// }
/// ```
#[derive(Clone, Debug)]
pub struct Summary {
    pub endpoint: SocketAddr,
    pub user: String,
    pub name: String,
    pub lease_seconds: u64,
    pub hybrid: bool,
    pub operation: Operation,
    pub pairing: String,
    pub identity: String,
    pub certificate: String,
}

/// The listener and target are always IPv4 loopback on opposite hosts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    Local { listen: u16, target: u16 },
    Remote { listen: u16, target: u16 },
    Upload { path: String, bytes: u64 },
    Download { path: String, bytes: u64 },
}

// A path must survive presentation and argv round trips exactly. Never
// replace invalid UTF-8, expand shell syntax, or follow symlinks here.
// The adapter independently checks open descriptors when a copy starts.
fn visible(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && !value.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' |
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
}

fn local_path(path: &Path) -> Result<String> {
    ensure!(
        !path.as_os_str().is_empty() && !path.components().any(|c| c == Component::ParentDir),
        "choose a path without parent traversal"
    );
    let absolute = std::path::absolute(path)?;
    Ok(absolute
        .to_str()
        .filter(|s| visible(s))
        .context("service paths must be readable single-line UTF-8")?
        .to_owned())
}

impl Selection {
    pub(crate) fn selected(&self) -> bool {
        self.network.is_some()
    }

    pub(crate) fn summary(&self, hybrid: bool, shell: Option<Options>) -> Result<Summary> {
        ensure!(
            !hybrid || cfg!(feature = "ml-kem"),
            "rebuild with --features ml-kem"
        );
        let (user, endpoint) = self
            .network
            .as_deref()
            .and_then(|s| s.rsplit_once('@'))
            .context("expected --network USER@IP:PORT")?;
        let endpoint: SocketAddr = endpoint
            .parse()
            .context("use a numeric network UDP endpoint")?;
        ensure!(
            !endpoint.ip().to_canonical().is_unspecified() && endpoint.port() != 0,
            "invalid service endpoint"
        );
        ensure!(
            visible(user) && !user.contains(':') && user.len() <= 255,
            "invalid service account"
        );
        let name = self
            .name
            .as_deref()
            .filter(|name| visible(name) && name.len() <= 128)
            .context("invalid service name")?;
        let dir = self.network_dir.as_deref().context("missing pairing")?;
        let pairing = local_path(dir)?;
        let key = self
            .network_identity
            .as_deref()
            .context("missing network key")?;
        let identity = local_path(key)?;
        let certificate = match &self.network_certificate {
            Some(path) => local_path(path)?,
            None => format!("{identity}-cert.pub"),
        };
        if let Some(options) = shell {
            ensure!(
                Path::new(&pairing) != std::path::absolute(options.directory()?)?,
                "use a separate network pairing directory"
            );
        }
        let operation = match (
            self.local,
            self.remote,
            &self.upload,
            &self.download,
            self.bytes,
        ) {
            (Some((listen, target)), None, None, None, None) => Operation::Local { listen, target },
            (None, Some((listen, target)), None, None, None) => {
                Operation::Remote { listen, target }
            }
            (None, None, Some(path), None, Some(bytes)) => Operation::Upload {
                path: local_path(path)?,
                bytes,
            },
            (None, None, None, Some(path), Some(bytes)) => Operation::Download {
                path: local_path(path)?,
                bytes,
            },
            _ => anyhow::bail!("choose one forward or file transfer"),
        };
        Ok(Summary {
            endpoint,
            user: user.to_owned(),
            name: name.to_owned(),
            lease_seconds: self.lease_seconds.unwrap_or(90),
            hybrid,
            operation,
            pairing,
            identity,
            certificate,
        })
    }

    pub(crate) fn take(
        &self,
        hybrid: bool,
        shell: Option<Options>,
        routes: Routes,
    ) -> Option<Powerbox> {
        // Derive the offer here. There is no route back from an editable
        // display copy to an executable operation.
        let summary = self.summary(hybrid, shell).ok()?;

        // A terminal worker can have a clone of the original launch.
        // All clones share one choice. Closing a pane never refunds it.
        (!self.spent.swap(true, Ordering::AcqRel)).then_some(Powerbox { summary, routes })
    }
}

/// Local lifetime, including setup. The two peers set independent limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lease {
    /// Try the service for at most 30 seconds.
    Short,
    /// Use the ceiling specified by the local operator.
    Full,
}

impl Lease {
    /// Display and grant use the same calculation, including tiny ceilings.
    pub fn seconds(self, offer: &Summary) -> u64 {
        match self {
            Self::Short => offer.lease_seconds.min(30),
            Self::Full => offer.lease_seconds,
        }
    }
}

/// A single-offer powerbox held by the trusted local chooser. The chooser
/// has delegation authority. Only give a requester the issued [Plan].
/// Dropping this object declines the offer without opening anything.
///
/// ```compile_fail
/// fn copy(offer: shellport::network::Powerbox) { let _ = offer.clone(); }
/// ```
/// ```compile_fail
/// fn twice(offer: shellport::network::Powerbox) {
///     use shellport::network::Lease;
///     let _ = offer.grant(Lease::Short);
///     let _ = offer.grant(Lease::Full);
/// }
/// ```
pub struct Powerbox {
    summary: Summary,
    routes: Routes,
}

impl Powerbox {
    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Consume the local choice. Only the lifetime can decrease. No
    /// peer, path, credential, or operation comes from the requester.
    pub fn grant(mut self, lease: Lease) -> Plan {
        self.summary.lease_seconds = lease.seconds(&self.summary);
        Plan {
            approved: (Instant::now(), SystemTime::now()),
            summary: self.summary,
            routes: self.routes,
        }
    }
}

/// Permission to start the exact operation shown in the window once.
///
/// ```compile_fail
/// fn copy(plan: shellport::network::Plan) { let _ = plan.clone(); }
/// ```
/// ```compile_fail
/// fn change(plan: &mut shellport::network::Plan) { plan.summary().name.clear(); }
/// ```
/// ```compile_fail
/// fn twice(plan: shellport::network::Plan) {
///     let _ = plan.start(std::sync::Arc::new(|| {}));
///     let _ = plan.start(std::sync::Arc::new(|| {}));
/// }
/// ```
pub struct Plan {
    approved: (Instant, SystemTime),
    summary: Summary,
    routes: Routes,
}

impl Plan {
    // Charge retention by a caller and time waiting for a reservation.
    // Clock failure or a backwards wall jump cannot extend the grant.
    fn remaining(&self) -> Option<Duration> {
        let nanos = |d: Duration| u64::try_from(d.as_nanos()).ok();
        crate::authority::remaining(
            nanos(Duration::from_secs(self.summary.lease_seconds))?,
            nanos(self.approved.0.elapsed())?,
            self.approved.1.elapsed().ok().and_then(nanos),
        )
        .map(Duration::from_nanos)
    }

    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Spend this plan once. All socket and file work happens outside Rune.
    pub fn start(self, wake: Wake) -> Result<Running> {
        process::start(self, wake)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use clap::Parser;
    use shellguard_protocol::{
        SessionRequest,
        jobs::{JobRef, Request},
    };

    const SERVICE: [&str; 9] = [
        "shellport",
        "--network",
        "alice@127.0.0.1:51822",
        "--network-dir",
        "/private/service",
        "--network-identity",
        "/private/service/key",
        "--name",
        "build artifact",
    ];
    const FORWARD: [&str; 2] = ["-L", "127.0.0.1:0:127.0.0.1:3000"];

    #[test]
    fn a_held_plan_cannot_restart_the_lease() {
        let mut args = Args::parse_from(SERVICE.into_iter().chain(FORWARD));
        let mut plan = args.take_network().unwrap().grant(Lease::Short);
        let start = plan.approved;
        let limit = Duration::from_secs(30);
        assert!(plan.remaining().unwrap() <= limit);
        plan.approved.0 -= limit;
        assert!(plan.remaining().is_none());
        plan.approved = (start.0, start.1 - limit);
        assert!(plan.remaining().is_none());
        plan.approved = (start.0, start.1 + limit);
        assert!(
            plan.start(Arc::new(|| panic!("expired plan started")))
                .is_err()
        );
    }

    #[test]
    fn one_plan_across_clones_cannot_grant_a_login() {
        let mut args = Args::parse_from(SERVICE.into_iter().chain(FORWARD));
        let mut clone = args.clone();
        let plan = args.take_network().unwrap().grant(Lease::Full);
        assert!(args.take_network().is_none() && clone.take_network().is_none());
        assert_eq!(plan.summary().certificate, "/private/service/key-cert.pub");
        assert_eq!(
            plan.summary().operation,
            Operation::Local {
                listen: 0,
                target: 3000
            }
        );
        for copy in [args, clone.new_tab()] {
            assert!(!copy.permits_terminal());
            let launch = copy.launch();
            let job = JobRef([1; 16]);
            assert!(
                launch
                    .query(true, SessionRequest::Jobs(Request::Status(job)))
                    .is_none()
            );
            assert!(
                launch
                    .query(false, SessionRequest::Jobs(Request::Inspect(job)))
                    .is_none()
            );
            assert!(launch.observe(job, [None; 2]).is_none());
        }
    }

    #[test]
    fn selection_can_only_shorten_the_local_lease() {
        for (ceiling, short) in [(1, 1), (29, 29), (30, 30), (31, 30), (86400, 30)] {
            for (choice, seconds) in [(Lease::Full, ceiling), (Lease::Short, short)] {
                let mut args = Args::parse_from(
                    SERVICE
                        .into_iter()
                        .chain(FORWARD)
                        .chain(["--lease-seconds", &ceiling.to_string()]),
                );
                let offer = args.take_network().unwrap();
                let mut copy = offer.summary().clone();
                copy.lease_seconds = 86400;
                copy.name.clear();
                copy.operation = Operation::Upload {
                    path: "other".into(),
                    bytes: 0,
                };
                let plan = offer.grant(choice);
                assert_eq!(plan.summary().lease_seconds, seconds);
                assert_eq!(plan.summary().name, "build artifact");
                assert_eq!(
                    plan.summary().operation,
                    Operation::Local {
                        listen: 0,
                        target: 3000
                    }
                );
                assert!(args.clone().take_network().is_none());
            }
        }
    }

    #[test]
    fn paired_keys_and_paths_are_independent() {
        let mut args = Args::parse_from(SERVICE.into_iter().chain([
            "host",
            "--config-dir",
            "/shell",
            "-i",
            "/shell/key",
            "--network-certificate",
            "/explicit.pub",
            "--download",
            "/tmp/files/report 1",
            "--bytes",
            "0",
        ]));
        let plan = args.take_network().unwrap();
        assert!(args.permits_terminal() && args.new_tab().take_network().is_none());
        assert_eq!(
            args.options().identity.as_deref(),
            Some(Path::new("/shell/key"))
        );
        assert_eq!(plan.summary().certificate, "/explicit.pub");
        let mut copy = plan.summary().clone();
        copy.name.clear();
        assert_eq!(plan.summary().name, "build artifact");
        assert_eq!(
            plan.summary().operation,
            Operation::Download {
                path: "/tmp/files/report 1".into(),
                bytes: 0
            }
        );
    }

    #[test]
    fn reject_ambiguous_operations_and_unreadable_paths() {
        for extra in [
            &["--upload", "file"][..],
            &["--download", "file", "--bytes", "42", "--upload", "other"],
            &["-L", "0.0.0.0:0:127.0.0.1:80"],
            &["-R", "127.0.0.1:80:127.0.0.1:0"],
            &["-L", FORWARD[1], "--bytes", "1"],
            &["-L", FORWARD[1], "--lease-seconds", "86401"],
            &["-R", FORWARD[1], "--activity-demo"],
            &["-L", FORWARD[1], "--list"],
            &[
                "-L",
                FORWARD[1],
                "--status",
                "00000000000000000000000000000001",
                "jobs",
            ],
        ] {
            assert!(
                Args::try_parse_from(SERVICE.into_iter().chain(extra.iter().copied())).is_err(),
                "{extra:?}"
            );
        }
        for path in ["../secret", "report\nkey", "photo\u{202e}pdf"] {
            let mut args = Args::parse_from(
                SERVICE
                    .into_iter()
                    .chain(["--upload", path, "--bytes", "1"]),
            );
            assert!(args.take_network().is_none() && !args.permits_terminal());
        }
    }

    #[test]
    fn occupied_listener_never_launches_a_worker() {
        let mut args = Args::parse_from(SERVICE.into_iter().chain(FORWARD));
        let plan = args.take_network().unwrap().grant(Lease::Short);
        let _terminal = args
            .routes
            .terminal()
            .resolve(plan.summary().endpoint)
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let running = plan
            .start(Arc::new(move || {
                let _ = tx.send(());
            }))
            .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert!(matches!(running.poll(),Some(State::Failed(s)) if s.contains("listener")));
        assert!(
            args.routes
                .terminal()
                .resolve("127.0.0.1:51822".parse().unwrap())
                .is_err()
        );
    }
}
