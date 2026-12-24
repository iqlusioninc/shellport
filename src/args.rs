use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    path::PathBuf,
};

use crate::{
    authority::{Binding, Permit, TerminalSubject},
    discovery,
    routes::Routes,
    session::Options,
};
use anyhow::{Context, Result, ensure};
use clap::{ArgGroup, Parser};
use shellguard_protocol::{PORT, SessionRequest, jobs::JobRef};

#[derive(Parser, Clone)]
#[command(
    version,
    group(ArgGroup::new("job_destination").args(["inspect", "observe"])),
    group(ArgGroup::new("observer_key").args(["identity", "observer_identity"]).multiple(true)),
    about = "Shellport | ShellGuard terminal. With no host, choose a Tailscale peer."
)]
pub struct Args {
    // One table per launch, including a Jobs request that starts before
    // the first terminal exists. Cloning the launch settings shares it.
    #[arg(skip)]
    pub(crate) routes: Routes,
    #[arg(skip)]
    paired_subject: Option<std::sync::Arc<TerminalSubject>>,
    /// Hostname, IP, or bracketed IPv6 with optional UDP port.
    #[arg(value_name = "[USER@]HOST[:PORT]")]
    pub(crate) host: Option<String>,
    /// Open Activity with local sample data. No connection is made at startup.
    #[arg(long, conflicts_with_all = ["host", "list", "session", "resume"])]
    pub activity_demo: bool,
    /// Inspect one job (32 hex) or resolve its original operation (64 hex).
    #[arg(long, value_name = "JOB_OR_OP", requires = "host", conflicts_with_all = ["status", "resume", "session"])]
    inspect: Option<String>,
    /// Use only the restricted reader profile. Requires a status certificate.
    #[arg(long, value_name = "JOB", requires = "host", conflicts_with_all = ["resume", "session", "jobs_endpoint"])]
    status: Option<JobRef>,
    /// Observe one command's output with a dedicated observer certificate.
    #[arg(long, value_name = "JOB", requires_all = ["host", "observer_key"],
        conflicts_with_all = ["status", "resume", "session"])]
    observe: Option<JobRef>,
    /// Use this identity only for --observe. Required alongside a terminal.
    #[arg(long, value_name = "PATH", requires = "observe")]
    observer_identity: Option<PathBuf>,
    /// Override the observer certificate. In a pair --certificate belongs to the shell.
    #[arg(long, value_name = "PATH", requires = "observe")]
    observer_certificate: Option<PathBuf>,
    /// Keep HOST as the terminal and use this listener for --inspect or --observe.
    #[arg(long, value_name = "HOST:PORT", requires = "job_destination")]
    jobs_endpoint: Option<String>,
    /// Print visible Tailscale endpoints and exit without connecting.
    #[arg(long, conflicts_with = "host")]
    list: bool,
    /// Use this Tailscale CLI executable.
    #[arg(long, value_name = "PATH")]
    pub(crate) tailscale: Option<PathBuf>,
    /// UDP port for the picker or a target without an explicit port.
    #[arg(short='p', long, default_value_t=PORT, value_parser=clap::value_parser!(u16).range(1..))]
    pub(crate) port: u16,
    /// ShellGuard directory for this pairing.
    #[arg(long, env = "SHELLGUARD_DIR")]
    config_dir: Option<PathBuf>,
    /// User signing key (default id_ed25519 in the pairing directory).
    #[arg(short = 'i', long)]
    identity: Option<PathBuf>,
    /// User certificate (default is the identity path with -cert.pub appended).
    #[arg(long)]
    certificate: Option<PathBuf>,
    /// Remote account for the picker or a host without USER@.
    #[arg(short = 'l', long)]
    user: Option<String>,
    /// Name a shell, or select one by name or number with -r.
    #[arg(short = 'S', long)]
    session: Option<String>,
    /// Resume a detached shell. Never create one if resume fails.
    #[arg(short = 'r', long)]
    resume: bool,
    /// Require the experimental hybrid handshake. Build with --features ml-kem.
    #[arg(long)]
    ml_kem: bool,
    #[cfg(feature = "network")]
    #[command(flatten)]
    network: crate::network::Selection,
}

/// Snapshot only policy facts. No key, address, or host label confers
/// any local permission. Only the argument adapter constructs these.
#[derive(Clone, Copy)]
pub(crate) struct Launch {
    no_login: bool,
    reader: bool,
    inspect: bool,
    separate: bool,
    resume: bool,
    observer: Option<JobRef>,
}

impl Launch {
    fn read(
        no_login: bool,
        status: Option<JobRef>,
        inspect: Option<&str>,
        jobs_endpoint: Option<&str>,
        resume: bool,
        observer: Option<JobRef>,
    ) -> Self {
        Self {
            no_login,
            reader: status.is_some(),
            inspect: inspect.is_some(),
            separate: jobs_endpoint.is_some(),
            resume,
            observer,
        }
    }

    // Vary even combinations that clap rejects. The presence of a
    // reference or destination matters here, never its spelling.
    #[cfg(kani)]
    pub(crate) fn symbolic([list, reader, inspect, separate, resume]: [bool; 5]) -> Self {
        Self::read(
            list,
            reader.then_some(JobRef(kani::any())),
            inspect.then_some("job"),
            separate.then_some("host"),
            resume,
            None,
        )
    }

    #[cfg(kani)]
    pub(crate) fn symbolic_observer(flags: [bool; 5], job: JobRef) -> Self {
        Self {
            observer: Some(job),
            ..Self::symbolic(flags)
        }
    }

    pub(crate) fn observer_job(self) -> Option<JobRef> {
        self.observer
    }

    pub(crate) fn flags(self) -> [bool; 6] {
        [
            self.no_login,
            self.reader,
            self.inspect,
            self.separate,
            self.resume,
            self.observer.is_some(),
        ]
    }

    pub(crate) fn permits_terminal(self) -> bool {
        let request = if self.resume {
            SessionRequest::Resume(None)
        } else {
            SessionRequest::New(None)
        };
        self.terminal(request).is_some()
    }
}

impl Args {
    pub(crate) fn launch(&self) -> Launch {
        // Flag zero disables every login surface. A standalone service
        // stays restricted after extraction and across clones of Args.
        let no_login = self.list;
        #[cfg(feature = "network")]
        let no_login = no_login || (self.network.selected() && self.host.is_none());
        Launch::read(
            no_login,
            self.status,
            self.inspect.as_deref(),
            self.jobs_endpoint.as_deref(),
            self.resume,
            self.observe,
        )
    }

    /// Whether the window may offer a terminal. The exact request is
    /// checked again before handing a permit to a worker.
    pub fn permits_terminal(&self) -> bool {
        self.launch().permits_terminal()
    }

    pub(crate) fn terminal_permit(&self) -> Result<Permit> {
        let name = self.session.as_deref();
        let request = if self.resume {
            SessionRequest::Resume(
                name.map(str::parse)
                    .transpose()
                    .map_err(anyhow::Error::msg)?,
            )
        } else {
            SessionRequest::New(
                name.map(str::parse)
                    .transpose()
                    .map_err(anyhow::Error::msg)?,
            )
        };
        self.launch()
            .terminal(request)
            .context("Terminal unavailable for this launch")
    }

    /// Additional tabs use this window's pairing and explicit account options.
    /// Never replay the original login or a request to resume a named shell.
    pub(crate) fn new_tab(&self) -> Self {
        if !self.permits_terminal() {
            return self.clone();
        }
        Self {
            host: None,
            #[cfg(feature = "network")]
            network: Default::default(),
            session: None,
            resume: false,
            inspect: None,
            jobs_endpoint: None,
            ..self.clone()
        }
    }

    /// Move a jobs-only destination out of the terminal launch arguments.
    /// A failed inspection must never start a shell as a fallback.
    pub fn take_inspection(&mut self) -> Option<(String, String, bool)> {
        // Consume the destination once. The reader restriction belongs to
        // the entire launch, even when a caller edits the job reference.
        let reader = self.status.is_some();
        let reference = self
            .inspect
            .take()
            .or_else(|| self.status.map(|j| j.to_string()))?;
        let endpoint = self.jobs_endpoint.take().or_else(|| self.host.take())?;
        Some((endpoint, reference, reader))
    }

    fn observer_options(&self, job: JobRef) -> Result<Options> {
        let mut options = self.options();
        let terminal = if self.jobs_endpoint.is_some() {
            let (key, certificate) = options.paths(&options.directory()?);
            let observer = self.observer_identity.as_ref().context(
                "supply a separate --observer-identity for an observer alongside a terminal",
            )?;
            ensure!(*observer != key, "supply a separate --observer-identity");
            options.identity = Some(observer.clone());
            options.certificate = self.observer_certificate.clone();
            Some(certificate)
        } else {
            // A standalone launch has exactly one credential. Never drop an
            // explicit certificate and fall back to the file beside the key.
            if let Some(key) = &self.observer_identity {
                ensure!(
                    self.identity.is_none(),
                    "specify only one observer identity"
                );
                options.identity = Some(key.clone());
            }
            if let Some(cert) = &self.observer_certificate {
                ensure!(
                    self.certificate.is_none(),
                    "specify only one observer certificate"
                );
                options.certificate = Some(cert.clone());
            }
            None
        };
        options.binding.observer = Some(job);
        options.binding.terminal_certificate = terminal;
        options.binding.destination = Some(Default::default());
        Ok(options)
    }

    /// Bind the observer to one job and credential before starting any worker.
    /// Without a separate listener the entire launch stays observer-only, even
    /// after consuming the host. Refusing a paired request cannot turn it into
    /// a request signed by the terminal's key.
    pub fn take_observer(&mut self) -> Option<crate::observe::JobObserver> {
        let job = self.observe?;
        let launch = self.launch();
        if self.jobs_endpoint.is_some() {
            self.paired_subject = Some(Default::default());
        }
        let options = self.observer_options(job).ok();
        let host = self.jobs_endpoint.take().or_else(|| self.host.take())?;
        self.observer_identity = None;
        self.observer_certificate = None;
        if options.is_none() {
            // Direct library callers can skip read(). Fail closed for both
            // roles, including a second attempt to extract the destination.
            self.host = None;
        } else if self.host.is_some() {
            self.observe = None;
        }
        Some(crate::observe::JobObserver::new(
            launch,
            self.routes.clone(),
            options,
            host,
            self.port,
            job,
        ))
    }

    pub fn target(&self) -> Option<&str> {
        self.host.as_deref()
    }

    #[cfg(feature = "network")]
    fn network_shell(&self) -> Result<Option<Options>> {
        ensure!(
            self.host.is_some()
                || (self.identity.is_none()
                    && self.certificate.is_none()
                    && self.user.is_none()
                    && self.tailscale.is_none()),
            "use --network-dir, --network-identity and --network-certificate for a standalone service"
        );
        Ok(self.host.as_ref().map(|_| self.options()))
    }

    /// Give the trusted window one service choice across all launch clones.
    #[cfg(feature = "network")]
    pub fn take_network(&mut self) -> Option<crate::network::Powerbox> {
        if !self.network.selected() {
            return None;
        }
        self.network
            .take(self.ml_kem, self.network_shell().ok()?, self.routes.clone())
    }

    /// Rune can take its own headless options after the separator.
    pub fn read() -> Result<Option<Self>> {
        let args = Self::parse_from(std::env::args_os().take_while(|s| s != "--"));
        if args.list {
            for peer in discovery::discover(args.tailscale.as_deref())? {
                println!(
                    "{}\t{}\t{}",
                    peer.name,
                    SocketAddr::new(peer.addr, args.port),
                    if peer.online { "online" } else { "offline" }
                );
            }
            return Ok(None);
        }
        ensure!(
            !args.ml_kem || cfg!(feature = "ml-kem"),
            "rebuild with --features ml-kem"
        );
        if let Some(job) = args.observe {
            args.observer_options(job)?;
        }
        #[cfg(feature = "network")]
        if args.network.selected() {
            args.network.summary(args.ml_kem, args.network_shell()?)?;
        }
        Ok(Some(args))
    }

    pub(crate) fn options(&self) -> Options {
        Options {
            config_dir: self.config_dir.clone(),
            identity: self.identity.clone(),
            certificate: self.certificate.clone(),
            user: self.user.clone(),
            ml_kem: self.ml_kem,
            binding: Binding {
                terminal: self.paired_subject.clone(),
                ..Binding::default()
            },
        }
    }
}

#[test]
fn resume_does_not_fall_back_to_new() -> Result<()> {
    let mut args = Args::parse_from(["shellport"]);
    assert_eq!(args.terminal_permit()?.request(), SessionRequest::New(None));
    args.session = Some("2".into());
    assert!(args.terminal_permit().is_err());
    args.resume = true;
    assert_eq!(
        args.terminal_permit()?.request(),
        SessionRequest::Resume(Some("2".parse().unwrap()))
    );
    args.session = None;
    assert_eq!(
        args.terminal_permit()?.request(),
        SessionRequest::Resume(None)
    );
    Ok(())
}

#[test]
fn extra_tabs_keep_pairing_but_start_without_a_destination() {
    let initial = Args::parse_from([
        "shellport",
        "--config-dir",
        "demo",
        "-l",
        "tony",
        "-r",
        "-S",
        "work",
        "host",
    ]);
    let extra = initial.new_tab();
    assert_eq!(extra.config_dir, initial.config_dir);
    assert_eq!(extra.user.as_deref(), Some("tony"));
    assert!(extra.host.is_none() && extra.session.is_none() && !extra.resume);
    assert!(initial.resume);
}

pub(crate) fn resolve(
    target: &str,
    default_port: u16,
    options: &mut Options,
) -> Result<SocketAddr> {
    // Like sg, allow an account name to contain '@'. Commit the account
    // only after the complete destination has been checked.
    let (user, host) = if let Some((user, host)) = target.rsplit_once('@') {
        ensure!(
            !user.is_empty() && options.user.is_none(),
            "specify one nonempty account"
        );
        (Some(user), host)
    } else {
        (None, target)
    };
    let addr = if let Ok(addr) = host.parse::<SocketAddr>() {
        addr
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, default_port)
    } else {
        let (name, port) =
            if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
                ensure!(ip.contains(':'), "expected a bracketed IPv6 address");
                (ip, default_port)
            } else if let Some((name, port)) = host.rsplit_once(':') {
                // A bare IPv6 literal was handled above. Do not reinterpret
                // its last group as a port just because it failed to parse.
                ensure!(!name.contains(':'), "use [IPv6]:port for an inline port");
                (name, port.parse().context("invalid UDP port")?)
            } else {
                (host, default_port)
            };
        ensure!(!name.is_empty(), "missing host");
        (name, port)
            .to_socket_addrs()?
            .next()
            .context("no address for host")?
    };
    ensure!(addr.port() != 0, "specify a nonzero UDP port");
    // Use the same address family as the picker for mapped IPv4. Keep
    // a native IPv6 socket address intact, including its interface scope.
    let ip = discovery::destination(addr.ip()).context("expected a unicast destination")?;
    let addr = if ip == addr.ip() {
        addr
    } else {
        SocketAddr::new(ip, addr.port())
    };
    if let Some(user) = user {
        options.user = Some(user.to_owned());
    }
    Ok(addr)
}

#[test]
fn address_forms_do_not_require_tailscale() -> Result<()> {
    let mut options = Options::default();
    assert_eq!(
        resolve("tony@127.0.0.1:8080", PORT, &mut options)?,
        "127.0.0.1:8080".parse()?
    );
    assert_eq!(options.user.as_deref(), Some("tony"));
    assert_eq!(resolve("::1", PORT, &mut options)?, "[::1]:51821".parse()?);
    assert_eq!(
        resolve("[::1]:8000", PORT, &mut options)?,
        "[::1]:8000".parse()?
    );
    assert_eq!(resolve("[::1]", 123, &mut options)?, "[::1]:123".parse()?);
    assert_eq!(
        resolve("[::ffff:127.0.0.1]:8000", PORT, &mut options)?,
        "127.0.0.1:8000".parse()?
    );
    assert_eq!(
        resolve("[fe80::1%3]:8000", PORT, &mut options)?,
        "[fe80::1%3]:8000".parse()?
    );
    assert!(resolve("other@::1", PORT, &mut options).is_err());
    assert_eq!(options.user.as_deref(), Some("tony"));
    Ok(())
}

#[test]
fn reject_bad_destinations_without_changing_login() -> Result<()> {
    let mut options = Options::default();
    for host in [
        "",
        "0.0.0.0",
        "[::]:1234",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "::ffff:0.0.0.0",
        "::ffff:224.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "[127.0.0.1]",
        "::1:51821",
    ] {
        assert!(
            resolve(&format!("tony@{host}"), PORT, &mut options).is_err(),
            "{host}"
        );
        assert!(options.user.is_none());
    }
    resolve("tony@example.org@127.0.0.1", PORT, &mut options)?;
    assert_eq!(options.user.as_deref(), Some("tony@example.org"));
    Ok(())
}
