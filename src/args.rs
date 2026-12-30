use std::{
    net::{IpAddr, SocketAddr, SocketAddrV6, ToSocketAddrs},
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
use shellguard_protocol::{PORT, SessionRequest, history::MAX_LINES, jobs::JobRef};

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
    /// Use this Tailscale CLI executable for discovery only.
    #[arg(long, value_name = "PATH")]
    pub(crate) tailscale: Option<PathBuf>,
    /// Experimental. Enroll one ephemeral Tailscale node per connection using DIR/tailscale.authkey.
    #[cfg_attr(feature = "tailscale", arg(long, conflicts_with_all = ["tailscale", "list", "activity_demo"]))]
    #[cfg_attr(
        all(feature = "tailscale", feature = "network"),
        arg(conflicts_with = "network")
    )]
    #[cfg_attr(not(feature = "tailscale"), arg(skip))]
    embedded_tailscale: bool,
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
    /// Request up to N lines of shell history per pane (0 disables, default 4096).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(..=i64::from(MAX_LINES)))]
    scrollback_lines: Option<u16>,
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

    /// Describe an inspector or observer selector with the effective UDP
    /// port and any explicit account, including -p and -l. Never resolve
    /// DNS, read credentials or use this display string to select a target.
    pub fn review_endpoint(&self, target: &str) -> Option<String> {
        if target.len() > 512 || !target.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let mut options = self.options();
        let host = split_user(target, &mut options).ok()?;
        let (host, _) = explicit_port(host, self.port).ok()?;
        Some(match options.user {
            Some(user) => format!("{user}@{host}"),
            None => host,
        })
    }

    pub fn target(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Use an embedded node instead of the host's network for every connection.
    /// This includes refreshes, reattachments, and additional tabs.
    pub fn embedded_tailscale(&self) -> bool {
        self.embedded_tailscale
    }

    /// The server can impose a smaller limit, including zero.
    pub(crate) fn scrollback_lines(&self) -> u16 {
        self.scrollback_lines.unwrap_or(MAX_LINES)
    }

    // Only the window reads preferences. Additional tabs inherit its
    // choice, and a command-line override skips the file altogether.
    fn load_preferences(
        &mut self,
        locate: impl FnOnce() -> Result<PathBuf, confy::ConfyError>,
    ) -> Result<()> {
        #[derive(Default, serde::Deserialize, serde::Serialize)]
        #[serde(deny_unknown_fields)]
        struct Preferences {
            scrollback_lines: Option<u16>,
        }

        // An owner inspection can open a fresh picker after the window
        // takes its destination. Honor a zero limit there too.
        if self.scrollback_lines.is_some() || (self.inspect.is_none() && !self.permits_terminal()) {
            return Ok(());
        }

        // confy normally creates a file on first load. Leave a fresh
        // installation alone until the user opts into a preferences file.
        let path = locate()?;
        if path.try_exists()? {
            let prefs: Preferences =
                confy::load_path(&path).with_context(|| format!("reading {}", path.display()))?;
            ensure!(
                prefs.scrollback_lines.is_none_or(|n| n <= MAX_LINES),
                "scrollback_lines in {} must be in 0..={MAX_LINES}",
                path.display()
            );
            self.scrollback_lines = prefs.scrollback_lines;
        }
        Ok(())
    }

    #[cfg(feature = "network")]
    fn network_shell(&self) -> Result<Option<Options>> {
        ensure!(
            !self.embedded_tailscale(),
            "Network services require a separate launch using native UDP"
        );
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
        let mut args = Self::parse_from(std::env::args_os().take_while(|s| s != "--"));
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
        args.load_preferences(|| confy::get_configuration_file_path("shellport", "config"))?;
        Ok(Some(args))
    }

    pub(crate) fn options(&self) -> Options {
        Options {
            config_dir: self.config_dir.clone(),
            identity: self.identity.clone(),
            certificate: self.certificate.clone(),
            user: self.user.clone(),
            ml_kem: self.ml_kem,
            embedded_tailscale: self.embedded_tailscale(),
            binding: Binding {
                terminal: self.paired_subject.clone(),
                ..Binding::default()
            },
        }
    }
}

#[test]
fn scrollback_limit_is_local_bounded_and_inherited() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config.toml");
    let read = || -> Result<Args> {
        let mut args = Args::parse_from(["shellport"]);
        args.load_preferences(|| Ok(path.clone()))?;
        Ok(args)
    };
    assert_eq!(read()?.scrollback_lines(), MAX_LINES);
    assert!(!path.try_exists()?);
    std::fs::write(&path, "scrollback_lines = 128")?;
    assert_eq!(read()?.new_tab().scrollback_lines(), 128);
    std::fs::write(&path, "scrollback_lines = 0")?;
    assert_eq!(read()?.scrollback_lines(), 0);
    let mut owner = Args::parse_from(["shellport", "--inspect", "job", "host"]);
    owner.load_preferences(|| Ok(path.clone()))?;
    assert!(owner.take_inspection().is_some());
    assert_eq!(owner.new_tab().scrollback_lines(), 0);

    std::fs::write(&path, "scrollback_lines = 4097")?;
    assert!(read().is_err());
    assert!(Args::try_parse_from(["shellport", "--scrollback-lines", "4097"]).is_err());

    let mut args = Args::parse_from(["shellport", "--scrollback-lines", "0"]);
    args.load_preferences(|| panic!("explicit limit must skip preferences"))?;
    assert_eq!(args.new_tab().scrollback_lines(), 0);
    let mut jobs = Args::parse_from([
        "shellport",
        "--status",
        &JobRef([2; 16]).to_string(),
        "host",
    ]);
    jobs.load_preferences(|| panic!("status readers must skip preferences"))?;
    Ok(())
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

#[test]
fn cli_discovery_does_not_enable_an_embedded_node() -> Result<()> {
    let args = Args::try_parse_from(["shellport", "--tailscale", "custom-cli"])?;
    assert_eq!(args.tailscale, Some("custom-cli".into()));
    assert!(!args.options().embedded_tailscale());
    #[cfg(not(feature = "tailscale"))]
    assert!(Args::try_parse_from(["shellport", "--embedded-tailscale", "host"]).is_err());
    Ok(())
}

#[cfg(feature = "tailscale")]
#[test]
fn embedded_route_is_explicit_and_inherited() -> Result<()> {
    let parse = |flags: &[&str]| {
        Args::try_parse_from(
            ["shellport", "--embedded-tailscale"]
                .into_iter()
                .chain(flags.iter().copied()),
        )
    };
    let args = parse(&["tony@peer.invalid:8000"])?;
    assert!(args.embedded_tailscale());
    let mut options = args.new_tab().options();
    assert!(options.embedded_tailscale());
    assert!(resolve("127.0.0.1", PORT, &mut options).is_err());
    assert!(parse(&["--list"]).is_err());
    assert!(parse(&["--activity-demo"]).is_err());
    assert!(parse(&["--tailscale", "custom-cli"]).is_err());
    #[cfg(feature = "network")]
    assert_eq!(
        parse(&["--network", "tony@127.0.0.1:8000"])
            .err()
            .unwrap()
            .kind(),
        clap::error::ErrorKind::ArgumentConflict
    );
    Ok(())
}

#[cfg(feature = "tailscale")]
#[test]
fn tailnet_ports_match_the_restricted_service() -> Result<()> {
    use shellguard::tokio::tailscale::Target;
    for (input, expected, port) in [
        ("peer.invalid.", "peer.invalid", PORT),
        ("peer:42", "peer", 42),
        ("100.64.0.1:42", "100.64.0.1", 42),
        ("[::ffff:100.64.0.1]:42", "100.64.0.1", 42),
        ("[fd7a:115c:a1e0::1]:42", "fd7a:115c:a1e0::1", 42),
        ("[fd7a:115c:a1e0::1]", "fd7a:115c:a1e0::1", PORT),
        ("fd7a:115c:a1e0::1", "fd7a:115c:a1e0::1", PORT),
    ] {
        assert_eq!(
            tailnet(input, PORT)?,
            (Target::parse(expected, Some(port))?, port)
        );
    }
    for invalid in [
        "peer:0",
        "peer:65536",
        "peer:8:9",
        "[100.64.0.1]",
        "[fd00::1%3]:42",
        "[fe80::1%3]",
        "[fe80::1%0]",
        "[fe80::1%en0]",
        "127.0.0.1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "ff02::1",
    ] {
        assert!(tailnet(invalid, PORT).is_err(), "{invalid}");
    }
    Ok(())
}

/// Extract the account once, before reviewing a workflow or opening a route.
/// Like sg, allow an account name to contain '@'.
pub(crate) fn split_user<'a>(target: &'a str, options: &mut Options) -> Result<&'a str> {
    let Some((user, host)) = target.rsplit_once('@') else {
        ensure!(!target.is_empty(), "missing host");
        return Ok(target);
    };
    ensure!(
        !user.is_empty() && options.user.is_none(),
        "specify one nonempty account"
    );
    ensure!(!host.is_empty(), "missing host");
    options.user = Some(user.to_owned());
    Ok(host)
}

/// Parse the same endpoint syntax on both transports, without resolving
/// a name. Only the native UDP path may use the system resolver.
enum Endpoint<'a> {
    Address(SocketAddr),
    Name(&'a str, u16),
    Scoped(&'a str, u16),
}

fn endpoint(host: &str, default_port: u16) -> Result<Endpoint<'_>> {
    // Parse numeric scopes locally. Preserve interface names through
    // review so only the native resolver can translate them to scope IDs.
    if let Some(bracketed) = host.strip_prefix('[') {
        let (literal, suffix) = bracketed
            .split_once(']')
            .context("missing ] in IPv6 address")?;
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix
                .strip_prefix(':')
                .context("expected :port after IPv6 address")?
                .parse()
                .context("invalid UDP port")?
        };
        ensure!(port != 0, "specify a nonzero UDP port");
        let Some((ip, zone)) = literal.split_once('%') else {
            let ip = IpAddr::V6(
                literal
                    .parse()
                    .context("expected a bracketed IPv6 address")?,
            );
            return Ok(Endpoint::Address(SocketAddr::new(ip, port)));
        };
        let ip = ip.parse().context("expected an IPv6 address")?;
        ensure!(
            !zone.is_empty() && !zone.contains(['%', ':', '[', ']']),
            "invalid IPv6 zone"
        );
        if zone.bytes().all(|b| b.is_ascii_digit()) {
            let scope = zone.parse().context("invalid IPv6 scope ID")?;
            // Display would discard an explicit %0 before route checks.
            if scope != 0 {
                return Ok(Endpoint::Address(
                    SocketAddrV6::new(ip, port, 0, scope).into(),
                ));
            }
        }
        return Ok(Endpoint::Scoped(literal, port));
    }
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Ok(Endpoint::Address(addr));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Endpoint::Address(SocketAddr::new(ip, default_port)));
    }
    let (name, port) = if let Some((name, port)) = host.rsplit_once(':') {
        // Never reinterpret the last group of an invalid IPv6 literal as a port.
        ensure!(!name.contains(':'), "use [IPv6]:port for an inline port");
        (name, port.parse().context("invalid UDP port")?)
    } else {
        (host, default_port)
    };
    ensure!(!name.is_empty(), "missing host");
    ensure!(port != 0, "specify a nonzero UDP port");
    Ok(Endpoint::Name(name, port))
}

/// Freeze the effective port for review and later journal lookup. Do this
/// without contacting a resolver or a tailnet. A different -p on the next
/// launch must not silently retarget an operation.
pub(crate) fn explicit_port(host: &str, default: u16) -> Result<(String, u16)> {
    match endpoint(host, default)? {
        Endpoint::Address(addr) => {
            ensure!(addr.port() != 0, "specify a nonzero UDP port");
            Ok((addr.to_string(), addr.port()))
        }
        Endpoint::Name(name, port) => Ok((format!("{name}:{port}"), port)),
        Endpoint::Scoped(literal, port) => Ok((format!("[{literal}]:{port}"), port)),
    }
}

#[test]
fn recovery_uses_the_reviewed_service() -> Result<()> {
    assert_eq!(explicit_port("build", 123)?, ("build:123".into(), 123));
    assert_eq!(explicit_port("build:321", 123)?, ("build:321".into(), 321));
    assert_eq!(explicit_port("::1", 123)?, ("[::1]:123".into(), 123));
    for host in ["[fe80::1%3]", "[fe80::1%0]", "[fe80::1%en0]"] {
        let expected = (format!("{host}:123"), 123);
        assert_eq!(explicit_port(host, 123)?, expected);
        assert_eq!(explicit_port(&expected.0, 456)?, expected);
    }
    assert!(explicit_port("[::1]:0", 123).is_err());
    Ok(())
}

/// Determine the port here so the firewall can bind it before enrollment.
#[cfg(feature = "tailscale")]
pub(crate) fn tailnet(
    host: &str,
    default_port: u16,
) -> Result<(shellguard::tokio::tailscale::Target, u16)> {
    use shellguard::tokio::tailscale::Target;
    ensure!(!host.contains('%'), "unexpected zone in tailnet address");
    match endpoint(host, default_port)? {
        Endpoint::Name(name, port) => Ok((Target::parse(name, Some(port))?, port)),
        Endpoint::Scoped(..) => anyhow::bail!("unexpected zone in tailnet address"),
        Endpoint::Address(addr) => {
            let ip = discovery::destination(addr.ip()).context("expected a unicast destination")?;
            Ok((
                Target::parse(&ip.to_string(), Some(addr.port()))?,
                addr.port(),
            ))
        }
    }
}

/// Resolve only a host-network destination. A missing tailnet peer never
/// reaches the system resolver, even if it also has a public DNS record.
pub(crate) fn resolve(
    target: &str,
    default_port: u16,
    options: &mut Options,
) -> Result<SocketAddr> {
    ensure!(!options.embedded_tailscale(), "expected a native UDP route");
    // Commit the account only after the complete destination has been checked.
    let mut selected = options.clone();
    let host = split_user(target, &mut selected)?;
    let addr = match endpoint(host, default_port)? {
        Endpoint::Address(addr) => addr,
        Endpoint::Name(name, port) | Endpoint::Scoped(name, port) => (name, port)
            .to_socket_addrs()?
            .next()
            .context("no address for host")?,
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
    options.user = selected.user;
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
    assert_eq!(
        resolve("[fe80::1%3]", 123, &mut options)?,
        "[fe80::1%3]:123".parse()?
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
        "[fe80::1%]",
        "[fe80::1%3]:0",
        "[fe80::1%3]bad",
        "[fe80::1%4294967296]",
        "[fe80::1%en0%3]",
        "[127.0.0.1%3]",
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
