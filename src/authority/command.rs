//! A one-use, owner-only command submission. The reviewed bytes and signed
//! description come from the same encoder. Only this transaction gets the
//! ready token, and only for a fresh start request on its original link.

use super::{Fingerprint, HashAlg, OwnerPin, Permit, Signer, Surface, Verb, request};
use crate::{
    Wake, args,
    jobs::Target,
    recipes::{Destination, Handshake, Route, Workflow},
    routes::Routes,
    session,
};
use anyhow::{Context, Result, bail, ensure};
use shellguard::tokio::{Cancellation, Link};
use shellguard_client::{jobs::Upload, login::Admission};
use shellguard_protocol::{
    Hash, LoginReply, SessionRequest, account,
    jobs::{JobRef, OperationId, Reply, Request, State},
    keys, pipe,
};
use ssh_key::Certificate;
use std::{
    fmt,
    path::Path,
    sync::{Arc, OnceLock, mpsc},
    thread,
};
use zeroize::Zeroizing;

// Require both an interactive launch and owner access. Inspection on its
// own cannot grant submission, even with the very same SSH certificate.
pub(crate) fn eligible(launch: args::Launch) -> bool {
    launch.permits_terminal()
        && request::allowed(
            launch.flags(),
            [Surface::Owner as u64, Verb::Inspect as u64],
            [[0; 16]; 2],
        )
}

// Only inspection overlaps with the ordinary jobs factory. Keep this
// constructor private even within the authority module.
fn permit(launch: args::Launch, request: Request) -> Option<Permit> {
    if !eligible(launch)
        || !matches!(
            request,
            Request::Window
                | Request::Reserve(..)
                | Request::Inspect(_)
                | Request::Stage(..)
                | Request::Start(..)
        )
    {
        return None;
    }
    Some(Permit {
        launch,
        request: SessionRequest::Jobs(request),
    })
}

/// Match complete credential bytes again before opening a connection.
/// A path or a display fingerprint alone cannot establish this identity.
pub(crate) struct Pairing {
    peer: Hash,
    user: String,
    certificate: Vec<u8>,
}

impl Pairing {
    pub(super) fn check(&self, peer: Hash, user: &str, certificate: &[u8]) -> Result<()> {
        ensure!(
            self.peer == peer && self.user == user && self.certificate == certificate,
            "Pairing or command credentials changed. Review again."
        );
        Ok(())
    }
}

/// Review one owner command. Show the complete literal arguments, including
/// empty strings, along with the destination, account, credentials, and
/// budget before submitting. An edited choice needs a fresh review.
///
/// ```compile_fail
/// fn replay(review: shellport::jobs::CommandReview) {
///     let another = review.clone();
/// }
/// ```
pub struct CommandReview {
    target: Target,
    route_host: String,
    pairing: Arc<Pairing>,
    peer: String,
    subject: Hash,
    directory: String,
    private: String,
    certificate: String,
    spec: pipe::Command,
    argv: Zeroizing<Vec<String>>,
    bytes: Zeroizing<Vec<u8>>,
}

fn path_label(path: &Path) -> Result<String> {
    let text = path.to_str().context("Command review needs UTF-8 paths")?;
    ensure!(
        text.chars().all(|c| !c.is_control()),
        "Unprintable credential path"
    );
    Ok(text.to_owned())
}

impl CommandReview {
    pub(crate) fn new(
        mut target: Target,
        name: &str,
        argv: &[String],
        seconds: u32,
    ) -> Result<Self> {
        ensure!(
            eligible(target.launch),
            "Command submission requires an owner launch"
        );
        let (spec, bytes) = Workflow::encode(name, argv, seconds)?;
        let options = &mut target.options;
        let host = args::split_user(&target.host, options)?;
        let (route_host, port) = args::explicit_port(host, target.port)?;
        target.host = match target.host.rsplit_once('@') {
            Some((user, _)) => format!("{user}@{route_host}"),
            None => route_host.clone(),
        };
        ensure!(target.host.len() <= 512, "Jobs endpoint is too long");
        target.port = port;
        let user = match &options.user {
            Some(user) => user.clone(),
            None => account()?,
        };
        ensure!(
            !user.is_empty() && user.chars().all(|c| c.is_ascii_graphic()),
            "Expected a printable account name"
        );

        // Freeze implicit inputs here. Later environment changes cannot
        // redirect the approved command to another directory or account.
        let dir = options.directory()?;
        let (private, certificate) = options.paths(&dir);
        let reviewed = Certificate::read_file(&certificate)?;
        let Fingerprint::Sha256(subject) = reviewed.public_key().fingerprint(HashAlg::Sha256)
        else {
            bail!("Expected a SHA-256 subject fingerprint");
        };
        let pairing = Arc::new(Pairing {
            peer: keys::peer(&dir)?,
            user: user.clone(),
            certificate: reviewed.to_bytes()?,
        });
        let peer = crate::recipes::peer_label(&pairing.peer);
        options.user = Some(user);
        options.config_dir = Some(dir.clone());
        options.identity = Some(private.clone());
        options.certificate = Some(certificate.clone());
        options.binding.command = Some(pairing.clone());
        Ok(Self {
            target,
            route_host,
            pairing,
            peer,
            subject,
            directory: path_label(&dir)?,
            private: path_label(&private)?,
            certificate: path_label(&certificate)?,
            spec,
            argv: Zeroizing::new(argv.to_vec()),
            bytes,
        })
    }

    /// Reviewed endpoint, including an inline account and the effective port.
    /// Use `destination` for recovery even when the account was implicit.
    pub fn host(&self) -> &str {
        &self.target.host
    }

    /// The journal records the effective account independently of how it
    /// was selected, without retaining credentials or the reviewed command.
    pub fn destination(&self) -> Destination {
        Destination {
            endpoint: self.route_host.clone(),
            account: self.user().to_owned(),
            route: Route::selected(self.embedded_tailscale()),
            handshake: Handshake::selected(self.target.options.ml_kem),
            pin: OwnerPin {
                peer: self.pairing.peer,
                subject: self.subject,
            },
        }
    }

    /// The selected UDP port, including any inline override.
    pub fn port(&self) -> u16 {
        self.target.port
    }

    pub fn user(&self) -> &str {
        &self.pairing.user
    }

    /// Pinned remote WireGuard public key in hexadecimal.
    pub fn peer(&self) -> &str {
        &self.peer
    }

    pub fn subject(&self) -> Fingerprint {
        Fingerprint::Sha256(self.subject)
    }

    pub fn identity(&self) -> &str {
        &self.private
    }

    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    pub fn config_dir(&self) -> &str {
        &self.directory
    }

    pub fn handshake(&self) -> &'static str {
        Handshake::selected(self.target.options.ml_kem).label()
    }

    pub fn embedded_tailscale(&self) -> bool {
        self.target.options.embedded_tailscale()
    }

    pub fn name(&self) -> &str {
        self.spec.id.as_str()
    }

    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    pub fn seconds(&self) -> u32 {
        self.spec.seconds
    }

    /// Consume one approval. The worker must record the public operation
    /// ID before reserving. A failed record stops the transaction there.
    /// An uncertain outcome calls for lookup, never automatic resubmission.
    pub fn submit(
        self,
        wake: Wake,
        record: impl FnOnce(OperationId) -> Result<()> + Send + 'static,
    ) -> Result<Submission> {
        let stop = Cancellation::default();
        let operation = Arc::new(OnceLock::new());
        let (tx, rx) = mpsc::sync_channel(1);
        let submission = Submission {
            routes: self.target.routes.clone(),
            stop: stop.clone(),
            operation: operation.clone(),
            result: Some(rx),
        };
        thread::Builder::new()
            .name("job-submit".into())
            .spawn(move || {
                let answer = session::drive(self.run(&stop, &operation, record));
                if tx.send(answer).is_ok() {
                    wake();
                }
            })?;
        Ok(submission)
    }

    async fn run(
        self,
        stop: &Cancellation,
        operation: &OnceLock<OperationId>,
        record: impl FnOnce(OperationId) -> Result<()>,
    ) -> Result<JobRef> {
        // Only the approved wire encoding is needed beyond the review.
        drop(self.argv);
        let target = self.target;
        let (_route, mut link, signer) = session::open_jobs(
            target.options,
            &self.route_host,
            target.port,
            &target.routes,
            stop,
        )
        .await?;
        let mut control = Control {
            launch: target.launch,
            link: &mut link,
            signer: &signer,
            stop,
        };
        let Reply::Window(window) = control.request(Request::Window).await?.1 else {
            bail!("Expected a submission window")
        };
        let op = OperationId {
            window,
            nonce: keys::random()?,
        };
        record(op).context("Could not record operation. No reservation sent")?;
        ensure!(operation.set(op).is_ok(), "Operation already allocated");

        // Reserve is the first request with a job effect. Every subsequent
        // step uses its exact reference on this link. Never adopt an old
        // upload or dispatch a command recovered by a separate inspection.
        let spec = self.spec;
        let job = match control.request(Request::Reserve(op, spec)).await?.1 {
            Reply::Known(job) => job,
            Reply::Conflict => bail!("Operation conflict"),
            _ => bail!("Expected a reservation receipt"),
        };
        let generation = match control.inspect(job).await? {
            State::Reserved(generation, ms) if ms > 0 => generation,
            _ => bail!("Expected a live reservation"),
        };
        let stage = Request::Stage(job, generation, spec.length, spec.digest);
        let (binding, reply) = control.request(stage).await?;
        let id = match reply {
            Reply::Upload(actual, id, next)
                if actual == job && generation.checked_add(1) == Some(next) =>
            {
                id
            }
            _ => bail!("Unexpected upload receipt"),
        };
        let upload = Upload::new(job, id, binding, self.bytes)?;
        control.link.upload(upload, stop).await?;

        // The final upload ACK grants no authority to start. Obtain a
        // fresh ready token for this job and sign a distinct Start.
        let token = match control.inspect(job).await? {
            State::Ready(token, ms) if ms > 0 => token,
            _ => bail!("Expected a live, ready command"),
        };
        match control.request(Request::Start(job, token)).await?.1 {
            Reply::Known(actual) if actual == job => Ok(job),
            _ => bail!("Start unconfirmed. Look up the operation."),
        }
    }
}

// Only an explicit refusal of Reserve can make this operation evictable.
// A denial after a lost Start acknowledgment must still prompt a lookup.
#[derive(Debug)]
struct ReservationRefused(&'static str);

impl fmt::Display for ReservationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

// No general-purpose signing interface escapes this private transaction.
// As with inspection, a transport retry can sign only this exact request.
struct Control<'a> {
    launch: args::Launch,
    link: &'a mut Link,
    signer: &'a Signer,
    stop: &'a Cancellation,
}

impl Control<'_> {
    async fn request(&mut self, request: Request) -> Result<(Hash, Reply)> {
        ensure!(!self.stop.is_cancelled(), "Cancelled");
        let permit = permit(self.launch, request).context("Command request unavailable")?;
        let admission = self
            .link
            .control(permit.request(), self.stop, |binding, nonce, op| {
                self.signer
                    .sign(&permit, binding, nonce, op, self.stop.is_cancelled())
            })
            .await?;
        ensure!(!self.stop.is_cancelled(), "Cancelled");
        Self::response(request, admission)
    }

    fn response(request: Request, admission: Admission) -> Result<(Hash, Reply)> {
        let reason = match admission {
            Admission::Jobs {
                reply: Reply::DeadlineRefused,
                ..
            } => "Listener cannot grant this command budget",
            Admission::Jobs { binding, reply } => return Ok((binding, reply)),
            Admission::Reply(LoginReply::Denied) => "Access denied",
            Admission::Reply(LoginReply::Busy) => "Listener busy",
            Admission::Reply(LoginReply::Full) => "Listener full",
            Admission::Reply(LoginReply::Unavailable) => bail!("Command unavailable"),
            _ => bail!("Unexpected response to command"),
        };
        if matches!(request, Request::Reserve(..)) {
            bail!(ReservationRefused(reason));
        }
        bail!(reason)
    }

    async fn inspect(&mut self, job: JobRef) -> Result<State> {
        match self.request(Request::Inspect(job)).await?.1 {
            Reply::Status(actual, state) if actual == job => Ok(state),
            _ => bail!("Expected status for the reserved job"),
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(34)]
fn command_limits() {
    let flags: [bool; 5] = kani::any();
    let [no_login, reader, inspect, separate, _] = flags;
    let observer: bool = kani::any();
    let job = JobRef(kani::any());
    let launch = if observer {
        args::Launch::symbolic_observer(flags, job)
    } else {
        args::Launch::symbolic(flags)
    };
    let allowed = !no_login && !reader && !observer && (!inspect || separate);
    let token = kani::any();
    let original = Request::Start(job, token);
    let approved = permit(launch, original);
    assert_eq!(approved.is_some(), allowed);
    assert!(permit(launch, Request::Stop(job)).is_none());
    assert!(
        launch
            .query(false, SessionRequest::Jobs(original))
            .is_none()
    );
    assert!(launch.query(true, SessionRequest::Jobs(original)).is_none());

    let actual = JobRef(kani::any());
    let proposed = kani::any();
    let cancelled = kani::any();
    let candidate = SessionRequest::Jobs(Request::Start(actual, proposed));
    let signed = approved.and_then(|p| p.with_request(None, candidate, cancelled, |op| op));
    let exact = allowed && !cancelled && actual == job && proposed == token;
    assert!(signed == exact.then_some(SessionRequest::Jobs(original)));
    kani::cover!(exact, "reviewed command");
    kani::cover!(reader && !allowed, "reader denied");
    kani::cover!(observer && !allowed, "observer denied");
    kani::cover!(allowed && actual != job, "wrong job");
    kani::cover!(allowed && actual == job && proposed != token, "wrong token");
    kani::cover!(allowed && cancelled, "cancelled");
}

/// Owns one in-flight transaction. Dropping it cancels further work.
/// Cancellation cannot retract an already transmitted request.
pub struct Submission {
    stop: Cancellation,
    routes: Routes,
    operation: Arc<OnceLock<OperationId>>,
    result: Option<mpsc::Receiver<Result<JobRef>>>,
}

impl Drop for Submission {
    fn drop(&mut self) {
        self.routes.cancel(&self.stop);
    }
}

impl Submission {
    /// An explicit reservation refusal means the worker never reached Start.
    /// Timeouts, interruptions, and errors in later steps stay unconfirmed.
    pub fn reservation_refused(error: &anyhow::Error) -> bool {
        error.is::<ReservationRefused>()
    }

    /// Present only after recording succeeds, before sending Reserve.
    /// After a lost reservation or start reply, use this ID for lookup.
    /// A completed failure without an ID sent no reservation.
    pub fn operation(&self) -> Option<OperationId> {
        self.operation.get().copied()
    }

    /// Take at most one result. Acknowledging Start says nothing about exit.
    pub fn poll(&mut self) -> Option<Result<JobRef>> {
        let answer = match self.result.as_ref()?.try_recv() {
            Ok(answer) => answer,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err(anyhow::anyhow!("Submission interrupted")),
        };
        self.result = None;
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use clap::Parser;

    const JOB: JobRef = JobRef([3; 16]);

    #[test]
    fn only_an_explicit_reserve_refusal_is_final() -> Result<()> {
        let operation = OperationId {
            window: [1; 16],
            nonce: [2; 16],
        };
        let (spec, _) = Workflow::encode("build", &["make".into()], 30)?;
        let reserve = Request::Reserve(operation, spec);
        for request in [
            Request::Window,
            reserve,
            Request::Inspect(JOB),
            Request::Start(JOB, [1; 16]),
        ] {
            for admission in [
                Admission::Reply(LoginReply::Denied),
                Admission::Reply(LoginReply::Busy),
                Admission::Reply(LoginReply::Full),
                Admission::Jobs {
                    binding: [9; 32],
                    reply: Reply::DeadlineRefused,
                },
            ] {
                let error = Control::response(request, admission).unwrap_err();
                assert_eq!(Submission::reservation_refused(&error), request == reserve);
            }
        }
        let unavailable = Control::response(reserve, Admission::Reply(LoginReply::Unavailable));
        assert!(!Submission::reservation_refused(&unavailable.unwrap_err()));
        assert!(!Submission::reservation_refused(&anyhow::anyhow!(
            "Listener busy"
        )));
        Ok(())
    }

    #[test]
    fn narrower_launches_cannot_review_or_sign() {
        let id = JOB.to_string();
        for mut args in [
            Args::parse_from(["shellport", "--list"]),
            Args::parse_from(["shellport", "--status", &id, "host"]),
            Args::parse_from(["shellport", "--observe", &id, "-i", "key", "host"]),
        ] {
            let _ = args.take_inspection();
            let _ = args.take_observer();
            assert!(!args.permits_commands());
            assert!(permit(args.launch(), Request::Window).is_none());
            let picker = args.jobs_at(None, "host".into()).unwrap();
            let error = picker.command("build", &["make".into()], 30).err().unwrap();
            assert!(error.to_string().contains("requires an owner launch"));
        }
    }

    #[test]
    fn start_signature_cannot_move_to_another_job_or_ready_token() {
        let args = Args::parse_from(["shellport"]);
        let launch = args.launch();
        assert!(args.permits_commands());
        let start = Request::Start(JOB, [1; 16]);
        let exact = SessionRequest::Jobs(start);
        let approved = permit(launch, start).unwrap();
        assert!(launch.query(false, exact).is_none());
        assert!(launch.query(true, exact).is_none());
        assert!(permit(launch, Request::Stop(JOB)).is_none());
        let can_sign = |job, token, observer, cancelled| {
            let candidate = SessionRequest::Jobs(Request::Start(job, token));
            approved.with_request(observer, candidate, cancelled, |op| op) == Some(exact)
        };
        assert!(can_sign(JOB, [1; 16], None, false));
        assert!(!can_sign(JobRef([7; 16]), [1; 16], None, false));
        assert!(!can_sign(JOB, [2; 16], None, false));
        assert!(!can_sign(JOB, [1; 16], Some(JOB), false));
        assert!(!can_sign(JOB, [1; 16], None, true));
    }

    #[test]
    fn pairing_pins_the_account_and_complete_credentials() {
        let pin = Pairing {
            peer: [3; 32],
            user: "dev".into(),
            certificate: vec![1, 2, 3],
        };
        assert!(pin.check([3; 32], "dev", &[1, 2, 3]).is_ok());
        assert!(pin.check([4; 32], "dev", &[1, 2, 3]).is_err());
        assert!(pin.check([3; 32], "ops", &[1, 2, 3]).is_err());
        assert!(pin.check([3; 32], "dev", &[1, 2]).is_err());
    }
}
