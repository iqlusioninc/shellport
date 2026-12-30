//! Inspect a known job or review a new command using the experimental jobs
//! envelope. A reference selects a job, never a permission. Inspection
//! handles receive display facts only. They cannot submit a command, use a
//! ready token, or advance an output cursor.

pub use crate::authority::command::{CommandReview, Submission};

use crate::{
    Args, Shellport, Wake, args,
    authority::{Answer, Permit, Signer},
    session,
};
use anyhow::{Context, Result, bail, ensure};
use shellguard::tokio::{Cancellation, Link};
use shellguard_client::{activity::Activity, login::Admission};
use shellguard_protocol::{
    LoginReply, SessionRequest,
    jobs::{JobRef, OperationId, Request, State, Summary, Termination},
    pipe::Exit,
};
use std::{sync::mpsc, thread};

/// Keep the reader on its own signed request path even after a denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Query {
    Inspect(JobRef),
    Lookup(OperationId),
    Status(JobRef),
}

impl Query {
    fn request(self) -> SessionRequest {
        SessionRequest::Jobs(match self {
            Self::Lookup(op) => Request::Lookup(op),
            Self::Inspect(job) => Request::Inspect(job),
            Self::Status(job) => Request::Status(job),
        })
    }

    fn authorize(self, launch: args::Launch, reader: bool) -> Result<Permit> {
        launch
            .query(reader, self.request())
            .context("Status reader or launch policy prohibits this request")
    }
}

impl Snapshot {
    fn from_answer(answer: Answer) -> Result<Self> {
        match answer {
            Answer::Reader(job, summary) => {
                let (state, detail) = match summary {
                    Summary::Pending => ("Pending", "The command has not been dispatched."),
                    Summary::DispatchPossible => (
                        "Dispatch possible",
                        "Launch and current activity are unconfirmed.",
                    ),
                    Summary::Complete => (
                        "Complete",
                        "Collection ended. This does not establish success.",
                    ),
                    Summary::Cancelled => ("Cancelled", "Dispatch was prevented."),
                    Summary::Retired => ("Retired", "The result is no longer available."),
                };
                Ok(Snapshot::new(job, Activity::reader(summary), state, detail))
            }
            Answer::Owner(job, state) => Ok(Snapshot::owner(job, state)),
            Answer::Unknown => {
                bail!("No record. Earlier execution is still possible.")
            }
            Answer::Unseen => {
                bail!("No submission seen yet. A delayed request can still arrive.")
            }
            Answer::Follow(_) => bail!("A lookup needs a separate inspection"),
            Answer::Gap(_) => bail!("Unexpected observer reply to a metadata query"),
        }
    }
}

/// A point-in-time observation, never an assertion of process liveness.
pub struct Snapshot {
    activity: Activity,
    pub job: JobRef,
    pub state: &'static str,
    pub detail: String,
    pub streams: Option<[Stream; 2]>,
}

/// Absolute byte offsets. Inspection leaves all of these untouched.
pub struct Stream {
    pub first: u64,
    pub sent: u64,
    pub end: u64,
    pub eof: Option<u64>,
}

impl Snapshot {
    /// Return only the activity observed by this request. In particular,
    /// a restricted summary cannot supply a worker's exit status.
    pub fn activity(&self) -> Activity {
        self.activity
    }

    fn new(
        job: JobRef,
        activity: Activity,
        state: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            activity,
            job,
            state,
            detail: detail.into(),
            streams: None,
        }
    }

    fn owner(job: JobRef, state: State) -> Self {
        let activity = Activity::owner(state);
        match state {
            State::Shell(slot, attached) => Self::new(
                job,
                activity,
                if attached { "Attached" } else { "Detached" },
                format!("Interactive shell in slot {slot}"),
            ),
            State::InputBlocked => Self::new(
                job,
                activity,
                "Input blocked",
                "An incomplete write prevents reattachment.",
            ),
            State::Reserved(generation, ms) => Self::new(
                job,
                activity,
                "Reserved",
                format!("Upload generation {generation}   /   {ms} ms left at inspection"),
            ),
            State::Ready(_, ms) => Self::new(
                job,
                activity,
                "Ready",
                format!("Awaiting a separate start decision   /   {ms} ms left at inspection"),
            ),
            State::DispatchPossible => Self::new(
                job,
                activity,
                "Dispatch possible",
                "Launch and current activity are unconfirmed.",
            ),
            State::Cancelled => Self::new(job, activity, "Cancelled", "Dispatch was prevented."),
            State::Retired => Self::new(
                job,
                activity,
                "Retired",
                "The result is no longer available.",
            ),
            State::Command(status, sent, ends, _) => {
                // A worker can exit before the final pipe bytes arrive. Keep
                // that report even if the collector subsequently times out.
                let report = match status.exit {
                    None => "No exit reported".to_owned(),
                    Some(Exit::Code(code)) => format!("Exit code {code}"),
                    Some(Exit::Signal(sig)) => format!("Signal {sig}"),
                    Some(Exit::TimedOut) => "Timed out".to_owned(),
                    Some(Exit::LaunchFailed) => "Launch failed".to_owned(),
                    Some(Exit::IoError) => "I/O error".to_owned(),
                };
                // Use the same decision as Activity. In particular, a
                // refused launch has no pipe EOF events to wait for.
                let (phase, collection) = match activity {
                    Activity::Interrupted(Termination::Stopped) => {
                        ("Stopped", "Output may be partial")
                    }
                    Activity::Interrupted(Termination::TimedOut) => {
                        ("Timed out", "Output may be partial")
                    }
                    Activity::Interrupted(Termination::IoError) => {
                        ("Collection failed", "Output may be partial")
                    }
                    Activity::Finished(Exit::LaunchFailed) => ("Launch failed", ""),
                    Activity::Finished(_) => ("Complete", "Both streams closed"),
                    Activity::Draining(_) => ("Draining", "Waiting for final output"),
                    Activity::InProgress => ("In progress", ""),
                    _ => {
                        return Self::new(
                            job,
                            activity,
                            "Unconfirmed",
                            "Inconsistent stream positions.",
                        );
                    }
                };
                let detail = if collection.is_empty() {
                    report
                } else {
                    format!("{report}   /   {collection}")
                };
                Self {
                    activity,
                    job,
                    state: phase,
                    detail,
                    streams: Some(std::array::from_fn(|i| Stream {
                        first: status.base[i],
                        sent: sent[i],
                        end: ends[i],
                        eof: status.eof[i],
                    })),
                }
            }
        }
    }
}

/// One outstanding request. Dropping it retires its mailbox as well as
/// cancelling the exchange, so late completions cannot retarget the view.
pub struct Inspection {
    stop: Cancellation,
    routes: crate::routes::Routes,
    result: mpsc::Receiver<Result<Snapshot>>,
}

impl Drop for Inspection {
    fn drop(&mut self) {
        self.routes.cancel(&self.stop);
    }
}

/// A fixed local destination and credential configuration. Resolution and
/// authentication still run on each refresh, under the shared route lock.
#[derive(Clone)]
pub(crate) struct Target {
    pub(crate) launch: args::Launch,
    pub(crate) routes: crate::routes::Routes,
    pub(crate) options: session::Options,
    pub(crate) host: String,
    pub(crate) port: u16,
}

/// Refresh the summary of one job. There is no operation for changing the
/// selector, requesting owner detail, reading output, or starting a shell.
///
/// ```compile_fail
/// fn widen(reader: shellport::jobs::JobStatus) {
///     reader.inspect();
/// }
/// ```
///
/// ```compile_fail
/// fn submit(reader: shellport::jobs::JobStatus) {
///     reader.command("build", &["make".into()], 60);
/// }
/// ```
pub struct JobStatus(Target, JobRef);

/// Inspect one job as its owner. The server checks each signed exchange.
/// Deriving a reader leaves the owner's original handle intact.
pub struct JobInspection(Target, JobRef);

/// Resolve one operation and inspect the result on the same link. An
/// operation ID alone cannot designate a job for status delegation.
pub struct OperationInspection(Target, OperationId);

/// A journal choice can inspect only its own job or look up only its
/// own operation. It never exposes a general-purpose endpoint.
pub struct Recovery {
    entry: crate::recipes::Entry,
    target: Target,
    query: Query,
}

impl crate::recipes::Entry {
    /// Construct a local review. No file read, resolution, or enrollment.
    pub fn recovery(&self, args: &Args) -> Result<Recovery> {
        let mut target = args.jobs_at(None, self.destination(args)?)?.0;
        let query = self
            .job
            .map_or(Query::Lookup(self.operation), Query::Inspect);
        query.authorize(target.launch, false)?;
        target.options.binding.destination = Some(std::sync::Arc::new(
            crate::authority::Destination::recorded(self.pin, self.account.clone()),
        ));
        Ok(Recovery {
            entry: self.clone(),
            target,
            query,
        })
    }
}

impl Recovery {
    pub fn entry(&self) -> &crate::recipes::Entry {
        &self.entry
    }

    pub fn refresh(&self, wake: Wake) -> Result<Inspection> {
        self.target
            .start(self.query.authorize(self.target.launch, false)?, wake)
    }
}

impl Args {
    /// Whether the trusted picker may offer a new command for review.
    pub fn permits_commands(&self) -> bool {
        crate::authority::command::eligible(self.launch())
    }

    /// Bind the destination before handing a narrower object to a view.
    /// A separate credential profile can share the pane's route reservations.
    pub fn jobs_at(&self, shell: Option<&Shellport>, host: String) -> Result<JobsEndpoint> {
        ensure!(
            !host.is_empty() && host.len() <= 512 && host.chars().all(|c| c.is_ascii_graphic()),
            "Enter a jobs endpoint"
        );
        let mut options = self.options();
        options.binding.destination = Some(Default::default());
        Ok(JobsEndpoint(Target {
            launch: self.launch(),
            routes: shell.map_or(self, |app| &app.args).routes.clone(),
            options,
            port: self.port,
            host,
        }))
    }
}

/// The trusted picker uses this factory. Give a monitor only the resulting
/// JobStatus. The launch policy applies even to a picker with an owner key.
pub struct JobsEndpoint(Target);

impl JobsEndpoint {
    /// Freeze one literal argument vector and the selected pairing for
    /// explicit local review. This reads public files and makes no connection.
    pub fn command(self, name: &str, argv: &[String], seconds: u32) -> Result<CommandReview> {
        CommandReview::new(self.0, name, argv, seconds)
    }

    /// Select one job for summary queries.
    pub fn status(self, job: JobRef) -> Result<JobStatus> {
        JobStatus::permit(self.0.launch, job).context("Status unavailable for this launch")?;
        Ok(JobStatus(self.0, job))
    }

    /// Select one job for owner queries.
    pub fn inspect(self, job: JobRef) -> Result<JobInspection> {
        Query::Inspect(job).authorize(self.0.launch, false)?;
        Ok(JobInspection(self.0, job))
    }

    /// Select one operation for a lookup and conditional owner inspection.
    pub fn lookup(self, op: OperationId) -> Result<OperationInspection> {
        Query::Lookup(op).authorize(self.0.launch, false)?;
        Ok(OperationInspection(self.0, op))
    }
}

impl JobStatus {
    // Bind the reader surface independently of the verb adapter.
    pub(crate) fn permit(launch: args::Launch, job: JobRef) -> Option<Permit> {
        launch.query(true, Query::Status(job).request())
    }

    /// Request a fresh summary. A completed command may have failed.
    pub fn refresh(&self, wake: Wake) -> Result<Inspection> {
        self.0.start(
            Self::permit(self.0.launch, self.1).context("Status unavailable for this launch")?,
            wake,
        )
    }
}

impl JobInspection {
    /// Attenuate without another selector, destination, or credential choice.
    pub fn status(&self) -> Result<JobStatus> {
        JobsEndpoint(self.0.clone()).status(self.1)
    }

    /// Request owner metadata without collecting any bytes.
    pub fn refresh(&self, wake: Wake) -> Result<Inspection> {
        self.0.start(
            Query::Inspect(self.1).authorize(self.0.launch, false)?,
            wake,
        )
    }
}

impl OperationInspection {
    /// Resolve again on each explicit refresh. Only a verified reply can
    /// issue the follow-up permit for the originally resolved job.
    pub fn refresh(&self, wake: Wake) -> Result<Inspection> {
        self.0
            .start(Query::Lookup(self.1).authorize(self.0.launch, false)?, wake)
    }
}

impl Target {
    fn start(&self, permit: Permit, wake: Wake) -> Result<Inspection> {
        // Each worker gets its own consumable permit. Retries stay inside it.
        let routes = self.routes.clone();
        let opts = self.options.clone();
        let host = self.host.clone();
        let port = self.port;
        let stop = Cancellation::default();
        let cancelled = stop.clone();
        let (tx, result) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("job-inspect".into())
            .spawn(move || {
                let answer = session::drive(async {
                    let (_route, mut link, signer) =
                        session::open_jobs(opts, &host, port, &routes, &cancelled).await?;
                    inspect(&mut link, &signer, permit, &cancelled).await
                });
                if tx.send(answer).is_ok() {
                    wake();
                }
            })?;
        Ok(Inspection {
            stop,
            result,
            routes: self.routes.clone(),
        })
    }
}
impl Inspection {
    /// Take the one terminal response and then drop this request.
    pub fn poll(&self) -> Option<Result<Snapshot>> {
        match self.result.try_recv() {
            Ok(answer) => Some(answer),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err(anyhow::anyhow!("Inspection interrupted")))
            }
        }
    }
}

async fn inspect(
    link: &mut Link,
    signer: &Signer,
    mut permit: Permit,
    stop: &Cancellation,
) -> Result<Snapshot> {
    loop {
        let admission = link
            .control(permit.request(), stop, |binding, nonce, op| {
                signer.sign(&permit, binding, nonce, op, stop.is_cancelled())
            })
            .await?;
        match admission {
            Admission::Jobs { reply, .. } => {
                match permit
                    .answer(reply, stop.is_cancelled())
                    .context("Unexpected or cancelled job reply")?
                {
                    // A lookup supplies a name only. Sign the newly
                    // authorized inspection on the same link.
                    Answer::Follow(next) => permit = signer.follow(next)?,
                    answer => return Snapshot::from_answer(answer),
                }
            }
            Admission::Reply(LoginReply::Denied) => bail!("Access denied"),
            Admission::Reply(LoginReply::Busy) => bail!("Listener busy"),
            Admission::Reply(LoginReply::Unavailable) => bail!("Inspection unavailable"),
            _ => bail!("Unexpected response to inspection"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellguard_protocol::{jobs::Reply, pipe::Status};

    const JOB: JobRef = JobRef([1; 16]);

    impl Query {
        fn answer(self, reply: Reply) -> Result<Snapshot> {
            use clap::Parser;
            let args = Args::parse_from(["shellport"]);
            let permit = self.authorize(args.launch(), matches!(self, Self::Status(_)))?;
            Snapshot::from_answer(permit.answer(reply, false).context("reply denied")?)
        }
    }

    #[test]
    fn status_launch_rejects_owner_requests_before_starting_a_worker() {
        use clap::Parser;
        let mut args = Args::parse_from(["shellport", "--status", &JOB.to_string(), "127.0.0.1"]);
        let (host, job, reader) = args.take_inspection().unwrap();
        assert!(reader);
        let endpoint = || args.jobs_at(None, host.clone()).unwrap();
        assert!(endpoint().inspect(JOB).is_err());
        assert!(endpoint().lookup("01".repeat(32).parse().unwrap()).is_err());
        assert!(endpoint().status(job.parse().unwrap()).is_ok());
    }

    #[test]
    fn attenuation_preserves_the_job_and_destination() -> Result<()> {
        use clap::Parser;
        let args = Args::parse_from(["shellport"]);
        let owner = args.jobs_at(None, "build".into())?.inspect(JOB)?;
        let reader = owner.status()?;
        assert!(std::sync::Arc::ptr_eq(
            reader.0.options.binding.destination.as_ref().unwrap(),
            owner.0.options.binding.destination.as_ref().unwrap(),
        ));
        assert_eq!(reader.0.host, "build");
        assert_eq!(reader.1, JOB);
        assert_eq!(owner.1, JOB);
        Ok(())
    }

    #[test]
    fn reader_never_requests_owner_metadata() -> Result<()> {
        let query = Query::Status(JOB);
        assert_eq!(query.request(), SessionRequest::Jobs(Request::Status(JOB)));
        assert!("0".repeat(64).parse::<JobRef>().is_err());
        assert!(
            query
                .answer(Reply::Summary(JobRef([2; 16]), Summary::Pending))
                .is_err()
        );
        assert!(
            query
                .answer(Reply::Status(JOB, State::Ready([0xff; 16], 40)))
                .is_err()
        );
        let result = query.answer(Reply::Summary(JOB, Summary::DispatchPossible))?;
        assert_eq!(result.state, "Dispatch possible");
        assert!(result.streams.is_none());
        let result = query.answer(Reply::Summary(JOB, Summary::Complete))?;
        assert_eq!(result.activity(), Activity::reader(Summary::Complete));
        assert!(result.streams.is_none());
        Ok(())
    }

    #[test]
    fn owner_requires_exact_reference_and_drops_the_start_token() -> Result<()> {
        let query = Query::Inspect(JOB);
        let state = State::Ready([0xab; 16], 45);
        assert!(query.answer(Reply::Status(JobRef([2; 16]), state)).is_err());
        assert!(query.answer(Reply::Known(JOB)).is_err());
        assert!(
            query
                .answer(Reply::Summary(JOB, Summary::Complete))
                .is_err()
        );
        let display = query.answer(Reply::Status(JOB, state))?;
        assert_eq!(display.state, "Ready");
        assert!(!display.detail.contains("abab"));
        Ok(())
    }

    #[test]
    fn exit_and_collection_are_independent() {
        let mut status = Status {
            exit: Some(Exit::Code(23)),
            base: [1, 0],
            eof: [Some(9), None],
            ..Default::default()
        };
        let snapshot = |s, abort| Snapshot::owner(JOB, State::Command(s, [4, 2], [9, 3], abort));
        let refusal = Snapshot::owner(
            JOB,
            State::Command(
                Status {
                    exit: Some(Exit::LaunchFailed),
                    ..Status::default()
                },
                [0; 2],
                [0; 2],
                None,
            ),
        );
        assert_eq!(refusal.state, "Launch failed");
        assert_eq!(refusal.activity(), Activity::Finished(Exit::LaunchFailed));
        let partial = snapshot(status, None);
        assert_eq!(partial.state, "Draining");
        assert!(partial.detail.contains("23"));
        let [out, err] = partial.streams.unwrap();
        assert_eq!((out.first, out.sent, out.end, out.eof), (1, 4, 9, Some(9)));
        assert_eq!((err.first, err.sent, err.end, err.eof), (0, 2, 3, None));
        let failed = snapshot(status, Some(Termination::IoError));
        assert_eq!(failed.state, "Collection failed");
        assert!(failed.detail.contains("23"));
        status.eof[1] = Some(3);
        let completed = snapshot(status, None);
        assert_eq!(completed.state, "Complete");
        assert_eq!(
            completed.activity(),
            Activity::owner(State::Command(status, [4, 2], [9, 3], None))
        );
        assert_ne!(completed.activity(), Activity::reader(Summary::Complete));
    }
}
