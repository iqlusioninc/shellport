//! Local authority from a launch to a signed request and its disclosure.
//! Only these generated Rust predicates ship. The VM replays the fixed
//! bytecode in tests and under Kani, independently of the Rust printer.

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests;

macro_rules! policy {
    ($name:ident, $unwind:literal) => {
        mod $name {
            include!(concat!("../policy/", stringify!($name), ".rs"));

            #[cfg(any(test, kani))]
            fn compare<const F: usize, const W: usize, const I: usize>(
                flags: [bool; F],
                words: [u64; W],
                ids: [[u8; 16]; I],
                evaluate: fn([bool; F], [u64; W], [[u8; 16]; I]) -> bool,
            ) -> bool {
                use shikaku::{Facts, Program};
                let bytes = include_bytes!(concat!("../policy/", stringify!($name), ".shkc"));
                let vm = Program::validate(bytes).unwrap();
                let facts = Facts {
                    flags: &flags,
                    words: &words,
                    ids: &ids,
                };
                let decision = evaluate(flags, words, ids);
                assert!(vm.evaluate(facts, vm.instruction_count()) == Ok(decision));
                decision
            }

            #[cfg(kani)]
            #[kani::proof]
            #[kani::unwind($unwind)]
            fn matches_vm() {
                let yes = compare(kani::any(), kani::any(), kani::any(), allowed);
                kani::cover!(yes, "permit");
                kani::cover!(!yes, "deny");
            }

            #[test]
            fn bytecode_smoke_test() {
                compare(
                    Default::default(),
                    Default::default(),
                    Default::default(),
                    allowed,
                );
            }
        }
    };
}

// One more than each program's instruction count. Checked unwinding
// makes a longer program fail verification until its bound is reviewed.
policy!(request, 77);
policy!(reply, 59);
policy!(sign, 7);
policy!(focus, 8);
policy!(ticket, 6);
policy!(input, 9);
policy!(paste, 16);
policy!(reserve, 10);

use crate::args::Launch;
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    Hash, SessionRequest,
    auth::Identity,
    jobs::{JobRef, Reply, Request, State, Summary},
};
use ssh_key::{Certificate, Fingerprint, HashAlg};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[derive(Clone, Copy)]
enum Surface {
    Terminal = 0,
    Owner = 1,
    Reader = 2,
    Observer = 3,
}

// These are local fact slots, never wire discriminants. Adding a protocol
// operation requires an explicit decision here, even when it is read-only.
#[derive(Clone, Copy)]
enum Verb {
    New = 0,
    Resume = 1,
    Lookup = 2,
    Inspect = 3,
    Status = 4,
    Observe = 5,
}

fn verb(request: SessionRequest) -> Option<Verb> {
    Some(match request {
        SessionRequest::New(_) => Verb::New,
        SessionRequest::Resume(_) => Verb::Resume,
        SessionRequest::Jobs(Request::Lookup(_)) => Verb::Lookup,
        SessionRequest::Jobs(Request::Inspect(_)) => Verb::Inspect,
        SessionRequest::Jobs(Request::Status(_)) => Verb::Status,
        SessionRequest::Jobs(Request::Observe(..)) => Verb::Observe,
        SessionRequest::List
        | SessionRequest::Exec(_)
        | SessionRequest::Recover(..)
        | SessionRequest::Jobs(
            Request::Window
            | Request::Shell(..)
            | Request::Reserve(..)
            | Request::Stage(..)
            | Request::Start(..)
            | Request::Attach(_)
            | Request::Recover(..)
            | Request::Stop(_)
            | Request::Discard(_),
        ) => return None,
    })
}

/// This module alone can mint a permit. Retries borrow it. A Jobs reply
/// consumes it and can authorize at most one more, separately signed query.
pub(crate) struct Permit {
    launch: Launch,
    request: SessionRequest,
}

impl Launch {
    fn issue(self, surface: Surface, request: SessionRequest) -> Option<Permit> {
        let action = verb(request)?;
        // Only Observe can use these ID slots. In particular, zero is a
        // valid identifier, never an absence flag or a wildcard.
        let ids = match request {
            SessionRequest::Jobs(Request::Observe(job, _)) => [self.observer_job()?.0, job.0],
            _ => [[0; 16]; 2],
        };
        request::allowed(self.flags(), [surface as u64, action as u64], ids).then_some(Permit {
            launch: self,
            request,
        })
    }

    pub(crate) fn terminal(self, request: SessionRequest) -> Option<Permit> {
        self.issue(Surface::Terminal, request)
    }

    pub(crate) fn observe(self, job: JobRef, offsets: [Option<u64>; 2]) -> Option<Permit> {
        self.issue(
            Surface::Observer,
            SessionRequest::Jobs(Request::Observe(job, offsets)),
        )
    }

    pub(crate) fn query(self, reader: bool, request: SessionRequest) -> Option<Permit> {
        self.issue(
            if reader {
                Surface::Reader
            } else {
                Surface::Owner
            },
            request,
        )
    }

    pub(crate) fn permits_input(self, focused: bool, live: bool, prompt: bool) -> bool {
        input::allowed([self.permits_terminal(), focused, live, prompt], [], [])
    }
}

pub(crate) enum Answer {
    Follow(Permit),
    Owner(JobRef, State),
    Reader(JobRef, Summary),
    Gap([u64; 2]),
    Unknown,
    Unseen,
}

impl Permit {
    pub(crate) fn request(&self) -> SessionRequest {
        self.request
    }

    // Keep this gate next to the sole call to the SSH signer. Return the
    // frozen request to the effect even if the callback supplied a copy.
    fn with_request<T>(
        &self,
        observer_job: Option<JobRef>,
        candidate: SessionRequest,
        cancelled: bool,
        effect: impl FnOnce(SessionRequest) -> T,
    ) -> Option<T> {
        let expected = match self.request {
            SessionRequest::Jobs(Request::Observe(job, _)) => Some(job),
            _ => None,
        };
        sign::allowed(
            [
                cancelled,
                candidate == self.request,
                observer_job == expected,
            ],
            [],
            [],
        )
        .then(|| effect(self.request))
    }

    pub(crate) fn answer(self, reply: Reply, cancelled: bool) -> Option<Answer> {
        let requested = match self.request {
            SessionRequest::Jobs(
                Request::Inspect(job) | Request::Status(job) | Request::Observe(job, _),
            ) => job.0,
            SessionRequest::Jobs(Request::Lookup(_)) => [0; 16], // unused for lookup
            _ => return None,
        };
        let (kind, actual) = match reply {
            Reply::Known(job) => (0, job.0),
            Reply::Status(job, _) => (1, job.0),
            Reply::Summary(job, _) => (2, job.0),
            Reply::Unknown => (3, [0; 16]),
            Reply::Unseen => (4, [0; 16]),
            Reply::ObserveGap(job, _) => (5, job.0),
            Reply::Conflict | Reply::Window(_) | Reply::Upload(..) | Reply::DeadlineRefused => {
                return None;
            }
        };
        if !reply::allowed(
            [cancelled],
            [verb(self.request)? as u64, kind],
            [requested, actual],
        ) {
            return None;
        }
        Some(match reply {
            Reply::Known(job) => Answer::Follow(
                self.launch
                    .query(false, SessionRequest::Jobs(Request::Inspect(job)))?,
            ),
            Reply::Status(job, state) => Answer::Owner(job, state),
            Reply::Summary(job, summary) => Answer::Reader(job, summary),
            Reply::ObserveGap(_, offsets) => Answer::Gap(offsets),
            Reply::Unknown => Answer::Unknown,
            Reply::Unseen => Answer::Unseen,
            _ => return None,
        })
    }
}

// A grant to skip missing bytes applies only to the original destination
// and identity. Keep public metadata across logins, never an SSH private key.
#[derive(PartialEq)]
struct ObserverPeer {
    addr: SocketAddr,
    peer: Hash,
    user: String,
    subject: Fingerprint,
}

pub(crate) struct ObserverBinding {
    job: JobRef,
    terminal_certificate: Option<PathBuf>,
    original: OnceLock<ObserverPeer>,
}

impl ObserverBinding {
    pub(crate) fn new(job: JobRef, terminal_certificate: Option<PathBuf>) -> Self {
        Self {
            job,
            terminal_certificate,
            original: OnceLock::new(),
        }
    }

    fn check(
        &self,
        certificate: &Path,
        user: &str,
        addr: SocketAddr,
        peer: Hash,
    ) -> Result<JobRef> {
        // The two listeners can authorize the same subject under different
        // certificates. Check the public subjects, including copied keys.
        // As with pairing files, we trust local files during a single load.
        let subject = |path: &Path| -> Result<Fingerprint> {
            Ok(Certificate::read_file(path)?
                .public_key()
                .fingerprint(HashAlg::Sha256))
        };
        let key = subject(certificate)?;
        if let Some(path) = &self.terminal_certificate {
            ensure!(
                subject(path).context("read terminal certificate")? != key,
                "Terminal and observer require different SSH keys"
            );
        }
        self.remember(ObserverPeer {
            addr,
            peer,
            user: user.to_owned(),
            subject: key,
        })
    }

    fn remember(&self, current: ObserverPeer) -> Result<JobRef> {
        if let Err(again) = self.original.set(current) {
            ensure!(
                self.original.get() == Some(&again),
                "Observer destination or identity changed. Start a new observation."
            );
        }
        Ok(self.job)
    }
}

/// The rest of the app never gets an unrestricted identity from this loader.
pub(crate) struct Signer {
    identity: Identity,
    user: String,
    observer_job: Option<JobRef>,
}

impl Signer {
    #[expect(
        clippy::disallowed_methods,
        reason = "the identity stays private to this signer"
    )]
    pub(crate) fn load(
        private: &Path,
        certificate: &Path,
        user: String,
        observer: Option<&ObserverBinding>,
        addr: SocketAddr,
        peer: Hash,
    ) -> Result<Self> {
        let identity = Identity::load(private, certificate)?;
        let observer_job = observer
            .map(|binding| binding.check(certificate, &user, addr, peer))
            .transpose()?;
        Ok(Self {
            identity,
            user,
            observer_job,
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the sole effect under Permit::with_request"
    )]
    pub(crate) fn sign(
        &self,
        permit: &Permit,
        binding: &Hash,
        nonce: &Hash,
        candidate: SessionRequest,
        cancelled: bool,
    ) -> Result<Vec<u8>> {
        permit
            .with_request(self.observer_job, candidate, cancelled, |request| {
                self.identity.sign(binding, nonce, &self.user, request)
            })
            .context("Cancelled or changed login request")?
    }
}

pub(crate) fn reserve(occupied: bool, inspection: bool, resolving: usize) -> bool {
    reserve::allowed([occupied, inspection], [resolving as u64], [])
}

pub(crate) fn release_paste(
    focused: bool,
    pending: bool,
    bracketed: bool,
    multiline: bool,
    confirmed: bool,
    visible: bool,
) -> bool {
    paste::allowed(
        [focused, pending, bracketed, multiline, confirmed, visible],
        [],
        [],
    )
}

pub(crate) fn pane_focused(active: bool, selected: Option<usize>, pane: usize) -> bool {
    focus::allowed(
        [active, selected.is_some()],
        [selected.unwrap_or_default() as u64, pane as u64],
        [],
    )
}

pub(crate) fn accept_ticket(focused: bool, same_interval: bool, same_read: bool) -> bool {
    ticket::allowed([focused, same_interval, same_read], [], [])
}
