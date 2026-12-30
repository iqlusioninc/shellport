//! Local authority from a launch to a signed request and its disclosure.
//! Only these generated Rust predicates ship. The VM replays the fixed
//! bytecode in tests and under Kani, independently of the Rust printer.

pub(crate) mod command;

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
policy!(paste, 14);
policy!(review, 13);
policy!(destination, 10);
policy!(resolution, 6);
#[cfg(any(feature = "network", test, kani))]
policy!(lease, 10);
policy!(reserve, 10);

use crate::args::Launch;
use anyhow::{Context, Result, ensure};
use shellguard_protocol::{
    Hash, SessionRequest,
    auth::Identity,
    jobs::{JobRef, OperationId, Reply, Request, State, Summary},
};
use ssh_key::{Certificate, Fingerprint, HashAlg};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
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

/// This module alone can mint a permit. Retries borrow it. An inspection
/// can authorize at most one follow-up query. Only the separate command
/// transaction can issue permits for a reviewed submission.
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
    Follow(Resolution),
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
            Reply::Known(job) => {
                let SessionRequest::Jobs(Request::Lookup(operation)) = self.request else {
                    return None;
                };
                Answer::Follow(Resolution {
                    operation,
                    job,
                    launch: self.launch,
                })
            }
            Reply::Status(job, state) => Answer::Owner(job, state),
            Reply::Summary(job, summary) => Answer::Reader(job, summary),
            Reply::ObserveGap(_, offsets) => Answer::Gap(offsets),
            Reply::Unknown => Answer::Unknown,
            Reply::Unseen => Answer::Unseen,
            _ => return None,
        })
    }
}

/// A relationship is established by an actual credential and listener.
/// A name or path may stop resolving to the same relationship later.
#[derive(Clone)]
struct Peer {
    addr: SocketAddr,
    peer: Hash,
    user: String,
    subject: Fingerprint,
}

/// Public identity of the server and the submitting SSH subject. Bind to
/// keys rather than paths, so a renewed certificate can still recover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerPin {
    pub(crate) peer: Hash,
    pub(crate) subject: Hash,
}

impl OwnerPin {
    // The journal already fixed the endpoint. Resolve and pin its first
    // address separately in Destination::check, as on a fresh inspection.
    fn accepts(
        &self,
        peer: Hash,
        subject: Fingerprint,
        same_account: bool,
        distinct: bool,
    ) -> bool {
        destination::allowed(
            [
                true,
                self.peer == peer,
                same_account,
                Fingerprint::Sha256(self.subject) == subject,
                distinct,
            ],
            [],
            [],
        )
    }
}

#[derive(Default)]
pub(crate) struct Destination {
    journal: Option<(OwnerPin, String)>,
    peer: OnceLock<Peer>,
    known: OnceLock<(OperationId, JobRef)>,
}

/// A verified lookup supplies a candidate. It cannot be signed as an
/// inspection until the original handle accepts that exact mapping.
pub(crate) struct Resolution {
    operation: OperationId,
    job: JobRef,
    launch: Launch,
}

impl Resolution {
    fn permit(self, (op, job): (OperationId, JobRef)) -> Option<Permit> {
        if !resolution::allowed(
            [
                self.operation.window == op.window,
                self.operation.nonce == op.nonce,
                self.job == job,
            ],
            [],
            [],
        ) {
            return None;
        }
        self.launch
            .query(false, SessionRequest::Jobs(Request::Inspect(self.job)))
    }
}

impl Destination {
    pub(crate) fn recorded(pin: OwnerPin, account: String) -> Self {
        Self {
            journal: Some((pin, account)),
            ..Self::default()
        }
    }

    fn follow(&self, next: Resolution) -> Option<Permit> {
        let first = *self.known.get_or_init(|| (next.operation, next.job));
        next.permit(first)
    }

    // Early refusal only. Do not set the first destination until the
    // address is known. A concurrent first login can still win that race.
    fn check_local(
        &self,
        peer: Hash,
        user: &str,
        subject: Fingerprint,
        distinct: bool,
    ) -> Result<()> {
        ensure!(distinct, "Terminal and observer require different SSH keys");
        if let Some((pin, account)) = &self.journal {
            ensure!(
                pin.accepts(peer, subject, user == account, distinct),
                "Journal pairing or SSH subject changed. Reopen with the original keys."
            );
        }
        if let Some(first) = self.peer.get() {
            ensure!(
                first.peer == peer && first.user == user && first.subject == subject,
                "Job destination or identity changed. Review a new selection."
            );
        }
        Ok(())
    }

    fn check(&self, candidate: Peer, distinct: bool) -> Result<()> {
        self.check_local(candidate.peer, &candidate.user, candidate.subject, distinct)?;
        let approve = |original: &Peer| {
            destination::allowed(
                [
                    original.addr == candidate.addr,
                    original.peer == candidate.peer,
                    original.user == candidate.user,
                    original.subject == candidate.subject,
                    distinct,
                ],
                [],
                [],
            )
        };
        // If two first logins race, compare both with the winner.
        ensure!(
            approve(self.peer.get_or_init(|| candidate.clone())),
            "Job destination or identity changed. Review a new selection."
        );
        Ok(())
    }
}

/// A paired launch shares exactly one reference to the terminal subject.
/// Either worker may arrive first. Once set, rewriting a certificate path
/// cannot make sibling roles using the same key appear independent.
#[derive(Default)]
pub(crate) struct TerminalSubject(OnceLock<Fingerprint>);

impl TerminalSubject {
    fn bind(&self, subject: Fingerprint) -> Result<()> {
        ensure!(
            *self.0.get_or_init(|| subject) == subject,
            "Terminal identity changed"
        );
        Ok(())
    }

    fn distinct(&self, path: &Path, observer: Fingerprint) -> Result<bool> {
        if self.0.get().is_none() {
            let cert = Certificate::read_file(path).context("read terminal certificate")?;
            self.bind(cert.public_key().fingerprint(HashAlg::Sha256))?;
        }
        Ok(self.0.get().is_some_and(|key| *key != observer))
    }
}

#[derive(Clone, Default)]
pub(crate) struct Binding {
    pub(crate) observer: Option<JobRef>,
    pub(crate) terminal_certificate: Option<PathBuf>,
    pub(crate) terminal: Option<Arc<TerminalSubject>>,
    pub(crate) destination: Option<Arc<Destination>>,
    pub(crate) command: Option<Arc<command::Pairing>>,
}

impl Binding {
    fn distinct_roles(&self, subject: Fingerprint) -> Result<bool> {
        ensure!(
            self.observer.is_none() || self.destination.is_some(),
            "Missing observer destination"
        );
        match (&self.terminal, &self.terminal_certificate, self.observer) {
            (Some(pin), Some(path), Some(_)) => pin.distinct(path, subject),
            (Some(pin), None, None) => {
                pin.bind(subject)?;
                Ok(true)
            }
            (None, None, _) => Ok(true),
            _ => anyhow::bail!("Incomplete credential binding"),
        }
    }
}

/// The rest of the app never gets an unrestricted identity from this loader.
pub(crate) struct Signer {
    identity: Identity,
    certificate: Vec<u8>,
    destination: Option<Arc<Destination>>,
    user: String,
    observer_job: Option<JobRef>,
}

impl Signer {
    pub(crate) fn follow(&self, next: Resolution) -> Result<Permit> {
        self.destination
            .as_ref()
            .and_then(|d| d.follow(next))
            .context("Operation resolved to a different job. Review a new selection.")
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the identity stays private to this signer"
    )]
    pub(crate) fn prepare(
        private: &Path,
        certificate: &Path,
        user: String,
        binding: &Binding,
        peer: Hash,
    ) -> Result<impl FnOnce(SocketAddr) -> Result<Self> + use<>> {
        let reviewed =
            Certificate::read_file(certificate).context("read OpenSSH user certificate")?;
        let encoded = reviewed.to_bytes()?;
        if let Some(pin) = &binding.command {
            ensure!(
                binding.observer.is_none(),
                "Observer cannot submit commands"
            );
            pin.check(peer, &user, &encoded)?;
        }
        let identity = Identity::load(private, certificate)?;
        let subject = reviewed.public_key().fingerprint(HashAlg::Sha256);
        let binding = binding.clone();
        // Resolving an embedded route can spend a one-use enrollment key.
        // Reject local conflicts before letting the transport start.
        let distinct = binding.distinct_roles(subject)?;
        if let Some(destination) = &binding.destination {
            destination.check_local(peer, &user, subject, distinct)?;
        }
        Ok(move |addr| {
            if let Some(destination) = &binding.destination {
                destination.check(
                    Peer {
                        addr,
                        peer,
                        user: user.clone(),
                        subject,
                    },
                    distinct,
                )?;
            }
            Ok(Self {
                identity,
                certificate: encoded,
                destination: binding.destination,
                user,
                observer_job: binding.observer,
            })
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
                let proof = self.identity.sign(binding, nonce, &self.user, request)?;
                ensure!(
                    contains_certificate(&proof, &self.certificate),
                    "The signing certificate changed while loading the identity"
                );
                Ok(proof)
            })
            .context("Cancelled or changed login request")?
    }
}

// V0.1 prefixes the proof with one SSH string containing the certificate.
// Check the actual bytes leaving the signer, never a second path lookup.
// A format change fails closed. ShellGuard verifies the entire proof.
fn contains_certificate(proof: &[u8], reviewed: &[u8]) -> bool {
    let Ok(length) = u32::try_from(reviewed.len()) else {
        return false;
    };
    proof
        .strip_prefix(&length.to_be_bytes())
        .is_some_and(|rest| {
            !reviewed.is_empty() && rest.len() > reviewed.len() && rest.starts_with(reviewed)
        })
}

pub(crate) fn reserve(occupied: bool, inspection: bool, resolving: usize) -> bool {
    reserve::allowed([occupied, inspection], [resolving as u64], [])
}

pub(crate) fn release_paste(
    focused: bool,
    pending: bool,
    multiline: bool,
    confirmed: bool,
    visible: bool,
) -> bool {
    paste::allowed([focused, pending, multiline, confirmed, visible], [], [])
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

/// The identity of one local decision. A retained GUI callback can
/// compare it, but cannot obtain a signer, worker or job through it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Revision(u64);

impl core::fmt::Display for Revision {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Owned by the chooser. Renew on replacement, focus changes or edits.
/// Use the same revision in the rendered control path and the callback.
/// A new chooser cannot restart an old chooser's counter.
pub struct Review(Revision);

fn successor(previous: u64) -> Option<u64> {
    previous.checked_add(1)
}

impl Default for Review {
    fn default() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        static LAST: AtomicU64 = AtomicU64::new(0);
        let id = LAST
            .try_update(Relaxed, Relaxed, successor)
            .ok()
            .and_then(successor)
            .unwrap_or(0);
        Self(Revision(id))
    }
}

impl Review {
    /// Replace the decision, invalidating all outstanding callbacks.
    pub fn renew(&mut self) {
        *self = Self::default();
    }

    /// Capture at render time. Never recreate this in the callback.
    pub fn revision(&self) -> Revision {
        self.0
    }

    /// The caller supplies current focus and availability at the effect.
    pub fn accepts(&self, issued: Revision, focused: bool, live: bool) -> bool {
        review::allowed([focused, live], [issued.0, self.0.0], [])
    }
}

#[cfg(kani)]
#[kani::proof]
fn review_lifetime() {
    let last: u64 = kani::any();
    let prior = Revision(kani::any());
    kani::assume(prior.0 <= last);
    let [focused, live] = kani::any();
    let current = Review(Revision(successor(last).unwrap_or_default()));
    assert!(!current.accepts(prior, focused, live));
    let released = current.accepts(current.revision(), focused, live);
    assert_eq!(released, last != u64::MAX && live && focused);
    kani::cover!(released, "fresh and focused");
    kani::cover!(last != u64::MAX && !focused && live, "inactive");
    kani::cover!(last != u64::MAX && focused && !live, "retired");
    kani::cover!(last == u64::MAX && live && focused, "exhausted");
}

#[test]
fn a_recreated_chooser_cannot_honor_the_previous_click() {
    let mut a = Review::default();
    let before = a.revision();
    assert!(a.accepts(before, true, true));
    assert!(!a.accepts(before, false, true));
    assert!(!a.accepts(before, true, false));
    a.renew();
    assert!(!a.accepts(before, true, true));
    assert!(!Review::default().accepts(before, true, true));
}

/// A launch consumes the remainder of its original lease. Use the
/// more conservative clock. Never turn bad time into a fresh duration.
#[cfg(any(feature = "network", test, kani))]
pub(crate) fn remaining(limit: u64, elapsed: u64, wall: Option<u64>) -> Option<u64> {
    let later = wall.unwrap_or_default();
    if lease::allowed([wall.is_some()], [limit, elapsed, later], []) {
        Some(limit - elapsed.max(later))
    } else {
        None
    }
}

#[cfg(kani)]
#[kani::proof]
fn service_lifetime() {
    let [limit, elapsed, wall] = kani::any();
    let clock = kani::any::<bool>();
    let left = remaining(limit, elapsed, clock.then_some(wall));
    assert_eq!(left.is_some(), clock && elapsed < limit && wall < limit);
    if let Some(left) = left {
        assert!(left > 0 && left + elapsed.max(wall) == limit);
    }
    kani::cover!(left.is_some(), "in time");
    kani::cover!(
        !clock && elapsed < limit && wall < limit,
        "clock unavailable"
    );
    kani::cover!(clock && elapsed == limit && wall < limit, "elapsed bound");
    kani::cover!(clock && wall == limit && elapsed < limit, "wall bound");
}

#[test]
fn both_clocks_bound_approval() {
    assert_eq!(remaining(3, 1, Some(2)), Some(1));
    assert_eq!(remaining(3, 2, Some(1)), Some(1));
    assert_eq!(remaining(3, 0, None), None);
    assert_eq!(remaining(3, 3, Some(1)), None);
    assert_eq!(remaining(3, 1, Some(3)), None);
}
