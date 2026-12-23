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
policy!(request, 51);
policy!(reply, 47);
policy!(sign, 5);
policy!(focus, 8);
policy!(ticket, 6);
policy!(input, 9);
policy!(paste, 16);
policy!(reserve, 10);

use crate::args::Launch;
use anyhow::{Context, Result};
use shellguard_protocol::{
    Hash, SessionRequest,
    auth::Identity,
    jobs::{JobRef, Reply, Request, State, Summary},
};
use std::path::Path;

#[derive(Clone, Copy)]
enum Surface {
    Terminal = 0,
    Owner = 1,
    Reader = 2,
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
}

fn verb(request: SessionRequest) -> Option<Verb> {
    Some(match request {
        SessionRequest::New(_) => Verb::New,
        SessionRequest::Resume(_) => Verb::Resume,
        SessionRequest::Jobs(Request::Lookup(_)) => Verb::Lookup,
        SessionRequest::Jobs(Request::Inspect(_)) => Verb::Inspect,
        SessionRequest::Jobs(Request::Status(_)) => Verb::Status,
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
        request::allowed(self.flags(), [surface as u64, action as u64], []).then_some(Permit {
            launch: self,
            request,
        })
    }

    pub(crate) fn terminal(self, request: SessionRequest) -> Option<Permit> {
        self.issue(Surface::Terminal, request)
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
        candidate: SessionRequest,
        cancelled: bool,
        effect: impl FnOnce(SessionRequest) -> T,
    ) -> Option<T> {
        sign::allowed([cancelled, candidate == self.request], [], []).then(|| effect(self.request))
    }

    pub(crate) fn answer(self, reply: Reply, cancelled: bool) -> Option<Answer> {
        let requested = match self.request {
            SessionRequest::Jobs(Request::Inspect(job) | Request::Status(job)) => job.0,
            SessionRequest::Jobs(Request::Lookup(_)) => [0; 16], // unused for lookup
            _ => return None,
        };
        let (kind, actual) = match reply {
            Reply::Known(job) => (0, job.0),
            Reply::Status(job, _) => (1, job.0),
            Reply::Summary(job, _) => (2, job.0),
            Reply::Unknown => (3, [0; 16]),
            Reply::Unseen => (4, [0; 16]),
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
            Reply::Unknown => Answer::Unknown,
            Reply::Unseen => Answer::Unseen,
            _ => return None,
        })
    }
}

/// The rest of the app never gets an unrestricted identity from this loader.
pub(crate) struct Signer {
    identity: Identity,
    user: String,
}

impl Signer {
    #[expect(
        clippy::disallowed_methods,
        reason = "the identity stays private to this signer"
    )]
    pub(crate) fn load(private: &Path, certificate: &Path, user: String) -> Result<Self> {
        Ok(Self {
            identity: Identity::load(private, certificate)?,
            user,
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
            .with_request(candidate, cancelled, |request| {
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
