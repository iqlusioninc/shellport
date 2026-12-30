//! These assertions are intentionally independent of Shikaku's fact layout.
//! Exercise the same gates used by the workers, including the callback just
//! before a signature. Never assume that a caller chose a compatible role.

use super::*;
use shellguard_protocol::{Selector, SessionRequest::*, jobs::OperationId};
use std::num::NonZeroU8;

fn operation() -> OperationId {
    OperationId {
        window: kani::any(),
        nonce: kani::any(),
    }
}

/// A new handle may resolve its first address again, but it may not
/// adopt that listener's key or the current profile's signing subject.
#[kani::proof]
fn journal_identity() {
    let pin = OwnerPin {
        peer: kani::any(),
        subject: kani::any(),
    };
    let peer: Hash = kani::any();
    let subject: Hash = kani::any();
    let [account, separate] = kani::any();
    let ok = pin.accepts(peer, Fingerprint::Sha256(subject), account, separate);
    assert_eq!(
        ok,
        account && separate && peer == pin.peer && subject == pin.subject
    );
    kani::cover!(ok, "original owner");
    kani::cover!(
        account && separate && subject == pin.subject && peer != pin.peer,
        "different server"
    );
    kani::cover!(
        account && separate && subject != pin.subject && peer == pin.peer,
        "different subject"
    );
    kani::cover!(
        !account && separate && subject == pin.subject && peer == pin.peer,
        "different account"
    );
}

fn intent() -> (Launch, bool, bool, bool, bool) {
    let [list, reader, inspect, separate, resume] = kani::any();
    let launch = Launch::symbolic([list, reader, inspect, separate, resume]);
    let shell = !list && !reader && !(inspect && !separate);
    (launch, list, reader, shell, resume)
}

#[kani::proof]
fn launch_limits() {
    let (launch, list, reader, shell, resume) = intent();
    let job = JobRef(kani::any());
    let lookup = Jobs(Request::Lookup(operation()));
    let detail = Jobs(Request::Inspect(job));
    let summary = Jobs(Request::Status(job));
    let role: bool = kani::any();
    let owner = !list && !reader && !role;
    let status = !list && role;
    let new = launch.terminal(New(None)).is_some();
    let reattach = launch.terminal(Resume(None)).is_some();
    assert_eq!(launch.permits_terminal(), shell);
    assert_eq!(new, shell && !resume);
    assert_eq!(reattach, shell && resume);
    assert_eq!(launch.query(role, lookup).is_some(), owner);
    assert_eq!(launch.query(role, detail).is_some(), owner);
    assert_eq!(launch.query(role, summary).is_some(), status);
    // Even an owner delegating to a reader can sign only Status for
    // the original job. A list-only launch cannot create that reader.
    let restricted = crate::jobs::JobStatus::permit(launch, job);
    assert!(restricted.as_ref().map(Permit::request) == (!list).then_some(summary));
    assert!(launch.query(role, New(None)).is_none());
    assert!(launch.query(role, Resume(None)).is_none());
    assert!(launch.terminal(lookup).is_none());
    assert!(launch.terminal(detail).is_none());
    assert!(launch.terminal(summary).is_none());
    kani::cover!(new, "create");
    kani::cover!(reattach, "resume");
    kani::cover!(owner, "owner inspection");
    kani::cover!(reader && status, "reader summary");
    kani::cover!(!reader && status, "owner opts down");
    kani::cover!(
        reader && !role && !list && !owner,
        "reader requests owner mode"
    );
}

// A counter observes the actual effect. Neither an error result nor signing
// the original request anyway is sufficient after cancellation or substitution.
fn check_effect(permit: Permit, original: SessionRequest, candidate: SessionRequest, same: bool) {
    let cancelled: bool = kani::any();
    let mut calls = 0u8;
    let observer = kani::any::<Option<[u8; 16]>>().map(JobRef);
    let signed = permit.with_request(observer, candidate, cancelled, |request| {
        calls += 1;
        request
    });
    let expected = same && !cancelled && observer.is_none();
    kani::cover!(
        same && !cancelled && observer.is_some() && calls == 0,
        "observer signer rejected"
    );
    assert_eq!(calls, u8::from(expected));
    assert!(signed == expected.then_some(original));
    kani::cover!(calls == 1, "exact retry");
    kani::cover!(
        same && cancelled && observer.is_none() && calls == 0,
        "cancelled retry"
    );
    kani::cover!(
        !same && !cancelled && observer.is_none() && calls == 0,
        "changed request"
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn job_signature() {
    let a = operation();
    let b = operation();
    let kind: u8 = kani::any();
    let other: u8 = kani::any();
    let reader = kind >= 2;
    let request = |tag, op: OperationId| match tag {
        0 => Jobs(Request::Lookup(op)),
        1 => Jobs(Request::Inspect(JobRef(op.window))),
        _ => Jobs(Request::Status(JobRef(op.window))),
    };
    let original = request(kind, a);
    // A status handle can also be derived from an unrestricted owner.
    // Vary the launch separately from the authority the caller received.
    let restricted = reader && kani::any::<bool>();
    let launch = Launch::symbolic([false, restricted, false, false, false]);
    let permit = if reader {
        crate::jobs::JobStatus::permit(launch, JobRef(a.window))
    } else {
        launch.query(false, original)
    }
    .unwrap();
    kani::cover!(
        reader && !restricted && other == 1 && a.window == b.window,
        "owner-derived reader offered Inspect on the same job"
    );
    let same = a.window == b.window
        && match kind {
            0 => other == 0 && a.nonce == b.nonce,
            1 => other == 1,
            _ => other >= 2,
        };
    check_effect(permit, original, request(other, b), same);
    kani::cover!(
        kind == 0 && other == 0 && a.window == b.window && a.nonce != b.nonce,
        "nonce alone changes"
    );
    kani::cover!(
        kind == 0 && other == 0 && a.window != b.window && a.nonce == b.nonce,
        "window alone changes"
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn shell_signature() {
    let resume: bool = kani::any();
    let other: bool = kani::any();
    let number: u8 = kani::any();
    let next: u8 = kani::any();
    let request = |resume: bool, id| {
        if resume {
            Resume(NonZeroU8::new(id).map(Selector::Number))
        } else {
            New(None)
        }
    };
    let launch = Launch::symbolic([false, false, false, false, resume]);
    let original = request(resume, number);
    let permit = launch.terminal(original).unwrap();
    let same = resume == other && (!resume || number == next);
    check_effect(permit, original, request(other, next), same);
    kani::cover!(resume && !other, "no create on failed resume");
    kani::cover!(resume && other && number != next, "selector substitution");
}

#[kani::proof]
#[kani::unwind(18)]
fn disclosure() {
    let wanted = JobRef(kani::any());
    let actual = JobRef(kani::any());
    let request = match kani::any::<u8>() {
        0 => Request::Lookup(operation()),
        1 => Request::Inspect(wanted),
        _ => Request::Status(wanted),
    };
    let reader = matches!(request, Request::Status(_));
    let restricted = reader && kani::any::<bool>();
    let launch = Launch::symbolic([false, restricted, false, false, false]);
    let permit = if reader {
        crate::jobs::JobStatus::permit(launch, wanted)
    } else {
        launch.query(false, Jobs(request))
    }
    .unwrap();
    let reply = match kani::any::<u8>() {
        0 => Reply::Known(actual),
        1 => Reply::Status(actual, State::Retired),
        2 => Reply::Summary(actual, Summary::Complete),
        3 => Reply::Unknown,
        4 => Reply::Unseen,
        5 => Reply::Window(actual.0),
        6 => Reply::Upload(actual, kani::any(), kani::any()),
        7 => Reply::DeadlineRefused,
        8 => Reply::ObserveGap(actual, kani::any()),
        _ => Reply::Conflict,
    };
    let cancelled: bool = kani::any();
    let answer = permit.answer(reply, cancelled);
    kani::cover!(
        restricted && matches!(answer, Some(Answer::Reader(..))),
        "restricted summary"
    );
    kani::cover!(
        !restricted && matches!(answer, Some(Answer::Reader(..))),
        "owner-derived summary"
    );
    kani::cover!(
        !restricted && reader && !cancelled && actual == wanted && matches!(reply, Reply::Known(_)),
        "no lookup follow-up for an owner-derived reader"
    );
    kani::cover!(matches!(answer, Some(Answer::Owner(..))), "detail");
    kani::cover!(matches!(answer, Some(Answer::Follow(_))), "lookup");
    kani::cover!(
        !cancelled
            && reader
            && !restricted
            && matches!(reply, Reply::Status(..))
            && actual == wanted,
        "excess detail"
    );
    kani::cover!(
        !cancelled && reader && matches!(reply, Reply::Summary(..)) && actual != wanted,
        "different job"
    );
    if cancelled {
        assert!(answer.is_none());
        return;
    }
    match (request, reply) {
        (Request::Lookup(_), Reply::Known(job)) => {
            let Some(Answer::Follow(next)) = answer else {
                panic!("missing follow-up")
            };
            let Request::Lookup(op) = request else {
                unreachable!()
            };
            let next = next.permit((op, job)).unwrap();
            assert!(matches!(next.request(), Jobs(Request::Inspect(id)) if id == job));
            assert!(next.answer(Reply::Known(wanted), false).is_none());
        }
        (Request::Lookup(_) | Request::Inspect(_), Reply::Unknown) => {
            assert!(matches!(answer, Some(Answer::Unknown)));
        }
        (Request::Lookup(_), Reply::Unseen) => {
            assert!(matches!(answer, Some(Answer::Unseen)));
        }
        (Request::Inspect(job), Reply::Status(id, _)) if job == id => {
            assert!(matches!(answer, Some(Answer::Owner(j, State::Retired)) if j == job));
        }
        (Request::Status(job), Reply::Summary(id, _)) if job == id => {
            assert!(matches!(answer, Some(Answer::Reader(j, Summary::Complete)) if j == job));
        }
        _ => {
            assert!(answer.is_none());
        }
    }
}

// A resubscription permits different cursors on the same job. Check
// cancellation at both signatures and gap disclosure, independently.
#[kani::proof]
#[kani::unwind(34)]
fn observer_limits() {
    let [list, reader, inspect, separate, resume] = kani::any();
    let wanted = JobRef(kani::any());
    let other = JobRef(kani::any());
    let launch = Launch::symbolic_observer([list, reader, inspect, separate, resume], wanted);
    let offsets: [Option<u64>; 2] = kani::any();
    let allowed = !list && !reader && !inspect && !resume;
    let permit = launch.observe(wanted, offsets);
    assert_eq!(permit.is_some(), allowed);
    assert_eq!(
        launch.observe(other, offsets).is_some(),
        allowed && other == wanted
    );
    assert!(!launch.permits_terminal());
    assert!(!launch.permits_input(true, true, false));
    assert!(
        launch
            .query(false, Jobs(Request::Inspect(wanted)))
            .is_none()
    );
    assert!(launch.query(true, Jobs(Request::Status(wanted))).is_none());
    kani::cover!(allowed && separate, "paired");
    kani::cover!(!allowed, "conflicting intent");
    if let Some(permit) = permit {
        let cancelled: bool = kani::any();
        let second = kani::any();
        let candidate = Jobs(Request::Observe(other, second));
        let observer = kani::any::<Option<[u8; 16]>>().map(JobRef);
        let exact = !cancelled && wanted == other && offsets == second;
        let mut calls = 0;
        let signed = permit.with_request(observer, candidate, cancelled, |r| {
            calls += 1;
            r
        });
        assert_eq!(calls, u8::from(exact && observer == Some(wanted)));
        kani::cover!(exact && observer.is_none(), "ordinary signer rejected");
        kani::cover!(
            exact && observer.is_some() && observer != Some(wanted),
            "wrong observer rejected"
        );
        assert_eq!(signed.is_some(), exact && observer == Some(wanted));
        assert!(
            permit
                .with_request(
                    Some(wanted),
                    Jobs(Request::Recover(wanted, offsets)),
                    false,
                    |_| ()
                )
                .is_none()
        );
        let first = kani::any();
        let answer = permit.answer(Reply::ObserveGap(other, first), cancelled);
        assert_eq!(
            matches!(answer, Some(Answer::Gap(x)) if x == first),
            !cancelled && wanted == other
        );
        kani::cover!(signed.is_some(), "unchanged retry");
        kani::cover!(cancelled && wanted == other, "cancelled disclosure");
        kani::cover!(!cancelled && wanted != other, "wrong job");
        kani::cover!(
            !cancelled && observer == Some(wanted) && wanted == other && offsets != second,
            "changed cursor"
        );
    }
}

#[kani::proof]
fn input_and_paste() {
    let (launch, _, _, shell, _) = intent();
    let [focused, live, prompt, multiline, ctrl_y, visible] = kani::any();
    let accept = launch.permits_input(focused, live, prompt);
    assert_eq!(accept, focused && live && shell && !prompt);
    let release = release_paste(focused, prompt, multiline, ctrl_y, visible);
    let automatic = !multiline;
    assert_eq!(
        release,
        focused && if prompt { ctrl_y && visible } else { automatic }
    );
    kani::cover!(accept, "live key");
    kani::cover!(release && prompt, "confirmed");
    kani::cover!(
        !release && focused && !prompt && multiline,
        "multiline held"
    );
    kani::cover!(!release && focused && prompt && !ctrl_y, "no consent");
}

#[kani::proof]
fn listener_exclusion() {
    let occupied: bool = kani::any();
    let inspection: bool = kani::any();
    let pending: usize = kani::any();
    let claimed = reserve(occupied, inspection, pending);
    assert_eq!(claimed, !(occupied || (inspection && pending > 0)));
    kani::cover!(claimed && inspection, "free inspector");
    kani::cover!(claimed && pending > 0, "resolving terminal");
    kani::cover!(!claimed && inspection && !occupied, "inspector waits");
}

#[kani::proof]
fn selected_pane_only() {
    let active = kani::any();
    let selected: Option<usize> = kani::any();
    let pane = kani::any();
    let other = kani::any();
    let focus = pane_focused(active, selected, pane);
    assert_eq!(focus, active && selected == Some(pane));
    assert!(!focus || pane == other || !pane_focused(active, selected, other));
    let (launch, _, _, shell, _) = intent();
    let [live, prompt] = kani::any();
    let writer = launch.permits_input(focus, live, prompt);
    assert_eq!(
        writer,
        active && selected == Some(pane) && shell && live && !prompt
    );
    kani::cover!(writer && pane != other, "selected terminal only");
    kani::cover!(
        !active && selected == Some(pane) && shell && live && !prompt,
        "blurred selection"
    );
    kani::cover!(
        active && selected.is_none() && pane == 0,
        "Jobs hides the first pane"
    );
    kani::cover!(
        active && selected == Some(other) && other != pane,
        "background terminal"
    );
}

#[kani::proof]
#[kani::unwind(18)]
fn stable_resolution() {
    let pinned = operation();
    let first = JobRef(kani::any());
    let candidate = operation();
    let job = JobRef(kani::any());
    let launch = Launch::symbolic([false; 5]);
    let answer = launch
        .query(false, Jobs(Request::Lookup(candidate)))
        .unwrap()
        .answer(Reply::Known(job), false);
    let Some(Answer::Follow(next)) = answer else {
        panic!("missing lookup result")
    };
    let permit = next.permit((pinned, first));
    let same = pinned == candidate && first == job;
    assert_eq!(permit.is_some(), same);
    if let Some(p) = permit {
        assert!(matches!(p.request(), Jobs(Request::Inspect(id)) if id == first));
    }
    kani::cover!(same, "same operation and job");
    kani::cover!(pinned == candidate && first != job, "replacement job");
    kani::cover!(
        pinned.window != candidate.window && first == job,
        "replacement window"
    );
    kani::cover!(
        pinned.window == candidate.window && pinned.nonce != candidate.nonce && first == job,
        "replacement operation"
    );
}
