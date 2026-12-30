use super::*;
use crate::Args;
use clap::Parser;
use shellguard_protocol::{Selector, SessionRequest::*, jobs::OperationId, pipe::Command};

#[test]
fn extracting_an_inspection_cannot_repurpose_its_destination() {
    let id = JobRef([0x41; 16]);
    let job = id.to_string();
    let mut reader = Args::parse_from(["shellport", "--status", &job, "jobs"]);
    assert!(reader.terminal_permit().is_err());
    assert_eq!(
        reader.take_inspection(),
        Some(("jobs".into(), job.clone(), true))
    );
    for args in [&reader, &reader.new_tab()] {
        assert!(args.target().is_none());
        assert!(args.terminal_permit().is_err());
        assert!(
            args.launch()
                .query(false, Jobs(Request::Inspect(id)))
                .is_none()
        );
        assert!(
            args.launch()
                .query(true, Jobs(Request::Status(id)))
                .is_some()
        );
    }

    let mut owner = Args::parse_from(["shellport", "--inspect", &job, "jobs"]);
    assert!(owner.terminal_permit().is_err());
    assert_eq!(
        owner.take_inspection(),
        Some(("jobs".into(), job.clone(), false))
    );
    assert!(owner.target().is_none());
    assert!(owner.permits_terminal()); // a fresh picker

    let mut dual = Args::parse_from([
        "shellport",
        "--inspect",
        &job,
        "--jobs-endpoint",
        "jobs",
        "shell",
    ]);
    assert_eq!(dual.take_inspection(), Some(("jobs".into(), job, false)));
    assert_eq!(dual.target(), Some("shell"));
    assert_eq!(dual.terminal_permit().unwrap().request(), New(None));

    let list = Args::parse_from(["shellport", "--list"]);
    assert!(list.terminal_permit().is_err());
    for role in [true, false] {
        for request in [Request::Inspect(id), Request::Status(id)] {
            assert!(list.launch().query(role, Jobs(request)).is_none());
        }
    }
}

#[test]
fn named_resume_is_bound_to_its_original_selector() {
    let args = Args::parse_from(["shellport", "-r", "-S", "build", "shell"]);
    let permit = args.terminal_permit().unwrap();
    let original = Resume(Some(Selector::Name("build".parse().unwrap())));
    assert_eq!(permit.request(), original);
    let mut count = 0;
    for candidate in [
        New(Some("build".parse().unwrap())),
        Resume(None),
        Resume(Some(Selector::Name("other".parse().unwrap()))),
        Jobs(Request::Status(JobRef([0; 16]))),
    ] {
        assert!(
            permit
                .with_request(None, candidate, false, |_| count += 1)
                .is_none()
        );
    }
    assert!(
        permit
            .with_request(None, original, true, |_| count += 1)
            .is_none()
    );
    assert_eq!(count, 0);
    for _ in 0..2 {
        assert_eq!(
            permit.with_request(None, original, false, |r| r),
            Some(original)
        );
    }
}

#[test]
fn no_surface_can_authorize_other_wire_operations() {
    let launch = Args::parse_from(["shellport"]).launch();
    let id = JobRef([1; 16]);
    let op = OperationId {
        window: [2; 16],
        nonce: [3; 16],
    };
    let command = Command {
        id: "x".parse().unwrap(),
        digest: [4; 32],
        length: 2,
        seconds: 10,
    };
    for request in [
        List,
        Exec(command),
        Recover(command.id, [None; 2]),
        Jobs(Request::Window),
        Jobs(Request::Shell(op, None, 80, 24)),
        Jobs(Request::Reserve(op, command)),
        Jobs(Request::Stage(id, 0, 2, command.digest)),
        Jobs(Request::Start(id, [0; 16])),
        Jobs(Request::Attach(id)),
        Jobs(Request::Recover(id, [None; 2])),
        Jobs(Request::Observe(id, [None; 2])),
        Jobs(Request::Stop(id)),
        Jobs(Request::Discard(id)),
    ] {
        assert!(launch.terminal(request).is_none());
        assert!(launch.query(true, request).is_none());
        assert!(launch.query(false, request).is_none());
    }
}

#[test]
fn rejected_journal_identity_cannot_set_the_first_address() {
    let original = || Peer {
        addr: "127.0.0.1:51822".parse().unwrap(),
        peer: [4; 32],
        user: "builder".to_owned(),
        subject: Fingerprint::Sha256([5; 32]),
    };
    let binding = Destination::recorded(
        OwnerPin {
            peer: original().peer,
            subject: [5; 32],
        },
        original().user,
    );
    let other = "127.0.0.2:51822".parse().unwrap();
    let wrong = Peer {
        addr: other,
        peer: [6; 32],
        ..original()
    };
    assert!(binding.check(wrong, true).is_err());
    assert!(binding.peer.get().is_none());
    binding.check(original(), true).unwrap();
    assert!(
        binding
            .check(
                Peer {
                    addr: other,
                    ..original()
                },
                true
            )
            .is_err()
    );
    binding.check(original(), true).unwrap();
}

#[test]
fn refreshing_an_inspection_or_observer_preserves_the_first_binding() {
    let binding = Destination::default();
    let first = || Peer {
        addr: "127.0.0.1:51822".parse().unwrap(),
        peer: [4; 32],
        user: "builder".to_owned(),
        subject: Fingerprint::Sha256([5; 32]),
    };
    let local = |p: &Peer, distinct| binding.check_local(p.peer, &p.user, p.subject, distinct);
    assert!(local(&first(), false).is_err());
    local(&first(), true).unwrap();
    assert!(binding.peer.get().is_none());
    assert!(binding.check(first(), false).is_err());
    assert!(binding.peer.get().is_none());
    binding.check(first(), true).unwrap();
    for changed in [
        Peer {
            addr: "127.0.0.1:51821".parse().unwrap(),
            ..first()
        },
        Peer {
            peer: [6; 32],
            ..first()
        },
        Peer {
            user: "other".to_owned(),
            ..first()
        },
        Peer {
            subject: Fingerprint::Sha256([7; 32]),
            ..first()
        },
    ] {
        // An address change is only knowable after resolution. Every
        // other mismatch must stop the attempt before enrollment.
        assert_eq!(local(&changed, true).is_ok(), changed.addr != first().addr);
        assert!(binding.check(changed, true).is_err());
        assert!(binding.check(first(), false).is_err());
        binding.check(first(), true).unwrap();
    }
}

#[test]
fn observer_permission_binds_job_and_both_cursors() {
    let job = JobRef([5; 16]);
    let other = JobRef([6; 16]);
    let cursor = [Some(311), None];
    let launch = Args::parse_from([
        "shellport",
        "--observe",
        &job.to_string(),
        "-i",
        "reader",
        "host",
    ])
    .launch();
    let permit = || launch.observe(job, cursor).unwrap();
    assert!(launch.observe(other, cursor).is_none());
    assert!(launch.query(true, Jobs(Request::Status(job))).is_none());
    assert!(launch.query(false, Jobs(Request::Inspect(job))).is_none());
    for candidate in [
        Jobs(Request::Observe(job, [Some(311), Some(0)])),
        Jobs(Request::Observe(job, [None, None])),
        Jobs(Request::Observe(other, cursor)),
        Jobs(Request::Recover(job, cursor)),
        Jobs(Request::Status(job)),
        Jobs(Request::Stop(job)),
        Resume(None),
    ] {
        assert!(
            permit()
                .with_request(Some(job), candidate, false, |_| ())
                .is_none()
        );
    }
    let exact = Jobs(Request::Observe(job, cursor));
    for scope in [None, Some(other), Some(job)] {
        let mut calls = 0;
        permit().with_request(scope, exact, false, |_| calls += 1);
        assert_eq!(calls, usize::from(scope == Some(job)));
    }
    let gap = Reply::ObserveGap(job, [401, 0]);
    assert!(matches!(
        permit().answer(gap, false),
        Some(Answer::Gap([401, 0]))
    ));
    assert!(permit().answer(gap, true).is_none());
    assert!(
        permit()
            .answer(Reply::ObserveGap(other, [401, 0]), false)
            .is_none()
    );
    assert!(permit().answer(Reply::Known(job), false).is_none());
}

#[test]
fn paired_role_uses_the_original_subject_after_path_replacement() {
    let pin = TerminalSubject::default();
    let subject = Fingerprint::Sha256([1; 32]);
    let other = Fingerprint::Sha256([2; 32]);
    pin.bind(subject).unwrap();
    assert!(pin.bind(other).is_err());
    let removed = std::path::Path::new("no-longer-present");
    assert!(!pin.distinct(removed, subject).unwrap());
    assert!(pin.distinct(removed, other).unwrap());
}

#[test]
fn proof_must_contain_the_reviewed_certificate() {
    let proof = b"\x00\x00\x00\x03abcproof";
    assert!(contains_certificate(proof, b"abc"));
    for changed in [&b""[..], b"ab", b"abb", b"abcp"] {
        assert!(!contains_certificate(proof, changed));
    }
    for n in 0..=7 {
        assert!(!contains_certificate(&proof[..n], b"abc"));
    }
}

#[test]
fn refresh_cannot_retarget_an_operation_after_a_lost_inspection() {
    let launch = Args::parse_from(["shellport"]).launch();
    let first = OperationId {
        window: [7; 16],
        nonce: [8; 16],
    };
    let job = JobRef([1; 16]);
    let dest = Destination::default();
    let lookup = |op, id| {
        let p = launch.query(false, Jobs(Request::Lookup(op))).unwrap();
        let Some(Answer::Follow(next)) = p.answer(Reply::Known(id), false) else {
            panic!("lookup refused")
        };
        dest.follow(next).map(|p| p.request())
    };
    let approved = Some(Jobs(Request::Inspect(job)));
    assert_eq!(lookup(first, job), approved);
    assert_eq!(lookup(first, JobRef([2; 16])), None);
    assert_eq!(
        lookup(
            OperationId {
                window: [9; 16],
                ..first
            },
            job
        ),
        None
    );
    assert_eq!(
        lookup(
            OperationId {
                nonce: [9; 16],
                ..first
            },
            job
        ),
        None
    );
    assert_eq!(lookup(first, job), approved);
}
