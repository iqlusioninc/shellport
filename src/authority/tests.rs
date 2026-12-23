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
fn a_new_observer_login_cannot_replace_the_first_binding() {
    let job = JobRef([7; 16]);
    let binding = ObserverBinding::new(job, None);
    let first = || ObserverPeer {
        addr: "127.0.0.1:51822".parse().unwrap(),
        peer: [4; 32],
        user: "builder".to_owned(),
        subject: Fingerprint::Sha256([5; 32]),
    };
    assert_eq!(binding.remember(first()).unwrap(), job);
    for changed in [
        ObserverPeer {
            addr: "127.0.0.1:51821".parse().unwrap(),
            ..first()
        },
        ObserverPeer {
            peer: [6; 32],
            ..first()
        },
        ObserverPeer {
            user: "other".to_owned(),
            ..first()
        },
        ObserverPeer {
            subject: Fingerprint::Sha256([7; 32]),
            ..first()
        },
    ] {
        assert!(binding.remember(changed).is_err());
        assert_eq!(binding.remember(first()).unwrap(), job);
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
