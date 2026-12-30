use super::*;
use clap::Parser;
use std::os::unix::fs::{PermissionsExt, symlink};

fn fixture() -> Result<(tempfile::TempDir, Store)> {
    let dir = tempfile::tempdir()?;
    let store = Store::at(dir.path().canonicalize()?.join("local"));
    Ok((dir, store))
}

fn draft() -> Workflow {
    Workflow {
        name: "build".into(),
        argv: vec!["printf".into(), "%s".into(), "a b".into(), "".into()],
        seconds: 60,
    }
}

fn operation(index: u8) -> OperationId {
    OperationId {
        window: [7; 16],
        nonce: [index; 16],
    }
}

fn destination() -> Destination {
    Destination {
        pin: OwnerPin {
            peer: [4; 32],
            subject: [5; 32],
        },
        endpoint: "host:1234".into(),
        account: "alice".into(),
        route: Route::System,
        handshake: Handshake::WireGuard,
    }
}

#[test]
fn reading_an_empty_inventory_has_no_effect() -> Result<()> {
    let (_dir, store) = fixture()?;
    assert!(!store.notifications()?);
    assert!(store.journal()?.is_empty());
    assert!(store.workflows()?.is_empty());
    assert!(!store.directory.exists());

    store.set_notifications(true)?;
    assert!(store.notifications()?);
    store.set_notifications(false)?;
    assert!(!store.notifications()?);
    Ok(())
}

#[test]
fn saved_literal_arguments_are_private_and_names_are_not_handles() -> Result<()> {
    let (_dir, store) = fixture()?;
    let first = draft();
    store.save(&first)?;
    let path = store.directory.join(WORKFLOWS);
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o077, 0);
    let reopened = Store::at(store.directory.clone());
    assert!(reopened.lookup("build")?.as_ref() == Some(&first));
    let (_, bytes) = Workflow::encode(&first.name, &first.argv, first.seconds)?;
    assert_eq!(bytes.as_slice(), b"printf\0%s\0a b\0\0");

    let mut next = draft();
    next.seconds += 1;
    assert!(store.save(&next).is_err());
    reopened.forget(&first)?;
    reopened.save(&next)?;
    assert!(store.forget(&first).is_err());
    assert!(store.lookup("build")?.as_ref() == Some(&next));
    Ok(())
}

#[test]
fn validate_on_load_and_on_save_without_quoting_bad_arguments() -> Result<()> {
    let (_dir, store) = fixture()?;
    for invalid in ["", "a\0b", "a\nb", "a\u{202e}b"] {
        let mut workflow = draft();
        workflow.argv[0] = invalid.into();
        assert!(store.save(&workflow).is_err());
    }
    assert!(Workflow::encode("../test", &draft().argv, 60).is_err());
    assert!(Workflow::encode("ok", &draft().argv, 0).is_err());
    assert!(Workflow::encode("ok", &["a".repeat(32768)], 30).is_err());
    assert!(Workflow::encode("ok", &vec!["a".to_owned(); 129], 30).is_err());
    store.save(&draft())?;
    let path = store.directory.join(WORKFLOWS);
    let extra = br#"[{"name":"build","argv":["true"],"seconds":1,"secret":"private"}]"#;
    fs::write(&path, extra)?;
    let error = store.save(&draft()).unwrap_err();
    assert!(!format!("{error:#}").contains("secret"));
    assert_eq!(fs::read(&path)?, extra);
    fs::write(&path, vec![b' '; MAX_BYTES + 1])?;
    assert!(store.workflows().is_err());
    Ok(())
}

#[test]
fn lost_reply_or_late_worker_cannot_replace_a_receipt() -> Result<()> {
    let (_dir, store) = fixture()?;
    let op = operation(1);
    let job = JobRef([3; 16]);
    store.save(&draft())?;
    let mut target = destination();
    target.route = Route::Embedded;
    store.begin(&target, op)?;
    let reopened = Store::at(store.directory.clone());
    assert_eq!(
        reopened.journal()?,
        [Entry {
            pin: target.pin,
            endpoint: "host:1234".into(),
            account: "alice".into(),
            route: Route::Embedded,
            handshake: Handshake::WireGuard,
            operation: op,
            job: None,
            outcome: Outcome::Unknown,
        }]
    );
    let entry = &reopened.journal()?[0];
    assert!(entry.destination(&Args::parse_from(["shellport"])).is_err());
    #[cfg(feature = "tailscale")]
    assert_eq!(
        entry.destination(&Args::parse_from(["shellport", "--embedded-tailscale"]))?,
        "alice@host:1234"
    );
    assert!(reopened.begin(&destination(), op).is_err());
    reopened.update(op, job, Outcome::Unknown)?;
    assert!(store.update(op, JobRef([4; 16]), Outcome::Started).is_err());
    store.update(op, job, Outcome::Started)?;
    let file = fs::read_to_string(store.directory.join(JOURNAL))?;
    assert!(file.contains(&op.to_string()) && file.contains(&job.to_string()));
    assert!(!file.contains("build") && !file.contains("printf"));
    assert!(reopened.update(op, job, Outcome::Unknown).is_err());
    store.remove(op)?;
    assert!(reopened.update(op, job, Outcome::Started).is_err());
    assert!(store.journal()?.is_empty());
    Ok(())
}

#[test]
fn recovery_preserves_account_port_and_handshake() -> Result<()> {
    let (_dir, store) = fixture()?;
    let mut target = destination();
    target.account = "alice@example.org".into();
    target.handshake = Handshake::Hybrid;
    store.begin(&target, operation(1))?;
    let entry = &store.journal()?[0];
    assert_eq!(entry.handshake, Handshake::Hybrid);
    for args in [
        Args::parse_from(["shellport", "--ml-kem", "-p", "4242"]),
        Args::parse_from(["shellport", "--ml-kem", "-l", "alice@example.org"]),
    ] {
        let recovered = entry.destination(&args)?;
        let mut options = args.options();
        let host = args::split_user(&recovered, &mut options)?;
        assert_eq!(host, "host:1234");
        assert_eq!(options.user.as_deref(), Some("alice@example.org"));
    }
    let conflict = Args::parse_from(["shellport", "--ml-kem", "-l", "bob"]);
    assert!(entry.destination(&conflict).is_err());
    assert!(entry.destination(&Args::parse_from(["shellport"])).is_err());
    store.begin(&destination(), operation(2))?;
    let classic = &store.journal()?[0];
    let hybrid = Args::parse_from(["shellport", "--ml-kem"]);
    assert!(classic.recovery(&hybrid).is_err());
    let restricted = Args::parse_from([
        "shellport",
        "--status",
        &JobRef([1; 16]).to_string(),
        "host",
    ]);
    assert!(classic.recovery(&restricted).is_err());
    assert!(classic.recovery(&Args::parse_from(["shellport"])).is_ok());
    Ok(())
}

#[test]
fn journal_never_infers_missing_or_ambiguous_destination_fields() -> Result<()> {
    let (_dir, store) = fixture()?;
    store.begin(&destination(), operation(1))?;
    let path = store.directory.join(JOURNAL);
    let entries = serde_json::to_value(store.journal()?)?;
    for missing in ["account", "handshake", "pin"] {
        let mut incomplete = entries.clone();
        incomplete[0].as_object_mut().unwrap().remove(missing);
        fs::write(&path, serde_json::to_vec(&incomplete)?)?;
        assert!(store.journal().is_err());
    }
    for (name, value) in [
        ("endpoint", "alice@host:1234"),
        ("endpoint", "host"),
        ("account", ""),
        ("account", "two words"),
    ] {
        let mut invalid = entries.clone();
        invalid[0][name] = value.into();
        fs::write(&path, serde_json::to_vec(&invalid)?)?;
        assert!(store.journal().is_err());
    }
    Ok(())
}

#[test]
fn retention_never_forgets_an_uncertain_attempt() -> Result<()> {
    let (_dir, store) = fixture()?;
    let entries: Vec<Entry> = (0..u8::try_from(MAX_ENTRIES)?)
        .map(|n| Entry {
            pin: destination().pin,
            endpoint: "host:1234".into(),
            account: "alice".into(),
            route: Route::System,
            handshake: Handshake::WireGuard,
            operation: operation(n),
            job: None,
            outcome: Outcome::Unknown,
        })
        .collect();
    store.write(&store.lock()?, JOURNAL, &entries)?;
    let replacement = operation(255);
    assert!(store.begin(&destination(), replacement).is_err());
    store.update(operation(0), JobRef([1; 16]), Outcome::Started)?;
    store.begin(&destination(), replacement)?;
    let latest = store.journal()?;
    assert_eq!(latest.len(), MAX_ENTRIES);
    assert_eq!(latest[0].operation, replacement);
    assert_eq!(latest[1..], entries[1..]);

    let refused = operation(1);
    let job = JobRef([5; 16]);
    assert!(store.update(refused, job, Outcome::Refused).is_err());
    store.refused(refused)?;
    assert!(store.update(refused, job, Outcome::Started).is_err());
    let current = store.journal()?;
    assert_eq!(current[1].outcome, Outcome::Refused);
    assert_eq!(current[1].job, None);
    store.begin(&destination(), operation(254))?;
    let latest = store.journal()?;
    assert_eq!(latest[1].operation, replacement);
    assert_eq!(latest[2..], entries[2..]);
    Ok(())
}

#[test]
fn linked_config_parent_reports_the_path_and_preserves_privacy() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    fs::create_dir_all(root.join("real/local"))?;
    symlink(root.join("real"), root.join("linked"))?;
    let store = Store::at(root.join("linked/local"));
    let error = store.begin(&destination(), operation(1)).unwrap_err();
    assert!(error.to_string().contains("linked/local"));
    assert!(!root.join("real/local").join(JOURNAL).try_exists()?);
    Ok(())
}

#[test]
fn refuse_linked_or_public_history_and_simultaneous_edits() -> Result<()> {
    let (_dir, store) = fixture()?;
    let guard = store.lock()?;
    assert!(store.clone().begin(&destination(), operation(1)).is_err());
    drop(guard);
    store.begin(&destination(), operation(1))?;
    let path = store.directory.join(JOURNAL);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(store.journal().is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let other = store.directory.join("other");
    fs::rename(&path, &other)?;
    symlink(&other, &path)?;
    assert!(store.journal().is_err());
    assert!(store.begin(&destination(), operation(2)).is_err());
    assert!(fs::symlink_metadata(path)?.is_symlink());
    Ok(())
}
