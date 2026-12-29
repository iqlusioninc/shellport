use super::*;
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
    store.begin("alice@host", Route::Embedded, op)?;
    let reopened = Store::at(store.directory.clone());
    assert_eq!(
        reopened.journal()?,
        [Entry {
            endpoint: "alice@host".into(),
            route: Route::Embedded,
            operation: op,
            job: None,
            outcome: Outcome::Unknown,
        }]
    );
    let entry = &reopened.journal()?[0];
    assert!(entry.destination(Route::System).is_err());
    assert_eq!(entry.destination(Route::Embedded)?, "alice@host");
    assert!(reopened.begin("other", Route::System, op).is_err());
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
fn retention_never_forgets_an_uncertain_attempt() -> Result<()> {
    let (_dir, store) = fixture()?;
    let entries: Vec<Entry> = (0..u8::try_from(MAX_ENTRIES)?)
        .map(|n| Entry {
            endpoint: "host".into(),
            route: Route::System,
            operation: operation(n),
            job: None,
            outcome: Outcome::Unknown,
        })
        .collect();
    store.write(&store.lock()?, JOURNAL, &entries)?;
    let replacement = operation(255);
    assert!(store.begin("host", Route::System, replacement).is_err());
    store.update(operation(0), JobRef([1; 16]), Outcome::Started)?;
    store.begin("host", Route::System, replacement)?;
    let latest = store.journal()?;
    assert_eq!(latest.len(), MAX_ENTRIES);
    assert_eq!(latest[0].operation, replacement);
    assert_eq!(latest[1..], entries[1..]);
    Ok(())
}

#[test]
fn refuse_linked_or_public_history_and_simultaneous_edits() -> Result<()> {
    let (_dir, store) = fixture()?;
    let guard = store.lock()?;
    assert!(
        store
            .clone()
            .begin("host", Route::System, operation(1))
            .is_err()
    );
    drop(guard);
    store.begin("host", Route::System, operation(1))?;
    let path = store.directory.join(JOURNAL);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(store.journal().is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let other = store.directory.join("other");
    fs::rename(&path, &other)?;
    symlink(&other, &path)?;
    assert!(store.journal().is_err());
    assert!(store.begin("other", Route::System, operation(2)).is_err());
    assert!(fs::symlink_metadata(path)?.is_symlink());
    Ok(())
}
