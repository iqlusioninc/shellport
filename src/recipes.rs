//! Local workflow templates and receipts for the experimental Jobs protocol.
//!
//! A template supplies literal arguments, never a destination or permission
//! to submit them. The journal records only the endpoint, public identifiers,
//! and what the submitter heard back. Opening it does no network I/O. Even
//! when the outcome is unknown, recovery begins with a new explicit lookup.
//!
//! All I/O is synchronous. Keep it off the paint path and keep separate
//! documents so a journal update never reads or copies saved commands.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use shellguard_protocol::{
    SessionName,
    jobs::{JobRef, OperationId},
    keys,
    pipe::Command,
};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const WORKFLOWS: &str = "workflows.json";
const JOURNAL: &str = "journal.json";
const NOTIFICATIONS: &str = "notifications.json";
const MAX_WORKFLOWS: usize = 64;
const MAX_ENTRIES: usize = 128;
const MAX_BYTES: usize = 256 * 1024;

/// A reusable local choice. The first argument names the executable.
/// Saving stores the entire argument vector in plaintext. Omit secrets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    pub name: String,
    pub argv: Vec<String>,
    pub seconds: u32,
}

impl Workflow {
    /// Apply the same envelope limits as a real submission, including the
    /// terminator after each empty argument. Reject characters that could
    /// move, reorder, or hide text in the local review.
    pub fn validate(&self) -> Result<()> {
        Self::encode(&self.name, &self.argv, self.seconds).map(|_| ())
    }

    pub(crate) fn encode(
        name: &str,
        argv: &[String],
        seconds: u32,
    ) -> Result<(Command, Zeroizing<Vec<u8>>)> {
        let name = name.parse::<SessionName>().map_err(anyhow::Error::msg)?;
        ensure!(
            (1..=128).contains(&argv.len()),
            "expected 1 to 128 arguments"
        );
        ensure!(
            !argv.iter().any(|s| s.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' |
                        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
            })),
            "arguments must be visible single-line text"
        );
        let args: Vec<_> = argv.iter().map(String::as_bytes).collect();
        let (command, bytes) = Command::encode_bytes(name, &args, seconds)?;
        Ok((command, Zeroizing::new(bytes)))
    }
}

/// A Start receipt acknowledges dispatch authority. The process may fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Unknown,
    Started,
}

/// A transport selection, never an enrollment key or a live node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Route {
    System,
    Embedded,
}

impl Route {
    pub fn selected(embedded_tailscale: bool) -> Self {
        if embedded_tailscale {
            Self::Embedded
        } else {
            Self::System
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Record", into = "Record")]
pub struct Entry {
    pub endpoint: String,
    pub route: Route,
    pub operation: OperationId,
    pub job: Option<JobRef>,
    pub outcome: Outcome,
}

impl Entry {
    /// A tailnet name must never implicitly become a system DNS query.
    /// Opening a record also must not opt a new process into enrollment.
    pub fn destination(&self, active: Route) -> Result<&str> {
        ensure!(
            self.route == active,
            "Reopen Shellport with the recorded transport to inspect this entry"
        );
        Ok(&self.endpoint)
    }
}

// Keep the public references usable verbatim with sg jobs lookup/inspect.
// Do not serialize wire structs, command lines, answers, or start tokens.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    endpoint: String,
    route: Route,
    operation: String,
    job: Option<String>,
    outcome: Outcome,
}

impl From<Entry> for Record {
    fn from(entry: Entry) -> Self {
        Self {
            endpoint: entry.endpoint,
            route: entry.route,
            operation: entry.operation.to_string(),
            job: entry.job.map(|job| job.to_string()),
            outcome: entry.outcome,
        }
    }
}

impl TryFrom<Record> for Entry {
    type Error = &'static str;

    fn try_from(record: Record) -> Result<Self, Self::Error> {
        Ok(Self {
            endpoint: record.endpoint,
            route: record.route,
            operation: record.operation.parse()?,
            job: record.job.as_deref().map(str::parse).transpose()?,
            outcome: record.outcome,
        })
    }
}

/// Location of a local inventory. Clones share no cached approval or state.
#[derive(Clone)]
pub struct Store {
    directory: PathBuf,
}

impl Store {
    /// Resolve the path without creating files on a fresh installation.
    pub fn local() -> Result<Self> {
        let config = confy::get_configuration_file_path("shellport", "config")?;
        Ok(Self::at(config.with_file_name("local")))
    }

    pub fn at(directory: PathBuf) -> Self {
        Self { directory }
    }

    pub fn notifications(&self) -> Result<bool> {
        self.read(NOTIFICATIONS)
    }

    pub fn set_notifications(&self, enabled: bool) -> Result<()> {
        let guard = self.lock()?;
        // Preserve a malformed or incorrectly protected file for repair.
        self.notifications()?;
        self.write(&guard, NOTIFICATIONS, &enabled)
    }

    pub fn workflows(&self) -> Result<Vec<Workflow>> {
        let list: Vec<Workflow> = self.read(WORKFLOWS)?;
        ensure!(list.len() <= MAX_WORKFLOWS, "too many saved workflows");
        for (i, item) in list.iter().enumerate() {
            item.validate()?;
            ensure!(
                list[..i].iter().all(|other| other.name != item.name),
                "duplicate workflow name"
            );
        }
        Ok(list)
    }

    /// Return a draft for a fresh review. Never resolve a name again at Run.
    pub fn lookup(&self, name: &str) -> Result<Option<Workflow>> {
        Ok(self.workflows()?.into_iter().find(|w| w.name == name))
    }

    /// Refuse to silently replace another saved command.
    pub fn save(&self, workflow: &Workflow) -> Result<()> {
        workflow.validate()?;
        let guard = self.lock()?;
        let mut list = self.workflows()?;
        ensure!(
            list.len() < MAX_WORKFLOWS,
            "forget a workflow before saving another"
        );
        ensure!(
            list.iter().all(|w| w.name != workflow.name),
            "workflow name already in use"
        );
        list.insert(0, workflow.clone());
        self.write(&guard, WORKFLOWS, &list)
    }

    /// Compare the full selected draft before deleting. A different command
    /// saved under the same name in another window must survive a stale click.
    pub fn forget(&self, workflow: &Workflow) -> Result<()> {
        let guard = self.lock()?;
        let mut list = self.workflows()?;
        let index = list
            .iter()
            .position(|w| w == workflow)
            .context("workflow changed")?;
        list.remove(index);
        self.write(&guard, WORKFLOWS, &list)
    }

    /// Newest submission first. A receipt is a historical observation only.
    pub fn journal(&self) -> Result<Vec<Entry>> {
        let list: Vec<Entry> = self.read(JOURNAL)?;
        ensure!(list.len() <= MAX_ENTRIES, "too many journal entries");
        for (i, entry) in list.iter().enumerate() {
            check_endpoint(&entry.endpoint)?;
            ensure!(
                entry.job.is_some() || entry.outcome == Outcome::Unknown,
                "missing job reference"
            );
            ensure!(
                list[..i]
                    .iter()
                    .all(|other| other.operation != entry.operation),
                "duplicate operation"
            );
        }
        Ok(list)
    }

    /// Persist the recovery reference *before* attempting a reservation.
    /// Failure must stop the caller from sending that reservation.
    pub fn begin(&self, endpoint: &str, route: Route, operation: OperationId) -> Result<()> {
        check_endpoint(endpoint)?;
        let guard = self.lock()?;
        let mut list = self.journal()?;
        ensure!(
            list.iter().all(|e| e.operation != operation),
            "operation already recorded"
        );
        if list.len() == MAX_ENTRIES {
            // Never silently drop the only reference to an uncertain attempt.
            let index = list
                .iter()
                .rposition(|e| e.outcome == Outcome::Started)
                .context("journal full of unknown outcomes, forget an entry first")?;
            list.remove(index);
        }
        list.insert(
            0,
            Entry {
                endpoint: endpoint.to_owned(),
                route,
                operation,
                job: None,
                outcome: Outcome::Unknown,
            },
        );
        self.write(&guard, JOURNAL, &list)
    }

    /// Preserve the original endpoint and job across every reply. Never
    /// resurrect a forgotten attempt or let a late update undo an acknowledgment.
    pub fn update(&self, operation: OperationId, job: JobRef, outcome: Outcome) -> Result<()> {
        let guard = self.lock()?;
        let mut list = self.journal()?;
        let entry = list
            .iter_mut()
            .find(|e| e.operation == operation)
            .context("operation no longer recorded")?;
        ensure!(
            entry.job.is_none_or(|old| old == job),
            "job reference changed"
        );
        ensure!(
            entry.outcome == Outcome::Unknown || outcome == entry.outcome,
            "stale receipt"
        );
        entry.job = Some(job);
        entry.outcome = outcome;
        self.write(&guard, JOURNAL, &list)
    }

    /// Forget a local reference. This does not send a cancellation request.
    pub fn remove(&self, operation: OperationId) -> Result<()> {
        let guard = self.lock()?;
        let mut list = self.journal()?;
        list.retain(|e| e.operation != operation);
        self.write(&guard, JOURNAL, &list)
    }

    fn read<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T> {
        let path = self.directory.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(T::default()),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let mut bytes = Vec::new();
        keys::open_private(&path)?
            .take(u64::try_from(MAX_BYTES)? + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_BYTES, "{name} exceeds 256 KiB");
        // Serde diagnostics can quote arbitrary text from a malformed file.
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid local {name}"))
    }

    // Lock the directory because each save replaces the document inode.
    // Contention surfaces as a failed edit instead of freezing the UI.
    fn lock(&self) -> Result<File> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)?;
        ensure!(
            fs::symlink_metadata(&self.directory)?.is_dir(),
            "expected a local directory"
        );
        let guard = File::open(&self.directory)?;
        guard.try_lock().context("local inventory busy")?;
        Ok(guard)
    }

    fn write(&self, guard: &File, name: &str, value: &impl Serialize) -> Result<()> {
        let bytes = serde_json::to_vec(value)?;
        ensure!(bytes.len() <= MAX_BYTES, "{name} exceeds 256 KiB");
        let mut tmp = NamedTempFile::new_in(&self.directory)?;
        // Validate the complete owner-only path before writing anything.
        // Only fixed local filenames reach persist, never a workflow label.
        keys::open_private(tmp.path())?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.directory.join(name))?;
        guard.sync_all()?;
        Ok(())
    }
}

fn check_endpoint(endpoint: &str) -> Result<()> {
    ensure!(
        (1..=512).contains(&endpoint.len()) && endpoint.bytes().all(|b| b.is_ascii_graphic()),
        "invalid journal endpoint"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
