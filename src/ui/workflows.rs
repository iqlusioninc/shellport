//! Owner-only pages in Jobs. Loading a template only edits a draft.
//! Exactly one callback can take a prepared command. Even a late result
//! from reading the pairing needs the original, uninterrupted focus.
use super::*;
use anyhow::{Context, Result};
use shellport::{
    jobs::{CommandReview, Submission},
    recipes::{Entry, Outcome, Route, Store, Workflow},
};
use std::sync::mpsc::{self, Receiver, TryRecvError};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Inspect,
    Draft,
    Saved,
    Journal,
}

struct Draft {
    endpoint: TextEdit,
    name: TextEdit,
    seconds: TextEdit,
    argv: Vec<TextEdit>,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            endpoint: TextEdit::new(""),
            name: TextEdit::new(""),
            seconds: TextEdit::new("120"),
            argv: vec![TextEdit::new("")],
        }
    }
}

impl Draft {
    fn from_template(item: &Workflow) -> Self {
        Self {
            name: TextEdit::new(item.name.clone()),
            seconds: TextEdit::new(item.seconds.to_string()),
            argv: item.argv.iter().cloned().map(TextEdit::new).collect(),
            ..Self::default()
        }
    }

    fn template(&self) -> Result<Workflow> {
        let item = Workflow {
            name: self.name.text.clone(),
            seconds: self
                .seconds
                .text
                .parse()
                .context("Enter a whole number of seconds")?,
            argv: self.argv.iter().map(|field| field.text.clone()).collect(),
        };
        item.validate()?;
        Ok(item)
    }

    fn revisions(&self) -> impl Iterator<Item = u64> + '_ {
        [&self.endpoint, &self.name, &self.seconds]
            .into_iter()
            .chain(self.argv.iter())
            .map(TextEdit::content_revision)
    }
}

enum Local {
    Saved(Vec<Workflow>),
    Journal(Vec<Entry>),
    Prepared(Revision, Box<CommandReview>),
    Recorded,
}

// The action can appear under the pointer that opened the review.
// Start the delay only after drawing, never while reading the pairing.
#[derive(Default)]
enum ApprovalGate {
    #[default]
    Hidden,
    Waiting(Revision, f64),
    Armed(Revision),
}

impl ApprovalGate {
    fn armed(&self, ticket: Revision) -> bool {
        matches!(self, Self::Armed(id) if *id == ticket)
    }
}

// Local persistence, inspection and submission have disjoint effects.
// The confirmation consumes the very object that supplied its pixels.
enum Preview {
    Save(Workflow),
    Run(Box<CommandReview>),
    Recover(Box<Recovery>),
}

#[derive(Default)]
pub(super) struct Desk {
    page: Page,
    draft: Draft,
    saved: Vec<Workflow>,
    journal: Vec<Entry>,
    offer: Option<Preview>,
    gate: ApprovalGate,
    pending: Option<Receiver<Result<Local>>>,
    submission: Option<Submission>,
    receipt: Option<String>,
    message: Option<String>,
}

impl Desk {
    fn busy(&self) -> bool {
        self.pending.is_some() || self.submission.is_some()
    }

    fn local(
        &mut self,
        wake: rune::Waker,
        task: impl FnOnce() -> Result<Local> + Send + 'static,
    ) -> Result<()> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("shellport-local".into())
            .spawn(move || {
                let _ = tx.send(task());
                wake();
            })?;
        self.pending = Some(rx);
        Ok(())
    }

    fn run(&mut self, wake: rune::Waker) -> Result<()> {
        let Some(Preview::Run(offer)) = self.offer.take() else {
            anyhow::bail!("Review the command again");
        };
        let destination = offer.destination();
        let store = Store::local()?;
        self.submission = Some(offer.submit(wake, move |op| store.begin(&destination, op))?);
        Ok(())
    }

    fn finish(&mut self, wake: &rune::Waker) -> bool {
        let Some(running) = self.submission.as_mut() else {
            return false;
        };
        let Some(result) = running.poll() else {
            return false;
        };
        let operation = running.operation();
        self.submission = None;
        self.complete(wake, operation, result);
        true
    }

    fn complete(
        &mut self,
        wake: &rune::Waker,
        operation: Option<shellguard_protocol::jobs::OperationId>,
        result: Result<shellguard_protocol::jobs::JobRef>,
    ) {
        self.receipt = Some(match (operation, result) {
            (None, Err(error)) => {
                // Nothing could have been reserved. Keep edits, never approval.
                self.message = Some(format!("{error:#}"));
                self.receipt = None;
                return;
            }
            (Some(op), Ok(job)) => {
                self.local(wake.clone(), move || {
                    Store::local()?
                        .update(op, job, Outcome::Started)
                        .context("Start acknowledged, but journal update failed")?;
                    Ok(Local::Recorded)
                })
                .unwrap_or_else(|error| self.message = Some(error.to_string()));
                format!(
                    "Start acknowledged for job {job}. Inspect it for the outcome. Operation {op}."
                )
            }
            (Some(op), Err(error)) if Submission::reservation_refused(&error) => {
                self.local(wake.clone(), move || {
                    Store::local()?
                        .refused(op)
                        .context("Reservation refused, but journal update failed")?;
                    Ok(Local::Recorded)
                })
                .unwrap_or_else(|error| self.message = Some(error.to_string()));
                format!("Reservation refused for operation {op}. {error:#}")
            }
            (Some(op), Err(error)) => format!(
                "No start confirmation. Check operation {op} before submitting again. {error:#}"
            ),
            (None, Ok(job)) => format!("Start acknowledged for job {job}. Operation unavailable."),
        });
        // A lost acknowledgment is not permission to submit a second job.
        self.draft = Draft::default();
    }
}

impl Jobs {
    pub(crate) fn arm_review(&mut self, tx: &Tx) -> bool {
        let ApprovalGate::Waiting(ticket, due) = self.desk.gate else {
            return false;
        };
        if ticket != self.review.revision() || tx.clock() < due {
            return false;
        }
        self.desk.gate = ApprovalGate::Armed(ticket);
        true
    }

    pub(crate) fn inspecting(&self) -> bool {
        self.desk.page == Page::Inspect
    }

    pub(super) fn previewing(&self) -> bool {
        self.desk.offer.is_some()
    }

    pub(super) fn relayout(&mut self) {
        self.review.renew();
        self.desk.gate = ApprovalGate::Hidden;
    }

    pub(crate) fn dismiss_preview(&mut self) {
        self.relayout();
        self.desk.offer = None;
    }

    // Process wakeups even when the user is looking at another tab.
    pub(crate) fn poll_local(&mut self, wake: Option<&rune::Waker>) -> (bool, bool) {
        let Some(wake) = wake else {
            return (false, false);
        };
        let desk = &mut self.desk;
        if let Some(rx) = desk.pending.as_ref() {
            let result = match rx.try_recv() {
                Err(TryRecvError::Empty) => return (false, false),
                Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("Local worker stopped")),
                Ok(result) => result,
            };
            desk.pending = None;
            match result {
                Ok(Local::Saved(items)) => {
                    desk.saved = items;
                    desk.page = Page::Saved;
                }
                Ok(Local::Journal(entries)) => desk.journal = entries,
                Ok(Local::Prepared(ticket, offer)) if ticket == self.review.revision() => {
                    desk.offer = Some(Preview::Run(offer))
                }
                Ok(Local::Prepared(..)) => {
                    desk.message = Some("Focus changed. Review the job again.".into())
                }
                Ok(Local::Recorded) => (),
                Err(error) => desk.message = Some(format!("{error:#}")),
            }
            self.review.renew();
            return (true, false);
        }
        if !desk.finish(wake) {
            return (false, false);
        }
        self.review.renew();
        (true, true)
    }
}

pub(super) fn enabled(window: &Window) -> bool {
    !window.jobs.reader && !window.args.activity_demo && window.args.permits_commands()
}

fn current(window: &Window, ticket: Revision) -> bool {
    enabled(window) && window.current_inspection(ticket) && !window.jobs.desk.busy()
}

impl Window {
    // Renew synchronously before doing any work, including queuing a
    // disk read. A second event for the old button has no effect.
    fn choose(
        &mut self,
        tx: &mut Tx,
        ticket: Revision,
        action: impl FnOnce(&mut Jobs, &Args, rune::Waker) -> Result<()>,
    ) {
        if !current(self, ticket) {
            return;
        }
        let Some(wake) = self.wake.clone() else {
            return;
        };
        tx.blur();
        self.jobs.review.renew();
        self.jobs.desk.gate = ApprovalGate::Hidden;
        self.jobs.desk.message = None;
        if let Err(error) = action(&mut self.jobs, &self.args, wake) {
            self.jobs.desk.message = Some(format!("{error:#}"));
        }
    }
}

pub(super) fn navigation(window: &Window) -> El {
    let jobs = &window.jobs;
    let desk = &jobs.desk;
    let ticket = jobs.review.revision();
    let mut nav = row()
        .w_full()
        .items_center()
        .gap(7.)
        .key(format!("jobs-nav-{ticket}"));
    for (page, title) in [
        (Page::Inspect, "Inspect"),
        (Page::Draft, "New job"),
        (Page::Saved, "Workflows"),
        (Page::Journal, "Journal"),
    ] {
        nav = nav.child(button(title, desk.page == page, move |s, tx| {
            s.choose(tx, ticket, |jobs, _, wake| {
                let desk = &mut jobs.desk;
                desk.offer = None;
                desk.page = page;
                match page {
                    Page::Inspect => (),
                    Page::Draft => {
                        desk.receipt = None;
                    }
                    Page::Saved => {
                        desk.saved.clear();
                        desk.local(wake, || Ok(Local::Saved(Store::local()?.workflows()?)))?;
                    }
                    Page::Journal => {
                        desk.journal.clear();
                        desk.local(wake, || Ok(Local::Journal(Store::local()?.journal()?)))?;
                    }
                }
                Ok(())
            });
        }));
    }
    nav
}

fn note(value: impl Into<String>) -> El {
    label(value, 13., 450., 180).w_full().wrap()
}

fn heading(title: &str) -> El {
    label(title, 23., 600., 245)
}

pub(super) fn body(jobs: &Jobs) -> El {
    let desk = &jobs.desk;
    let mut panel = col()
        .w_full()
        .gap(13.)
        .key(format!("desk-{}", jobs.review.revision()));
    if let Some(message) = &desk.message {
        panel = panel.child(label(message, 14., 550., 240).w_full().wrap());
    }
    if desk.submission.is_some() {
        return panel.child(heading("Submitting job")).child(note("Keep Shellport open until the start reply arrives. Closing this window cannot recall a request."));
    }
    if desk.pending.is_some() {
        return panel.child(note("Reading or saving local state..."));
    }
    match desk.page {
        _ if let Some(offer) = &desk.offer => panel.child(review(jobs, offer)),
        Page::Draft if let Some(receipt) = &desk.receipt => panel
            .child(heading("Submission"))
            .child(code(receipt).w_full().wrap_anywhere())
            .child(note(
                "Open the journal to inspect the job or look up an operation.",
            )),
        Page::Draft => panel.child(draft(jobs)),
        Page::Saved => panel.child(saved(jobs)),
        Page::Journal => panel.child(journal(jobs)),
        Page::Inspect => unreachable!(),
    }
}
#[derive(Clone, Copy)]
enum Field {
    Host,
    Name,
    Seconds,
    Arg(usize),
}

impl Field {
    fn get(self, draft: &mut Draft) -> Option<&mut TextEdit> {
        Some(match self {
            Self::Host => &mut draft.endpoint,
            Self::Name => &mut draft.name,
            Self::Seconds => &mut draft.seconds,
            Self::Arg(i) => draft.argv.get_mut(i)?,
        })
    }
}

fn field(ticket: Revision, which: Field, name: &str, hint: &str, value: &TextEdit) -> El {
    row()
        .w_full()
        .items_center()
        .gap(12.)
        .child(label(name, 13., 500., 202).w(100.))
        .child(
            text_input(value, TextStyle::new(14., 400.).mono())
                .key(format!("draft-{name}"))
                .label(name.to_owned())
                .placeholder(hint, gray(135))
                .color(gray(245))
                .w(0.)
                .grow(1.)
                .h(36.)
                .px(11.)
                .py(8.)
                .radius(5.)
                .border(1., gray(67))
                .fill(gray(19))
                .on_edit_opt(move |s: &mut Window| {
                    if !current(s, ticket)
                        || s.jobs.desk.offer.is_some()
                        || s.jobs.desk.page != Page::Draft
                    {
                        return None;
                    }
                    which.get(&mut s.jobs.desk.draft)
                }),
        )
}

fn draft(jobs: &Jobs) -> El {
    let ticket = jobs.review.revision();
    let draft = &jobs.desk.draft;
    let mut form = col().w_full().gap(10.)
        .child(heading("New job"))
        .child(note("Use a dedicated sgd --jobs listener. Each field is one literal argument. Shell quoting is unnecessary."))
        .child(rule())
        .child(field(ticket, Field::Host, "Endpoint","user@host:port", &draft.endpoint))
        .child(field(ticket, Field::Name, "Name","build", &draft.name))
        .child(field(ticket, Field::Seconds, "Timeout (s)","120",&draft.seconds));
    for (i, arg) in draft.argv.iter().enumerate() {
        let (name, hint) = if i == 0 {
            ("Executable".to_owned(), "/usr/bin/printf")
        } else {
            (format!("Argument {i}"), "Empty string")
        };
        form = form.child(field(ticket, Field::Arg(i), &name, hint, arg).key(format!("argv-{i}")));
    }
    let mut edits = row().gap(8.);
    if draft.argv.len() < 128 {
        edits = edits.child(button("Add argument", false, move |s, tx| {
            s.choose(tx, ticket, |jobs, _, _| {
                jobs.desk.draft.argv.push(TextEdit::new(""));
                Ok(())
            });
        }));
    }
    if draft.argv.len() > 1 {
        edits = edits.child(button("Remove last", false, move |s, tx| {
            s.choose(tx, ticket, |jobs, _, _| {
                jobs.desk.draft.argv.pop();
                Ok(())
            });
        }));
    }
    let action = |save: bool| {
        let revisions: Vec<_> = draft.revisions().collect();
        button(
            if save { "Save workflow" } else { "Review job" },
            !save,
            move |s, tx| {
                if !s.jobs.desk.draft.revisions().eq(revisions.iter().copied()) {
                    return;
                }
                s.choose(tx, ticket, |jobs, args, wake| {
                    let draft = &jobs.desk.draft;
                    let item = draft.template()?;
                    if save {
                        jobs.desk.offer = Some(Preview::Save(item));
                        Ok(())
                    } else {
                        let endpoint = args.jobs_at(None, draft.endpoint.text.trim().to_owned())?;
                        let revision = jobs.review.revision();
                        jobs.desk.local(wake, move || {
                            let offer = endpoint.command(&item.name, &item.argv, item.seconds)?;
                            Ok(Local::Prepared(revision, Box::new(offer)))
                        })
                    }
                })
            },
        )
    };
    form.child(edits).child(el().h(4.)).child(rule())
        .child(note("Save stores the name, arguments, and timeout in local plaintext. Leave secrets out. Choose a destination each time you load a workflow."))
        .child(row().gap(8.).child(action(false)).child(action(true)))
}

fn approval(
    jobs: &Jobs,
    title: &'static str,
    run: impl Fn(&mut Jobs, &Args, rune::Waker) -> Result<()> + 'static,
) -> El {
    let ticket = jobs.review.revision();
    if !jobs.desk.gate.armed(ticket) {
        // Keep the same geometry, but no press handler. Give the active
        // button a distinct key so a held press cannot cross the deadline.
        return button_face(title.into(), false)
            .key(format!("waiting-{ticket}"))
            .disabled(true)
            .on_drawn_layout_tx(move |s: &mut Window, _, tx: &mut Tx| {
                if current(s, ticket) && matches!(s.jobs.desk.gate, ApprovalGate::Hidden) {
                    let due = tx.clock() + tx.double_click_interval();
                    s.jobs.desk.gate = ApprovalGate::Waiting(ticket, due);
                    tx.wake_at_key(rune::WakeKey::new(1), due);
                }
            });
    }
    button(title, true, move |s, tx| {
        if s.jobs.desk.gate.armed(ticket) {
            s.choose(tx, ticket, &run);
        }
    })
}

fn review(jobs: &Jobs, preview: &Preview) -> El {
    let ticket = jobs.review.revision();
    let mut panel = col().w_full().gap(11.);
    let confirm = match preview {
        Preview::Save(item) => {
            panel = panel.child(heading("Review workflow"))
                .child(note("Save the name, timeout and every argument in local plaintext. The endpoint stays out of the file. Keep secrets out."));
            let save = approval(jobs, "Save locally", |jobs, _, wake| {
                let Some(Preview::Save(item)) = jobs.desk.offer.take() else {
                    anyhow::bail!("Review the workflow again");
                };
                jobs.desk.local(wake, move || {
                    let store = Store::local()?;
                    store.save(&item)?;
                    Ok(Local::Saved(store.workflows()?))
                })
            });
            panel = arguments(panel, &item.name, item.seconds, &item.argv);
            save
        }
        Preview::Run(offer) => {
            panel = panel.child(heading("Review job"))
                .child(note("Run once authorizes reservation, upload, and one start. The journal stores the destination and public references."))
                .child(rule())
                .child(fact("Endpoint", offer.host()))
                .child(fact("Account", literal(offer.user())))
                .child(fact("Transport", if offer.embedded_tailscale() {
                    "Embedded Tailscale (experimental)"
                } else {
                    "System network"
                }))
                .child(fact("Handshake", offer.handshake()))
                .child(fact("Peer", offer.peer()))
                .child(fact("SSH subject", offer.subject().to_string()))
                .child(fact("Pairing", literal(offer.config_dir())))
                .child(fact("Identity", literal(offer.identity())))
                .child(fact("Certificate", literal(offer.certificate())));
            panel = arguments(panel, offer.name(), offer.seconds(), offer.argv());
            approval(jobs, "Run once", |jobs, _, wake| jobs.desk.run(wake))
        }
        Preview::Recover(recovery) => {
            let entry = recovery.entry();
            panel = panel.child(heading("Review inspection"))
                .child(note("Inspect the recorded job or look up this operation under the original pairing and SSH subject. No command will start."))
                .child(recorded(entry));
            let title = if entry.job.is_some() {
                "Inspect job"
            } else {
                "Look up operation"
            };
            approval(jobs, title, |jobs, args, wake| {
                let Some(Preview::Recover(recovery)) = jobs.desk.offer.take() else {
                    anyhow::bail!("Review the journal entry again");
                };
                let entry = recovery.entry();
                jobs.endpoint = TextEdit::new(entry.endpoint.clone());
                jobs.reference = TextEdit::new(
                    entry
                        .job
                        .map_or_else(|| entry.operation.to_string(), |job| job.to_string()),
                );
                jobs.selected = Some(Selected::Journal(recovery));
                jobs.desk.page = Page::Inspect;
                jobs.request(args, wake);
                Ok(())
            })
        }
    };
    panel.child(rule()).child(
        row()
            .gap(8.)
            .child(button("Back", false, move |s, tx| {
                s.choose(tx, ticket, |jobs, _, _| {
                    jobs.desk.offer = None;
                    Ok(())
                });
            }))
            .child(confirm),
    )
}

fn arguments(panel: El, name: &str, seconds: u32, argv: &[String]) -> El {
    let mut panel = panel
        .child(rule())
        .child(fact("Job", name))
        .child(fact("Timeout", format!("{seconds} s")))
        .child(note(
            r"Quoted values use Rust escapes. Each space appears as \x20 and each backslash as \\.",
        ));
    for (i, arg) in argv.iter().enumerate() {
        panel = panel.child(fact(&format!("argv[{i}]"), literal(arg)).key(format!("literal-{i}")));
    }
    panel
}

pub(super) fn recorded(entry: &Entry) -> El {
    let mut facts = col()
        .w_full()
        .gap(10.)
        .child(fact("Endpoint", exact(&entry.endpoint)))
        .child(fact("Account", literal(&entry.account)))
        .child(fact(
            "Transport",
            match entry.route {
                Route::System => "System network",
                Route::Embedded => "Embedded Tailscale (experimental)",
            },
        ))
        .child(fact("Handshake", entry.handshake.label()))
        .child(fact("Peer", entry.peer()))
        .child(fact("SSH subject", entry.subject().to_string()))
        .child(fact("Operation", entry.operation.to_string()));
    if let Some(job) = entry.job {
        facts = facts.child(fact("Job", job.to_string()));
    }
    facts
}

fn saved(jobs: &Jobs) -> El {
    let ticket = jobs.review.revision();
    let mut list = col().w_full().gap(14.).child(heading("Workflows"))
        .child(note("Load a local command into a new draft. Choose the endpoint, edit the arguments, and review before running."));
    if jobs.desk.saved.is_empty() {
        list = list.child(note("No saved workflows. Build one in New job."));
    }
    for (i, item) in jobs.desk.saved.iter().enumerate() {
        list = list.child(rule()).child(
            row()
                .key(format!("workflow-{i}"))
                .items_center()
                .w_full()
                .gap(8.)
                .child(
                    col()
                        .gap(4.)
                        .w(0.)
                        .grow(1.)
                        .child(label(&item.name, 16., 600., 226).w_full().wrap_anywhere())
                        .child(note(format!(
                            "{} arguments including executable, {} s",
                            item.argv.len(),
                            item.seconds
                        ))),
                )
                .child(button("Use", true, move |s, tx| {
                    s.choose(tx, ticket, |jobs, _, _| {
                        let desk = &mut jobs.desk;
                        desk.draft =
                            Draft::from_template(desk.saved.get(i).context("Workflow changed")?);
                        desk.page = Page::Draft;
                        desk.receipt = None;
                        Ok(())
                    })
                }))
                .child(button("Forget", false, move |s, tx| {
                    s.choose(tx, ticket, |jobs, _, wake| {
                        let item = jobs.desk.saved.get(i).context("Workflow changed")?.clone();
                        jobs.desk.local(wake, move || {
                            let store = Store::local()?;
                            store.forget(&item)?;
                            Ok(Local::Saved(store.workflows()?))
                        })
                    })
                })),
        );
    }
    list
}

fn journal(jobs: &Jobs) -> El {
    let ticket = jobs.review.revision();
    let mut list = col().w_full().gap(13.).child(heading("Journal"))
        .child(note("Newest first. Open reviews the recorded destination without contacting it. Forget removes only this local record."));
    if jobs.desk.journal.is_empty() {
        list = list.child(note("No submissions recorded."));
    }
    for (i, entry) in jobs.desk.journal.iter().enumerate() {
        let status = match entry.outcome {
            Outcome::Unknown => "Unconfirmed. Look up the operation before submitting again.",
            Outcome::Started => "Start acknowledged",
            Outcome::Refused => "Reservation refused",
        };
        let op = entry.operation;
        let mut record = col()
            .key(format!("record-{i}"))
            .gap(8.)
            .w_full()
            .child(rule())
            .child(
                row()
                    .w_full()
                    .gap(8.)
                    .items_center()
                    .child(
                        label(&entry.endpoint, 16., 600., 235)
                            .w(0.)
                            .grow(1.)
                            .shrink()
                            .wrap_anywhere(),
                    )
                    .child(button("Open", true, move |s, tx| {
                        s.choose(tx, ticket, |jobs, args, _| {
                            let entry = jobs.desk.journal.get(i).context("Record changed")?;
                            jobs.desk.offer =
                                Some(Preview::Recover(Box::new(entry.recovery(args)?)));
                            Ok(())
                        })
                    }))
                    .child(button("Forget", false, move |s, tx| {
                        s.choose(tx, ticket, |jobs, _, wake| {
                            jobs.desk.local(wake, move || {
                                let store = Store::local()?;
                                store.remove(op)?;
                                Ok(Local::Journal(store.journal()?))
                            })
                        })
                    })),
            )
            .child(note(match entry.route {
                Route::System => format!("System network   /   {status}"),
                Route::Embedded => format!("Embedded Tailscale (experimental)   /   {status}"),
            }))
            .child(fact("Account", literal(&entry.account)))
            .child(fact("Peer", entry.peer()))
            .child(fact("SSH subject", entry.subject().to_string()))
            .child(fact("Handshake", entry.handshake.label()))
            .child(fact("Operation", op.to_string()));
        if let Some(job) = entry.job {
            record = record.child(fact("Job", job.to_string()));
        }
        list = list.child(record);
    }
    list
}

#[cfg(test)]
mod tests {
    use super::super::pixels::Viewport;
    use super::*;
    use clap::Parser;

    #[test]
    fn a_second_click_cannot_authorize_the_new_review() {
        use rune::{Env, Runtime};
        let mut window = Window::new(Args::parse_from(["shellport"]));
        window.tab = Tab::Jobs;
        window.active = true;
        window.wake = Some(std::sync::Arc::new(|| {}));
        window.review_layout = Some(ReviewLayout {
            id: Tab::Jobs,
            rect: [0., 0., 400., 160.],
            scale: 1.,
        });
        // Force complete overlap so the regression is independent of fonts,
        // window size, and the number of lines in the reviewed command.
        let mut rt = Runtime::new(
            window,
            |s: &Window, _: &mut rune::Cx<Window>| {
                let ticket = s.jobs.review.revision();
                let control = if s.jobs.inspecting() {
                    button("Review job", true, move |s, tx| {
                        s.choose(tx, ticket, |jobs, _, _| {
                            jobs.desk.page = Page::Draft;
                            Ok(())
                        });
                    })
                } else {
                    approval(&s.jobs, "Run once", |jobs, _, _| {
                        jobs.desk.receipt = Some("submitted".into());
                        Ok(())
                    })
                };
                col().w_full().h_full().center().child(control.w(180.))
            },
            (400., 160.),
            Env {
                system_dark: true,
                scale: 1.,
            },
        );
        rt.double_click_interval = 0.8;
        rt.poll = Some(|s, _, tx| s.jobs.arm_review(tx));
        rt.frame(0.);
        let (x, y) = rt.find("Review job").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.04);
        rt.frame(0.);
        assert!(matches!(rt.state.jobs.desk.gate, ApprovalGate::Waiting(..)));
        for _ in 0..6 {
            rt.frame(0.1);
        }
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.);
        assert!(rt.state.jobs.desk.receipt.is_none());
        rt.pointer_down(x, y);
        for _ in 0..4 {
            rt.frame(0.1);
        }
        assert!(matches!(rt.state.jobs.desk.gate, ApprovalGate::Armed(_)));
        rt.pointer_up(x, y);
        rt.frame(0.);
        assert!(rt.state.jobs.desk.receipt.is_none());
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.);
        assert_eq!(rt.state.jobs.desk.receipt.as_deref(), Some("submitted"));
    }

    #[test]
    fn local_failure_retains_edits_and_reports_the_cause() {
        let mut desk = Desk::default();
        desk.draft.endpoint = TextEdit::new("example:1234");
        desk.draft.argv[0] = TextEdit::new("echo");
        let wake: rune::Waker = std::sync::Arc::new(|| {});
        let error = anyhow::anyhow!("journal unavailable").context("No reservation sent");
        desk.complete(&wake, None, Err(error));
        assert_eq!(desk.draft.endpoint.text, "example:1234");
        assert_eq!(desk.draft.argv[0].text, "echo");
        assert!(desk.receipt.is_none() && desk.offer.is_none());
        assert_eq!(
            desk.message.as_deref(),
            Some("No reservation sent: journal unavailable")
        );
    }

    fn window() -> Window {
        let mut state = Window::new(Args::parse_from(["shellport"]));
        state.tab = Tab::Jobs;
        state.active = true;
        state.jobs.desk.page = Page::Draft;
        state
    }

    fn fixture() -> Result<(tempfile::TempDir, Args)> {
        // A disposable public pin and expired public test certificate
        // suffice to enter review. No private key or shell is available.
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("peer.pub"),
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        )?;
        std::fs::write(
            dir.path().join("id_ed25519-cert.pub"),
            include_bytes!("test-cert.pub"),
        )?;
        let args =
            Args::try_parse_from(["shellport", "--config-dir", dir.path().to_str().unwrap()])?;
        Ok((dir, args))
    }

    #[test]
    fn pixels_distinguish_long_arguments_and_credential_paths() -> Result<()> {
        let (dir, _) = fixture()?;
        let prefix = format!("build user {}", "x".repeat(128));
        for width in [555, 960] {
            let paint = |name: &str, value: &str| -> Result<_> {
                let field = |which, default| if name == which { value } else { default };
                let identity = dir.path().join(field("Identity", "id_ed25519"));
                let cert = dir.path().join(field("Certificate", "id_ed25519-cert.pub"));
                std::fs::write(&cert, include_bytes!("test-cert.pub"))?;
                let args = Args::try_parse_from([
                    "shellport",
                    "--config-dir",
                    dir.path().to_str().unwrap(),
                    "-i",
                    identity.to_str().unwrap(),
                    "--certificate",
                    cert.to_str().unwrap(),
                ])?;
                let offer = args.jobs_at(None, "alice@host:51822".into())?.command(
                    "test",
                    &[
                        "printf".into(),
                        field("argv[1]", "literal").into(),
                        "END".into(),
                    ],
                    120,
                )?;
                let mut w = window();
                w.jobs.desk.offer = Some(Preview::Run(Box::new(offer)));
                Ok(Viewport(width, 1280, 1).field(w, "Run once", name))
            };
            for name in ["argv[1]", "Identity", "Certificate"] {
                let a = paint(name, &format!("{prefix}y"))?;
                let b = paint(name, &format!("{prefix}z"))?;
                assert!(a != b, "invisible suffix in {name} at width {width}");
            }
            let prefix = "x".repeat(51);
            let suffix = "y".repeat(24);
            let argv = |arg: &str| paint("argv[1]", arg);
            assert!(argv(&format!("{prefix} {suffix}"))? != argv(&format!("{prefix}  {suffix}"))?);
            assert!(argv(" ")? != argv(r"\x20")?);
        }
        Ok(())
    }

    #[test]
    fn armed_press_does_not_survive_a_hidden_command_review() -> Result<()> {
        let (_dir, args) = fixture()?;
        let offer = args
            .jobs_at(None, "alice@127.0.0.1:65000".into())?
            .command("literal", &["echo".into(), "test".into()], 120)?;
        let mut w = window();
        w.wake = Some(std::sync::Arc::new(|| {}));
        w.jobs.desk.offer = Some(Preview::Run(Box::new(offer)));
        let display = Viewport(960, 1184, 1);
        let mut rt = display.runtime(w);
        display.arm(&mut rt);
        display.held_resize(&mut rt, "Run once", |rt| {
            assert!(rt.find("Run once").is_none());
        });
        assert!(rt.state.jobs.previewing());
        assert!(!rt.state.jobs.desk.busy());
        assert!(rt.find("Run once").is_none());
        display.arm(&mut rt);
        assert!(rt.find("Run once").is_some());
        rt.click("Back");
        assert!(!rt.state.jobs.previewing());
        Ok(())
    }

    #[test]
    fn journal_open_requires_a_separate_inspection_and_retains_the_pin() -> Result<()> {
        let (dir, args) = fixture()?;
        let store = Store::at(dir.path().canonicalize()?.join("local"));
        let command = args
            .jobs_at(None, "alice@127.0.0.1:65000".into())?
            .command("test", &["true".into()], 30)?;
        let op = shellguard_protocol::jobs::OperationId {
            window: [7; 16],
            nonce: [5; 16],
        };
        store.begin(&command.destination(), op)?;
        let entries = store.journal()?;
        // Only the last byte of one recorded identity changes. Rendering
        // current profile data in place of the recorded pin must fail.
        let display = Viewport(640, 900, 1);
        let paint = |entry: &Entry, field| -> Result<_> {
            let mut w = window();
            w.jobs.desk.page = Page::Journal;
            w.jobs.desk.offer = Some(Preview::Recover(Box::new(entry.recovery(&args)?)));
            Ok(display.field(w, "Look up operation", field))
        };
        for (key, field) in [("peer", "Peer"), ("subject", "SSH subject")] {
            let mut record = serde_json::to_value(&entries[0])?;
            let byte = &mut record["pin"][key][31];
            *byte = (byte.as_u64().unwrap() ^ 1).into();
            let changed = serde_json::from_value(record)?;
            assert!(
                paint(&entries[0], field)? != paint(&changed, field)?,
                "{field}"
            );
        }
        let mut w = window();
        w.args = args;
        w.wake = Some(std::sync::Arc::new(|| {}));
        w.jobs.desk.page = Page::Journal;
        w.jobs.desk.journal = entries;
        let mut rt = display.runtime(w);
        rt.click("Open");
        assert!(rt.state.jobs.previewing() && rt.state.jobs.selected.is_none());
        assert!(rt.find("Look up operation").is_none());
        display.arm(&mut rt);
        let Some(Preview::Recover(query)) = &rt.state.jobs.desk.offer else {
            panic!("expected a recovery review")
        };
        assert_eq!(query.entry().peer(), command.peer());
        assert_eq!(query.entry().subject(), command.subject());
        assert!(rt.find("Run once").is_none());
        rt.click("Look up operation");
        assert!(matches!(rt.state.jobs.selected, Some(Selected::Journal(_))));
        assert!(!rt.state.jobs.ready());
        rt.state.jobs.cancel();
        assert!(rt.state.jobs.selected.is_none());
        assert!(rt.state.jobs.reference.text.is_empty());
        assert!(rt.state.jobs.endpoint.text.is_empty());
        Ok(())
    }

    #[test]
    fn pixels_distinguish_command_arguments() -> Result<()> {
        let (_dir, args) = fixture()?;
        let paint = |value: String| -> Result<_> {
            let mut w = window();
            let offer = args.jobs_at(None, "alice@host:51822".into())?.command(
                "test",
                &["printf".into(), value, "END".into()],
                120,
            )?;
            w.jobs.desk.offer = Some(Preview::Run(Box::new(offer)));
            Ok(Viewport(960, 1280, 1).field(w, "Run once", "argv[1]"))
        };
        let prefix = "x".repeat(128);
        assert!(paint(format!("{prefix}y"))? != paint(format!("{prefix}z"))?);
        // printf + NUL, the variable argument + NUL and END + NUL
        // together consume the complete 32 KiB argument budget.
        let prefix = "x".repeat(shellguard_protocol::pipe::MAX_ARGS - 13);
        assert!(paint(format!("{prefix}y"))? != paint(format!("{prefix}z"))?);
        Ok(())
    }

    #[test]
    fn pixels_distinguish_saved_arguments_and_blur_retires_the_preview() {
        let display = Viewport(448, 830, 1);
        let draft = |arg: &str| Workflow {
            name: "build".into(),
            argv: vec!["make".into(), arg.into()],
            seconds: 120,
        };
        let paint = |arg| {
            let mut w = window();
            w.jobs.desk.offer = Some(Preview::Save(draft(arg)));
            display.field(w, "Save locally", "argv[1]")
        };
        assert!(paint("a b") != paint(r"a\x20b"));
        let mut w = window();
        w.wake = Some(std::sync::Arc::new(|| {}));
        w.jobs.desk.draft = Draft::from_template(&draft("build"));
        let mut rt = display.runtime(w);
        rt.hooks.on_focus = Some(crate::on_focus);
        rt.window_focus(true);
        rt.click("Save workflow");
        display.arm(&mut rt);
        assert!(rt.find("Run once").is_none());
        let (x, y) = rt.find("Save locally").unwrap();
        rt.pointer_down(x, y);
        rt.window_focus(false);
        rt.window_focus(true);
        rt.pointer_up(x, y);
        rt.frame(0.);
        assert!(!rt.state.jobs.previewing());
        assert!(!rt.state.jobs.desk.busy());
    }

    #[test]
    fn loading_a_template_does_not_select_a_target() -> Result<()> {
        let item = Workflow {
            name: "build".into(),
            argv: ["/bin/echo", "", "two words", "$HOME", "🦀"]
                .map(String::from)
                .to_vec(),
            seconds: 60,
        };
        let draft = Draft::from_template(&item);
        assert!(draft.endpoint.text.is_empty());
        assert!(draft.template()? == item);
        assert_eq!(literal(&item.argv[1]), "\"\"");
        assert_eq!(literal(&item.argv[2]), "\"two\\x20words\"");
        assert_ne!(literal(" "), literal(r"\x20"));
        assert_eq!(literal(&item.argv[4]), "\"\\u{1f980}\"");
        Ok(())
    }
}

// No app setup, disk preferences, pairing, or network on the snapshot path.
#[cfg(test)]
#[test]
#[ignore = "writes the README image"]
fn capture_workflow_builder() -> Result<()> {
    use clap::Parser;
    let mut state = Window::new(Args::try_parse_from(["shellport"])?);
    state.tab = Tab::Jobs;
    state.active = true;
    state.jobs.desk.page = Page::Draft;
    state.jobs.desk.draft = Draft::from_template(&Workflow {
        name: "test".into(),
        argv: ["cargo", "test", "--locked"].map(String::from).to_vec(),
        seconds: 120,
    });
    state.jobs.desk.draft.endpoint = TextEdit::new("alice@build:51822");
    let (w, h) = (960_u32, 756_u32);
    let display = pixels::Viewport(w, h, 1);
    let pixels = display.paint(&mut display.runtime(state));
    rune::render::write_png(std::path::Path::new("docs/workflow.png"), w, h, &pixels)?;
    Ok(())
}
