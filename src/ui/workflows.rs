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

#[derive(Default)]
pub(super) struct Desk {
    page: Page,
    draft: Draft,
    saved: Vec<Workflow>,
    journal: Vec<Entry>,
    offer: Option<Box<CommandReview>>,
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
        let offer = self.offer.take().context("Review the command again")?;
        let endpoint = offer.host().to_owned();
        let route = Route::selected(offer.embedded_tailscale());
        let store = Store::local()?;
        self.submission = Some(offer.submit(wake, move |op| store.begin(&endpoint, route, op))?);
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
        // A lost acknowledgment is not permission to submit a second job.
        // Keep the unknown record until the user chooses to forget it.
        self.draft = Draft::default();
        self.receipt = Some(match (operation, result) {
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
            (Some(op), Err(error)) => format!(
                "No start confirmation. {error}. Check operation {op} before submitting again."
            ),
            (None, Err(error)) => format!("No confirmation. {error}"),
            (None, Ok(job)) => format!("Start acknowledged for job {job}. Operation unavailable."),
        });
        true
    }
}

impl Jobs {
    pub(crate) fn inspecting(&self) -> bool {
        self.desk.page == Page::Inspect
    }

    pub(crate) fn dismiss_preview(&mut self) {
        self.review.renew();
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
                    desk.offer = Some(offer)
                }
                Ok(Local::Prepared(..)) => {
                    desk.message = Some("Focus changed. Review the job again.".into())
                }
                Ok(Local::Recorded) => (),
                Err(error) => desk.message = Some(error.to_string()),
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
        self.jobs.desk.message = None;
        if let Err(error) = action(&mut self.jobs, &self.args, wake) {
            self.jobs.desk.message = Some(error.to_string());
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
        Page::Draft if let Some(offer) = &desk.offer => panel.child(review(jobs, offer)),
        Page::Draft if let Some(receipt) = &desk.receipt => panel
            .child(heading("Submission"))
            .child(code(receipt).w_full().wrap())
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
                        jobs.desk.local(wake, move || {
                            let store = Store::local()?;
                            store.save(&item)?;
                            Ok(Local::Saved(store.workflows()?))
                        })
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

// Make boundaries, whitespace, non-ASCII scalars, and empty arguments
// unambiguous even in fonts that render two different strings alike.
fn literal(value: &str) -> String {
    format!("\"{}\"", value.escape_default())
}

fn fact(name: &str, value: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(8.)
        .child(label(name, 13., 450., 169).w(104.))
        .child(code(value).w(0.).grow(1.).wrap())
}

fn review(jobs: &Jobs, offer: &CommandReview) -> El {
    let ticket = jobs.review.revision();
    let mut panel = col().w_full().gap(11.)
        .child(heading("Review job"))
        .child(note(
            "Run once authorizes reservation, upload, and one start. The journal stores the destination and public references.",
        ))
        .child(rule())
        .child(fact("Endpoint", offer.host()))
        .child(fact("Account", literal(offer.user())))
        .child(fact("Transport", if offer.embedded_tailscale() {
            "Embedded Tailscale"
        } else {
            "System network"
        }))
        .child(fact("Handshake", offer.handshake()))
        .child(fact("Peer", offer.peer()))
        .child(fact("Pairing", literal(offer.config_dir())))
        .child(fact("Identity", literal(offer.identity())))
        .child(fact("Certificate", literal(offer.certificate())))
        .child(rule())
        .child(fact("Job", offer.name()))
        .child(fact("Timeout", format!("{} s", offer.seconds())))
        .child(note("Exact arguments in Rust string notation"));
    for (i, arg) in offer.argv().iter().enumerate() {
        panel = panel.child(fact(&format!("argv[{i}]"), literal(arg)).key(format!("literal-{i}")));
    }
    panel.child(rule()).child(
        row()
            .gap(8.)
            .child(button("Back", false, move |s, tx| {
                s.choose(tx, ticket, |jobs, _, _| {
                    jobs.desk.offer = None;
                    Ok(())
                });
            }))
            .child(button("Run once", true, move |s, tx| {
                s.choose(tx, ticket, |jobs, _, wake| jobs.desk.run(wake));
            })),
    )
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
                        .child(label(&item.name, 16., 600., 226))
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
        .child(note("Newest first. These are local receipts. Open fills in the inspector without contacting the host. Forget removes only this local record."));
    if jobs.desk.journal.is_empty() {
        list = list.child(note("No submissions recorded."));
    }
    for (i, entry) in jobs.desk.journal.iter().enumerate() {
        let status = match entry.outcome {
            Outcome::Unknown => "Unconfirmed. Look up the operation before submitting again.",
            Outcome::Started => "Start acknowledged",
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
                    .child(label(&entry.endpoint, 16., 600., 235).w(0.).grow(1.).wrap())
                    .child(button("Open", true, move |s, tx| {
                        s.choose(tx, ticket, |jobs, args, _| {
                            let entry = jobs.desk.journal.get(i).context("Record changed")?;
                            let route = Route::selected(args.embedded_tailscale());
                            jobs.endpoint = TextEdit::new(entry.destination(route)?);
                            jobs.reference = TextEdit::new(
                                entry
                                    .job
                                    .map_or_else(|| op.to_string(), |job| job.to_string()),
                            );
                            jobs.desk.page = Page::Inspect;
                            jobs.edit();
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
                Route::Embedded => format!("Embedded Tailscale   /   {status}"),
            }))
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
    use super::*;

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
        assert_eq!(literal(&item.argv[2]), "\"two words\"");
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
    use rune::{
        Env, Runtime,
        render::cpu_boot::{CpuPainter, Scene, Target},
    };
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
    let mut rt = Runtime::new(
        state,
        crate::view,
        (w as f32, h as f32),
        Env {
            system_dark: true,
            scale: 1.,
        },
    );
    rt.frame(0.);
    rt.settle_all();
    rt.frame(0.);
    let mut painter = CpuPainter::new(1);
    let mut pixels = vec![0; usize::try_from(w * h * 4)?];
    painter.fill_masks(&mut rt.text.atlas);
    let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (w, h), [0.; 4])
        .srgb_blend(true)
        .spatial_nodes(rt.spatial_nodes());
    painter
        .paint(&scene, &mut Target::new(&mut pixels, w, h))
        .unwrap();
    rune::render::write_png(std::path::Path::new("docs/workflow.png"), w, h, &pixels)?;
    Ok(())
}
