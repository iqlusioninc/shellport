# Who can act on a pane?

The trusted window selects a destination and holds the launch configuration.
It lends narrower Rust objects to handlers. Their fields form a static
capability list. There is no global table to look up by tab number, host,
or job ID. This boundary helps cooperating Rust code avoid accidental
authority. It cannot confine native code with access to local keys or
replace ShellGuard authentication.

The [delegation rule](../AGENTS.md#delegation) applies at each boundary.
The worker passes the selected request to the ShellGuard Tokio driver
and checks the driver's candidate against its permit on every signature.
The terminal and output drivers consume the link. The inspection driver
may retain the link for a separately authorized lookup follow-up. A
command worker keeps its link through one submission. The window receives
events and scoped handles. It never gets a live link.

## From a choice to a click

**Authorization extends all the way to the pixels.** Bind the displayed
facts, rendered control path, callback and eventual effect to one object.
Two different actions can produce identical labels. Two different strings
can produce identical glyphs. Either can defeat an otherwise correct
authorization check.

| Choice | What the user can review | What the handler uses |
| --- | --- | --- |
| Connect | Selected IP or complete manual address | The selected peer or the same ASCII buffer |
| Inspect or refresh | Endpoint, role and full reference | A restricted status, inspection or lookup handle |
| Save locally | Name, timeout and literal arguments | The frozen workflow with no endpoint |
| Run once | Command, destination, pairing and credentials | The single-use command review |
| Recover from journal | Original endpoint, account, route, handshake, peer, SSH subject and references | One pinned operation lookup or job inspection |
| Skip a gap | Endpoint, full job ID and both offsets | The current observation's own gap receipt |
| Start a service | Account, peer, service, direction, ports or file and size, credentials and lease | The original offer and selected lease |
| Desktop alerts | Enable, cancel or disable | The current visit and local permission state |

A form can pan while editing. Repeat the effective selection in a wrapping
column before acting. Format the endpoint with the worker's parser, without
resolving a name or enrolling a node. An omitted account still means the
local account. The display string never becomes a new request. Explicit
command-line launches retain their own authority.

In Rune, watch the review pane outside the scrolling content. A pane
move, resize or change of display scale renews the relevant revision.
A pane smaller than 360 by 128 logical points asks for more room before
new approvals. An existing worker keeps its independent lifetime.
On the terminal grid the picker and paste prompt instead use their own
fit checks. Zero cells suspend those decisions without resizing the PTY.

The [pixel tests](../src/ui/pixels.rs) render ordinary windows without
starting their workers. Change one fact, locate the value and action,
and compare the value's painted region. Also change a neighboring field
and require the original region to stay the same. Test held clicks with
real pointer events and check the effect after release. CI exercises
these tests with all features. Shikaku checks the decision given the
facts. These examples check how Shellport presents and supplies them.
Neither establishes legibility for every font, renderer or human reader.

## One input event

The native window tracks activation even while the Jobs tab is visible.
It starts inactive until Rune reports focus. On activation, deactivation,
selection and pane creation it applies [the focus policy](../policy/focus.shk)
to every pane. Jobs has no selected terminal. A tab switch on a blurred
window cannot reactivate input. A split makes two surfaces visible, but
the focus policy still selects at most one terminal. Each pane borrows
its own ResizeHandle. Expanding either one preserves the other worker.

Actions, Find, and selection take keyboard focus away from all terminals.
They revoke pending clipboard tickets and queued typeahead. Search and
copy use a pinned frame with shared rows. The frozen image is discarded
on blur, dismissal, or a tab change. Copying is an explicit disclosure to
the system clipboard. A local menu item can select a tab or change its
layout, but the filter can never supply text for a process to execute.

A worker can revoke the current view immediately. Only the pane can
issue the next view when it consumes the update. Between those events,
selection and Find cannot combine old screen contents with new history.
Dropping the pane revokes the view even if a worker still holds the
mailbox. Revocation prevents a new copy through the window. It cannot
recall text already disclosed to a reader.

The window routes local shortcuts first. On a live pane, Shikaku checks
launch intent, focus, liveness, and the absence of a prompt. The pane then
lends an InputWriter for one key or a DetachHandle for one detach request.
Both consume an exclusive borrow. The window cannot switch focus or replace
the attachment while either borrow remains usable. A key can run arbitrary
shell commands, so granting input deserves the same care as granting shell
access.

A ResizeHandle can change geometry while obscured. ScreenReader borrows
only the displayed frame. Screen data can include secrets. The renderer
receives no queue sender or signing identity. The window remains responsible
for dispatching events and keeping track of which surface has focus.

A clipboard callback can outlive a borrow. Its PasteRequest carries both
the queue entry's identity and a weak reference to the connection's current
focus interval. Repainting preserves that interval. Blur retires it, cancels
outstanding reads, and drops typeahead. A later focus event allocates a new
identity even on the same attachment. Before retaining any text, the
[callback policy](../policy/ticket.shk) requires focus and a match on
both identities. A separate paste decision controls release. Previously
accepted worker input may still drain. Detach still requires a receipt.

## One job

The trusted picker uses Args::jobs_at to bind the destination string,
configuration, and route reservations. It selects a JobStatus for one job,
a JobInspection for owner metadata, or an OperationInspection for a lookup
and its conditional follow-up. The endpoint factory stays with the picker.
A monitor receives only the selected handle. JobInspection::status retains
the selector and endpoint and narrows future requests to Status. It does
not issue a server credential. Each refresh resolves the configured name,
loads the configured identity, and requires fresh server authorization.
A denied summary never causes an owner retry.

The `launch_limits` harness checks the summary permit against the original
job for arbitrary launch facts. The signing and disclosure harnesses also
exercise readers derived from an owner. Compile-fail examples check the
public interfaces and borrow lifetimes. The clipboard proof varies focus
independently of queue identity. See [the policy checks](../policy/README.md) for the
assumptions about event delivery, identity, and the transport.

## One command

An owner can ask the trusted picker to prepare a `CommandReview`. Loading
a saved workflow supplies only a job name, a literal argument vector, and
a time limit. The user chooses the destination for each run. Review binds
the selection, account, transport, handshake, pairing directory, peer key,
credential paths, and full public certificate to the encoded command.
Arguments stay separate, including empty strings. Shellport never expands
them as shell text. A user can still explicitly choose a shell as the
executable. Saved workflows contain plaintext arguments. Keep secrets out.

The review must distinguish the arguments on screen as well as in memory.
Escape spaces as `\x20` so a line break cannot hide them. Wrap long
values within the review column, including the peer key and file paths.
Rune tests compare rendered pixels for distinct arguments and credential
paths. During the first system double-click interval after drawing the
review, **Run once** has no press handler. Its enabled replacement has a
different key, so releasing a held press cannot activate it. Changing
the geometry or scale invalidates an armed press and restarts the delay.
Save and journal approvals use the same transition.
The Rune tests include the last byte of a full 32 KiB argument vector.
The save and run reviews share the argument renderer. Each action
consumes only its own kind of preview.

The chooser invalidates a pending approval on edit, blur, or navigation.
**Run once** consumes the reviewed command. The worker rechecks the peer
pin, account, and certificate before making a connection. The signing
gate checks the proof's certificate before release. The address comes
from the selected route at connection time. Authentication still depends
on the paired public key. ShellGuard decides whether this identity may
submit a command to this listener.

1. Sign a window request and add a fresh client nonce. Write the resulting
   operation ID to the local journal before sending Reserve. Failure here
   leaves the listener's job slot untouched. Preserve the editable draft
   and require a fresh review. Publish the operation ID to the UI only
   after the journal write succeeds.
2. Reserve the reviewed name, argument length, digest, and time limit.
   Inspect the returned job and sign Stage for its current generation.
   Upload the same encoded bytes on the admitted binding. Time spent
   uploading counts against the reservation.
3. Inspect that job again. Only a live Ready response for the same job
   supplies the token for a separate signed Start. A matching acknowledgment
   confirms the decision. Execution and exit can still be unknown.

The window gets a `Submission` handle with the operation ID and a single
result. It never receives the upload ID or ready token. Dropping the handle
cancels pending work locally. It cannot recall a sent request. An ambiguous
receipt leaves the journal entry unresolved. Open it for an explicit lookup
with fresh authentication using the recorded account, port, transport,
handshake, WireGuard public key and SSH subject fingerprint. A confirmed
start selects an inspection of that job instead. Each recovery checks the
local identities before enrollment and checks them again when pinning its
first resolved address. Refresh preserves that address for the handle's
lifetime. Addresses can change between handles. The server still checks
the current certificate. A local journal is a trusted file on the user's
machine. It contains public references and identities, no private keys
or command arguments.

Only a definitive refusal of Reserve marks a record refused.
An error during Stage or Start cannot make an unresolved record evictable.
Shellport never automatically dispatches again.

## Local objects and pending work

The window can reuse a tab number. A layout callback holds a weak reference
to the actual screen mailbox. Exit replaces that mailbox and retires
frozen tools. Old layout and pointer events cannot borrow the next pane.

The [review rule](../policy/review.shk) checks focus, liveness and an
exact revision. The chooser renews the revision when the choice changes.
Rune can dispatch a release to a newly rendered handler. Include the revision
in the control key as well as the handler so a held click cannot accept
a different offer. A gap decision belongs to one exact pair of cursors.
Stop belongs to the running object and survives routine output updates.
The clipboard has its own read ticket. The peer can request bracketed
encoding but has no say in whether a multiline paste needs confirmation.

Refresh borrows the selected job or operation handle. An attenuated
status handle shares the same [destination pin](../policy/destination.shk).
Editing begins a new selection. The first login attempt that passes local
checks pins the resolved address, paired key, account and SSH subject.
Subsequent attempts reject changes even when the host text is identical.
An operation handle pins its first authenticated [mapping](../policy/resolution.shk)
before the follow-up inspection. Even if that inspection is lost, another
`Known` cannot redirect its owner signature to a different job.
A rejected attempt never falls back to a stronger role.

## One output observer

The experimental jobs protocol has distinct status, observation, and
owner requests. A standalone `--observe` window holds one JobObserver
and offers no terminal, arbitrary target field, or owner inspector. A
paired launch moves the observer identity and job out of the launch
arguments before creating the independent terminal. The trusted window
can operate both views. Their workers receive different permits.
This is a client-side boundary within one process.

The jobs listener can compare its own owner and observer pins. It has no
evidence of the terminal key accepted by another listener. For paired
launches the observer worker compares the public subjects of the two
configured certificates before contacting the jobs listener. It has no
need for the terminal private key. A repeated path, a symlink or a copy
of the same key cannot provide an independent subject.

Embedded resolution may register a device and consume a one-use auth key.
Reject conflicting roles and changes to known local pins before enrollment.
This preliminary check never installs a destination. After resolution,
check the full destination, including the address and the original role
comparison, even if another login won the race to set the pin.

Observer reconnects use the same destination rule, including after a gap.
The two workers also share one terminal subject pin. Whichever worker
reads the terminal certificate first establishes that subject. Later
path replacement cannot make one key count as two. Before releasing a
login proof Shellport checks that its V0.1 certificate bytes equal the
certificate used for local checks. This guards proof release, after
local signing. Renewal under the same SSH key remains possible on a
new login. Roaming and transport rekey keep the current attachment.

Observation admits only the designated observer slot. Its mailbox holds
one recent pair of plain text tails with independent byte counts. Neither
the UI nor the log can choose replacement cursors. At a gap the ShellGuard
driver freezes both streams and returns the two committed offsets.
Shellport checks those against its own byte counts. The worker takes
the later of each consumed offset and the server's earliest available byte.
A gap button belongs to the exact snapshot that offered those offsets.
Choosing it starts a fresh signed observation of the same job with empty
tails. Closing the view locally cannot certify receipt of a Leave message.
While running, a hidden observer still follows the live streams.

Stop clears the displayed tails. Expiry or revocation ends delivery and
can leave already received text visible. No revocation can retract text
that has already reached a reader or the clipboard. Treat the local
screen, including any screenshots, as sensitive.

## One network service

The service-only window supplies the same no-login fact to the request
policy as a list-only launch. Extracting the service leaves that fact
intact. In a split the shell uses its own launch options and normal login
policy. Neither view can derive service permission from a Jobs reference,
terminal prompt, peer label, or active session.

The local command line selects the service. All clones of the launch
share one extraction of the [powerbox](../DESIGN.md#the-powerbox).
Its `Summary` is ordinary display data. The chooser can drop the offer
or consume it for a `Plan` with the same or a shorter local lifetime.
The only consumer of that plan starts one worker. The resulting `Running`
handle can poll and stop the worker. The window requires an active, focused Network
pane and retires button callbacks on focus, lease, or modal changes. Selecting
an inactive pane only moves focus. The reservation table keeps a second
worker off an occupied UDP endpoint until the previous child exits.

The GUI invokes its installed sibling directly with separate arguments
and a cleared environment. The worker alone opens the service credentials
and calls `Service::connect`. ShellGuard binds the operation to its own
authenticated exchange and enforces certificate and listener policy. The
GUI never chooses private TCP packets or sends remote shell commands to
implement this operation. The service has no input stream from a pane.

The adapter selects local files after service authorization. It pins a
directory and a single leaf for `cap-async`. A blocking disk task can
write private staging bytes. The adapter retains the final publication
decision and checks the stream and grant again before committing. The
path was a local choice and never travels in the service request.

The [lease](../policy/lease.shk) begins when the user approves the plan.
Check monotonic and wall elapsed time before launching and again before
writing the start byte. A timer withdraws the pipe at the remaining
monotonic deadline. Stop uses the same revocation path. The worker also
enforces its own limits. These checks assume a trusted installation and
stable service configuration, credentials and local files until opened.
The approval selects paths. It does not hold those files open.

One byte on the private pipe starts the child. Closing the pipe requests
shutdown through the adapter's signal handler. The child imposes a short
shutdown limit if local I/O stalls. An abrupt exit can leave a staging
file. A zero exit from a file operation means the adapter completed its
publication protocol. Once started, any other result is uncertain. The
only diagnostic used for display is the bound local loopback port.

These boundaries assume a trusted local installation, stable pairing and
credential files, and a source controlled by the sender throughout a copy.
Separate paths do not establish distinct cryptographic identities. The
worker runs under the operator's UID. It provides a separate lifetime and
signal context, without OS isolation from other code under that UID. The
loopback listener can be used by other local processes. Review the two
host roles before exposing any backend, especially a reverse forward.

## Activity and workflow history

Activity reads a terminal's last reported state and the snapshot obtained
through Jobs. Opening a row selects the corresponding local tab. The
restricted status window has no Activity tab. A terminal's request for
permission is a display hint. Selecting it sends no answer. An output
interruption contributes its delivery state, never its log contents.
A local dismissal belongs to the current occurrence. The worker gives
a fresh identity to a repeated PTY hint after a clear, even when the
intermediate screen is coalesced before the next paint.

A terminal slot can hold a different connection on the next visit.
Leaving Activity, losing window focus or changing filters clears the
selection and invalidates pending row callbacks. Each callback checks
the current visit, active view and visible destination before navigation.
Keep peer names distinct from local navigation labels and numeric shortcuts.

The [demo](../README.md#activity) uses local runs with separate stdout
and stderr tails per step. No step in the demo executes a command.
A future workflow runner would bind an authenticated owner inspection
to a job, run, step and attempt before calling `Completion::from_owner`.
Only exit zero with both output lengths final and no collection failure
can advance the history. The user may still have unread bytes. Failure
halts the run. An ambiguous dispatch needs reconciliation before retry.
Closing the view should leave the runner alone.

The existing status summary cannot establish success or identify the
current step. Today's output observer follows a command, with no
workflow identity. A future progress reader should expose the approved
step labels, ordinal, total, and outcome. Give log access separately,
scoped to a run, step, attempt, and stream. Neither read operation
implies retry or cancellation.

If independent automation clients arrive, give each a private table of
these objects. The dispatcher chooses the table from the authenticated
connection. A slot and generation select an entry only inside that table.
Revocation retires the entry, and exhausted generations retire the slot.
No such broker or workflow service runs in this version.
