# Who can act on a pane?

The trusted window selects a destination and holds the launch configuration.
It lends narrower Rust objects to handlers. Their fields form a static
capability list. There is no global table to look up by tab number, host,
or job ID. This boundary helps cooperating Rust code avoid accidental
authority. It cannot confine native code with access to local keys or
replace ShellGuard authentication.

## One input event

The native window tracks activation even while the Jobs tab is visible.
It starts inactive until Rune reports focus. On activation, deactivation,
selection and pane creation it applies [the focus policy](../policy/focus.shk)
to every pane. Jobs has no selected terminal. A tab switch on a blurred
window cannot reactivate input.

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

## Activity and workflow history

Activity reads a terminal's last reported state and the snapshot obtained
through Jobs. Opening a row selects the corresponding local tab. The
restricted status window has no Activity tab. A terminal's request for
permission is a display hint. Selecting it sends no answer.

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
current step. A future progress reader should expose the approved step
labels, ordinal, total, and outcome. Give log access separately, scoped
to a run, step, attempt, and stream. Live tail and historical reads should
use independent offsets, report retention gaps, and leave the owner's
collection cursor alone. Neither operation implies retry or cancellation.

If independent automation clients arrive, give each a private table of
these objects. The dispatcher chooses the table from the authenticated
connection. A slot and generation select an entry only inside that table.
Revocation retires the entry, and exhausted generations retire the slot.
No such broker or workflow service runs in this version.
