# Shellport design

A shell should be easy to reach and hard to act on by accident. Open a
window, choose a machine, and type. Everything else should be quiet until
the user has a reason to bring it into view.

The test for a new control is whether the user can predict **which object
will change, who can act on it, and when that authority ends**. Use the
same questions when designing the Rust interface behind the control.

**Authorization extends all the way to the pixels.** A user comparing
two plausible requests should be able to see the difference before
approving either one. For example, two files can have names that draw
the same glyphs, and two operations can differ only in their last digit.
Show ambiguous text in an escaped form and allow long fields to wrap.
A tab title can abbreviate a host. The decision needs the full selector.

Keep the distinction between a choice and a secret. The multiline paste
warning describes the pending read with byte and Return counts. Putting
the clipboard text on screen could expose a password. Only the original
read ticket identifies the data.

## The workspace

Give the terminal the whole window by default. Use white text on black
and a solid green block cursor for unstyled text. Respect the application's
colors and cursor visibility. Reserve color in the surrounding UI for
information worth interrupting someone for. Pair each indicator with text.

Keep the tab rail narrow. The selected tab has rounded shoulders and a
black surface continuous with the pane. Inactive tabs are dark gray. Leave
room for native window controls on both edges. A plus opens a fresh picker.
Prefer a short Tailscale name, expanding ambiguous labels to distinguish
the destinations. Only local state supplies chrome and window titles.

A split puts two existing views on screen. Expanding one leaves the other
connected. Resizing sends geometry to each visible terminal. At most one
terminal receives keys, and only in an active window. Switching views,
opening a tool, or losing focus retires pending paste decisions. A delayed
clipboard read cannot send input to a different attachment. Bracketed
paste affects encoding. Only the local user may approve line breaks.

**Authority follows object identity. Resolve names at admission, retain
authority on the selected object, and make destruction revoke outstanding
access. Reusing a name must never resurrect authority.**

A layout callback borrows one surface weakly. A chooser owns one
`Review` and gives callbacks its current revision. Focus changes and
edits retire the revision. Moving or resizing the chooser also retires
a held press, including a trip back to its original shape. A granted
handle has a separate lifetime.
For example, switching panes cancels an uncommitted click while an
approved transfer can continue until completion, Stop or its deadline.
Closing a pane cannot retract bytes already delivered to a peer.

**Actions** filters a finite set of local choices. **Activity** helps the
user return to a pane that needs attention. A PTY can report a question
or draw something that looks like a dialog. Jump moves focus. Dismiss
clears that occurrence. Neither sends an answer. Keep decisions that
delegate authority in controls owned by the local window.

## The powerbox

**Shellport mediates delegation. ShellGuard enforces the resulting authority.**

Shellport can restrict which operation a component may request. ShellGuard
decides whether the authenticated caller may perform it. For a download,
both ends agree on the account, service name, direction, and byte count.
Each host separately controls the path and the local lease. Never promise
that shortening a local lease rewrites policy on the other host.

Suppose a build monitor needs to show the state of one job. It asks for
a status reader. The window shows the jobs the user can choose from.
The user picks one. The monitor gets a handle that can refresh that job's
summary. It never sees the other candidates or gets to name another job
on the next refresh.

This is the [powerbox pattern](https://docs.sandstorm.io/en/latest/developing/powerbox/).
A trusted chooser holds the broader authority. Choosing an object and a
specific use delegates just that use to the requester. A checkbox saying
"Allow networking" would leave the most important choices to the requester.

The build monitor is a design example. **Network** is the first working
version. It has one candidate, supplied by the local operator at launch.
The window can narrow the lifetime before spending the offer. There is no
ambient service list, automatic prompt from a peer, or persistent approval.
Keep the architectural term in the design and use ordinary verbs in the UI.

### Identity and lifetime

At every handoff, ask two questions. **Is this still the object the user
chose? Does the user's decision still authorize this action?** A job
review illustrates why we need both checks.

Suppose the user presses **Run once** and resizes the window until the
review disappears. Restoring the window can put exactly the same pixels
under the pointer. The command is unchanged, but the gesture ended when
the review disappeared. Releasing the button must do nothing. Require a
fresh press after the review becomes available again.

Now suppose the user approved the command and the reply was lost. The
next process opens the receipt and the user chooses to look up the
operation. A different server can authenticate at the same address,
and a different SSH key can name the same account. Before disclosing
the operation ID, check the server's WireGuard public key and the SSH
subject key's fingerprint against the receipt. On a mismatch, stop
locally. The other server cannot tell us whether the original job ran.

**A receipt can outlive the approval that produced it.** Preserve enough
identity to ask about the original operation or job. Opening the receipt
must never restore permission to run the command.

### One forward

Consider a local preview of a web service on the peer. The review names
the service, account, UDP endpoint, pairing, signing identity, certificate,
handshake, listener, and target. The listening host matters because its
other processes can also use the forward.

![The operator has shortened the local lease from 90 seconds to 30. The offer still awaits a decision.](docs/network.png)

1. **Choose the scope.** The selected lease starts at the local limit.
   Above 30 seconds the user can shorten it to 30 seconds. Smaller limits
   stay intact. Choosing a duration contacts nobody. Decline discards the
   offer. In a split, the first click in the inactive pane only focuses it.
2. **Listen here.** A fresh click in the focused pane consumes the
   offer for one launch plan. A change of focus, modal state, or lease
   invalidates an earlier press. A retained callback carries a revision
   and a choice. It cannot supply a new endpoint, path, or credential.
3. **Use the service.** Once the local listener reports its port, the
   address replaces the automatic port placeholder. One lease can cover
   multiple TCP connections. For **Listen on peer**, check the assigned
   port on that host. A running worker alone cannot confirm a remote bind.
4. **Stop.** The window closes the worker's control pipe. Stopping and
   stopped are distinct. Each host enforces its own lease and certificate
   validity. Closing the window also releases the local handle. Switching
   tabs leaves the service running.

![The same service has a bound local port, a 30-second lease, and a Stop control.](docs/network-listening.png)

The following distinction matters when handing authority to a component.

| Object | Who holds it | What possession permits |
| --- | --- | --- |
| `Powerbox` | Trusted Network chooser | Grant one fixed service with a bounded local lease, or drop it |
| `Plan` | Local launch code | Start that service once, consuming the plan |
| `Running` | Service controller | Poll or stop just that worker |
| `Summary`, port number, path, job ID, or receipt | Display code | No authority to launch or retarget a service |

The first three are capabilities inside Shellport's Rust interfaces. A
cloned launch shares the same extraction. Editing a display copy cannot
change the offer. Failure consumes the plan too. The local chooser is
trusted code. A native component running under the same user could open
its own sockets or credentials. The worker has a separate lifetime and
runs under that user. It provides no sandbox against such a component.

### One file

**Send file** names a local source. **Save file** names a new destination.
Show the whole local path, exact byte count, and peer before the decision.
The other host chooses its own path. Each transfer consumes one plan.
Show **Published** only after the adapter reports success. A stop or lost
reply can race publication. Preserve **Outcome unknown** and let the user
check the destination. Never retry automatically or open a received file.

![A 42-byte download has a publication receipt while the terminal on the left continues scrolling.](docs/network-download.png)

A launch plan binds a path. After authorization, the worker opens the
parent directory with `cap-std` and passes that handle and one leaf name to
`cap-async`. A receiver stages the bytes privately. Only the adapter can
commit the publication, once, without replacing a file.

The interval between review and open still matters. A future native
chooser should delegate an already opened source or a publisher for one
new file. That would pin the choice at review time. Stopping future
access cannot recall bytes already delivered.

### Extending the chooser

Prefer a separate typed handle for each use. Keep the inventory in the
window. Bind an asynchronous answer to the original request and recipient.
If either has gone away, drop the answer. Declining must not disclose
which other candidates were available.

| Request | Give the consumer | Keep separate |
| --- | --- | --- |
| Follow a build | `JobStatus` for one job | Owner inspection, output, retry, and cancellation |
| Read logs | `JobObserver` for one job with independent stream positions | Shell input and the owner's collection cursors |
| Copy a selection | The selected text after a local copy action | Live screen access and paste |
| Preview a service | A single fixed launch or an already connected stream | The signer, peer inventory, and arbitrary dialing |

Jobs and Output already have narrow handles. A general resource chooser
for independent clients is future work. For a long-lived reader, interpose
a revocable forwarder. Check it again on delivery, including queued replies.
Revocation stops later disclosures. The reader may retain earlier answers.
Keep a failed status request restricted even if an owner key is available.

## From a draft to one start

The workflow builder requests one command. Its reusable input contains a
name, a time budget, and literal arguments. The user chooses a destination
separately. Saving a template has its own local review. It contains
only the workflow that will be written in plaintext. Running a command
requires a separate, single-use review of the local pairing. Show
the account, public peer key, credential paths, transport, and complete
argument vector before offering **Run once**. A second click at the same
point must never turn a request to review into a request to run. Wait
one system double-click interval after drawing the review, then install
the action under a fresh control key. Repeat that delay after a change
to the review pane's geometry or scale. Apply the same rule to saving
locally and inspecting a journal entry. Blur invalidates both the visible
choice and a pending read of the pairing.

Only the submission worker receives the consumed review. It checks the
pairing again, obtains the submission window, and records its operation
ID before sending Reserve. The same link carries staging and a separate
signed Start. No terminal keystrokes implement this operation. A timeout
or dropped reply leaves a lookup reference. Never infer permission to
retry from an empty result. An acknowledged start says nothing about
process exit or output collection.

Opening a journal entry creates a read-only review of one lookup or
inspection. Record the effective port, account, transport, handshake,
WireGuard public key and SSH subject fingerprint at submission. Require
the original identities even on the first lookup after restart. A new
certificate for the same subject still needs fresh server authorization.
Reject conflicting launch options. Do not reinterpret a tailnet name on
a system route, or enroll to look up a system address. Leaving this
review must never turn it into an editable, unpinned retry.

The status and output views never receive a command review or
a start token. An OS notification gets one bit of information, that the
user may want to return. Keep the reason, identity, and output inside
the application.

## Use the network

Tailscale provides candidate addresses. A name, an online indicator, and
tailnet membership confer no ShellGuard authority. Support explicit
addresses and localhost. Never probe a list of devices to populate a menu.

Embedded mode is an experimental, process-wide route choice. Each connection
owns a short-lived userspace node. Resolve the destination through that
node, reserve the listener, and constrain its traffic with ShellGuard's
local firewall. Retire the service before releasing the listener. Neither
a missing key nor a failed lookup changes the route. The default picker
continues to use the installed client without enrolling a second node.

Use TCP inside the WireGuard tunnel for independent connections. Please
do not reinvent SSH channels. Let TCP handle stream ordering, flow control,
and half-close. Keep service authorization separate from shell attachment.
The current adapter uses a dedicated pairing and listener for one service.
It does not share a live terminal's transport. Both operators select the
operation. ShellGuard checks the signed request and server policy.

A dynamic proxy would let its consumer choose subsequent destinations.
That is much broader authority than a fixed forward. Before adding one,
specify who selects the allowed destinations, where each connection is
checked, and how to retire existing connections. The fixed forward is the
useful first case.

## Keep a live terminal responsive

A ShellGuard delta edits serialized repaint bytes. A splice can split a
UTF-8 sequence, move the cursor, or change the style of every later cell.
Reconstruct and validate the complete screen before deciding what to draw.
Keep the protocol baseline even when the window skips an intermediate image.

Give each attachment its own worker and one pending complete image. Wake
the window when that slot goes from empty to full. Let a hidden pane keep
up with the wire. On return, decode the latest image at its negotiated
geometry. Ordered keys, resize, and detach use a separate bounded queue.
Surface overload. Never move pending input to a new attachment.

Reuse equal Rune grid rows, including rows that moved during a scroll.
Confirm equality after a hash match. Keep the caret and selection separate
so cursor motion alone needs no new text shaping. Respect wide cells and
combining marks. Measure latency, idle wakeups, and actual Metal work on
the target Mac before claiming GPU savings.

### Reading earlier output

The operator running `sgd` chooses how much primary-screen history to
retain. The user can narrow the visible suffix for each attachment.
Only an authorized terminal driver can read [numbered rows](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md#scrollback).
Job observers and status readers have their own interfaces.

Keep one live grid and one local reading position per pane. The worker
subscribes to bounds. Scrolling requests the missing rows at that position.
Let gestures replace pending demand without ever entering the input queue.
Hold the last complete view across a gap. An absolute row number stays
put as output arrives, until the row expires. Honor soft wraps, wide
characters, and combining marks. History carries no colors or terminal
instructions. Keep the live parser in charge of input modes.

Selection freezes one visible grid. Find asks for the history preceding
the frozen screen and searches that prefix when complete. A snapshot
holds a weak reference to the original mailbox. Check that reference,
the local generation, and the retention floor again at Copy. On a clear
or rekey, retire old matches and keep Find modal until dismissed. The
remaining search text must never become shell input. Copies already on
the system clipboard are outside the attachment's lifetime.

Screen and history messages advance independently. A moving terminal can
briefly disagree at their boundary. Never fill a gap by comparing repaints.
A future local PTY backend will need to own its own history, terminal
replies, and child lifetime.

## Say what is known

Job status is a snapshot. Output follows stdout and stderr independently.
Mark missing bytes and require a choice before skipping a retention gap.
End of output alone cannot establish success. Keep step history in the
demo until a real workflow protocol identifies runs, steps, and attempts.
Likewise, only a detach receipt confirms detach.

See [the authority boundaries](docs/authority.md), [the local policy
checks](policy/README.md), and [the live examples](README.md#network-services).
The screenshots use disposable Linux loopback fixtures and Rune's CPU
renderer. The forward and the download are separate runs.
