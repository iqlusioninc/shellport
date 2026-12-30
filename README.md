# Shellport

Shellport is a native terminal for [ShellGuard](https://github.com/iqlusioninc/shellguard)
built with [Rune](https://github.com/anomalyco/rune). Choose a Tailscale peer
or connect directly to a host. Start a shell, detach, and pick it up again
later from the same device. Read synchronized history, run a reviewed
command on a Jobs listener, and keep its public reference for recovery.

See [DESIGN.md](DESIGN.md) for the workspace, rendering, and authority model.

## Working with two panes

Use **Actions** or Cmd-K (Ctrl-Shift-K on Linux) to find a tab by
destination or choose a layout. Type part of a name, move with Up and
Down, and press Enter. Esc closes the menu. The query only filters local
choices. It cannot run a command or dial a typed address.

From a terminal, split with another open terminal, Activity, or a fresh
picker. A launch can also include Output or [Network](#network-services).
Drag the divider to resize both panes or double-click it to center the split. Click a pane
to focus it. **Expand** shows just that pane and leaves its neighbor
connected. Switching to a third tab hides the pair until you select either
member again. The window remembers one pair at a time.

| Action | macOS | Linux |
| --- | --- | --- |
| Actions and tabs | Cmd-K | Ctrl-Shift-K |
| Split right with a new picker | Cmd-D | Ctrl-Shift-D |
| Split below with a new picker | Cmd-Shift-D | Actions, Split below |
| Focus the other pane | Cmd-] | Ctrl-Shift-] |
| Needs attention | Cmd-Shift-A | Actions, Needs attention |
| Output when available | Cmd-Shift-O | Ctrl-Shift-O |
| Find in terminal and scrollback | Cmd-F | Ctrl-Shift-F |
| Page through history | Shift-Page Up / Down | Shift-Page Up / Down |
| Oldest row / live output | Shift-Home / End | Shift-Home / End |
| Copy selection | Cmd-C | Ctrl-Shift-C |
| Zoom terminal text | Cmd and + or - | Ctrl-Shift and + or - |

**Reset zoom** in Actions restores 15 pt. Drag across cells to select
text, double-click a token, or triple-click a row. Selection freezes the
visible grid. Find freezes the live screen and requests its retained
history. Find starts at the newest match and keeps your selected match
as older rows load. It folds ASCII case and follows soft wraps.
Enter and Shift-Enter move between
matches. **Copy** puts plain text on the clipboard. Esc and **Done**
leave review without copying. Losing window focus ends review.

## Scrollback

Start the ordinary ShellGuard listener with `sgd --scrollback-lines 4096`
to retain up to 4,096 physical rows per shell. The server default is zero.
A client cannot turn retention on remotely. An older server or one with
retention disabled still gives you the live screen.

Shellport accepts up to 4,096 rows per pane by default. To request fewer,
use `shellport --scrollback-lines 1000 HOST`, or save the following in
`~/.config/shellport/config.toml` on macOS or Linux. If you set
`XDG_CONFIG_HOME`, use that directory in place of `~/.config`.

```toml
scrollback_lines = 1000
```

The command line takes precedence. Zero disables history requests.
Lowering your limit leaves the server's buffer intact for a later resume.
The preferences file contains settings only. Shellport keeps the rows in
memory for this attachment.

Scroll with the wheel or trackpad over either terminal in a split. This
leaves keyboard focus where it was. The tab shows **Loading** while it
waits for a page and the distance above live output when space permits.
New output leaves your reading position anchored until the server evicts
that row. Esc or Shift-End returns to live output. Typing or pasting
also returns to live output and uses the current terminal modes.

History is plain text. The live grid keeps its colors. Alternate screens
have no history. A reset, history clear, resize, or rekey discards the
old view. If this happens during Find, dismiss the notice and reopen Find.
After reattachment you can request whatever the server still retains.

## Activity

Press **Cmd-0** on macOS or **Ctrl-0** on Linux to see which shells need
you. Choose **Needs attention** to narrow the list to questions, permission
requests, errors, and other interruptions. Select a live row to return to
that terminal, the Jobs inspector, or the Output pane.

An amber marker identifies a tab with a pending interruption. In **Needs
attention**, choose **Jump** or press Enter to focus the source. **Dismiss**
or Delete clears that occurrence locally. It sends no answer. A question
that clears and reappears can light the tab again even if the window drew
no frame in between.

![Shellport Activity demo. RustCrypto CI is running Clippy at step 4 of 13, WaveGraph firmware failed at Link at step 7 of 9, and the Debian image succeeded at step 12 of 12. Two terminals need input.](docs/activity.png)

To explore the six examples above without connecting to a server, run

```sh
cargo run --locked -- --activity-demo
```

Each segment represents one step. The counter shares the status dot's
color, and the text gives the step number, name, and outcome. Select
**WaveGraph firmware** to see why the build stopped at **07 / 09**.
Choose **Compile** to read its earlier output. **Package** and **Verify**
were skipped.

![WaveGraph firmware demo opened at Link. Exit 1 and stderr show the firmware exceeded the flash region by 4096 bytes. Six steps succeeded and two were skipped.](docs/activity-step.png)

Use Left and Right to switch filters, Up and Down to select a row, and
Enter to open it. Select a row again after leaving Activity, changing
filters, or switching away from the window. Inside a workflow, Up and
Down move through the steps. Esc returns to the list.

The demo uses local samples for the entire Activity tab. Launch normally
for live terminal hints and the most recent explicit Jobs inspection.
Shells can report their own status, including questions and progress.
Treat a **PTY hint** as a claim by the remote program. Opening its row
focuses the terminal without answering it. The Jobs row shows the receipt time
and stays a snapshot until you refresh it in Jobs. Workflow history is
in memory for this demo. The real [workflow builder](#run-a-job) submits
one command at a time. The step diagrams remain examples.

### Desktop alerts

Choose **Enable desktop alerts** in Activity to request OS permission.
Alerts start off. While the window is in the background, a new incident
or submission result can produce one silent "New activity to review."
Returning to the app clears it and rearms the next alert. No host, job
name, command, or terminal content goes to the notification service.
Choose **Turn off alerts** to stop delivery immediately. If saving that
preference fails, try again before quitting. A successful submission still needs
an inspection to learn how the command ended.

Linux needs a desktop notification service. On macOS, use a signed app
bundle with identifier `io.iqlusion.Shellport`. A loose binary launched
with Cargo can still show Activity when system delivery is unavailable.

For a local macOS test, run these commands from the repository root
after fetching ShellGuard. They build an ad hoc signed test bundle.

```sh
cargo build --locked --features tailscale
mkdir -p target/Shellport.app/Contents/MacOS
cp macos/Info.plist target/Shellport.app/Contents/
cp target/debug/shellport target/Shellport.app/Contents/MacOS/
codesign --force --sign - target/Shellport.app
open target/Shellport.app
```

Use `open target/Shellport.app --args --embedded-tailscale` to launch
the bundle in embedded mode. Quit any running copy first. To include
Network, build with `--features tailscale,network` and copy the sibling
`shellport-network` executable into `Contents/MacOS` before signing.

## Terminals and jobs

![A real ShellGuard session showing the numbered lines from the localhost demo](docs/loopback.png)

Each **Terminal** tab holds one remote shell. It starts with a 120 x 36 grid,
white text on black, and a green block cursor. **Jobs** inspects one
known job without attaching to it. Click the tabs or use Cmd-1 and Cmd-2
on macOS (Ctrl-1 and Ctrl-2 on Linux). The black tab is selected. Terminal input also requires window focus.
The inactive tabs are dark gray.

The picker shows full peer names. Connecting to `build-2.tail123.ts.net`
labels that tab **build-2**. The label comes from the local destination,
so terminal output cannot rename the tab. When two short names match,
both tabs show the original destinations, including any explicit ports
and omitting account names. The loopback demo shows **localhost**.
Treat peer names as hints. ShellGuard checks the configured device key.

Click **+** or press Cmd-T (Ctrl-Shift-T on Linux) for a fresh peer picker.
Press Ctrl-L in the picker or a local notice to type an address directly,
even without Tailscale. In a remote shell Ctrl-L still goes to the shell.
The first terminal and Jobs stay pinned. Extra terminals use Cmd-3
through Cmd-9 (Ctrl on Linux). Closing one leaves the other shortcuts
alone. Select an idle extra tab and click its close button to remove it.
For a connected shell, detach with Ctrl-] and wait for the receipt first.

Terminal tabs share the window's pairing. A new tab keeps explicit settings
such as `-l` and `-i`, and starts without a host, `-S`, or `-r`. Choose a
different listener for each connection. A second handshake to the same
listener could interrupt the first. Shellport reserves each resolved IP
and port across all tabs, even if Jobs opens first. Link-local IPv6
addresses retain their interface scope. Shellport cannot recognize
every network alias or coordinate with other processes.

See [client authority](docs/authority.md) for the scoped terminal and Jobs
interfaces, their tests, and the boundaries of the Activity view.

## Build

Use Rust 1.100 or newer and Git on macOS or Linux. Cargo must parse the
pinned Rune workspace even for a headless build. Cargo 1.96 through 1.98
reject its inherited dependency settings. The interactive window needs a
desktop session. The loopback demo also needs OpenSSH's `ssh-keygen` and
a non-root account.

**After applying a patch**, update your existing clean ShellGuard checkout
to the recorded revision before running Cargo.

```sh
git -C deps/shellguard fetch origin main
git -C deps/shellguard checkout --detach "$(cat deps/shellguard.rev)"
```

**From a fresh Git clone**, fetch the ShellGuard revision recorded in
[deps/shellguard.rev](deps/shellguard.rev) once before building.

```sh
git clone --no-checkout https://github.com/iqlusioninc/shellguard.git deps/shellguard
git -C deps/shellguard checkout --detach "$(cat deps/shellguard.rev)"
```

ShellGuard uses a SHA-256 Git repository. Shellport uses path dependencies
to avoid relying on Cargo's Git backend for this checkout. Git tracks
the revision file and ignores the checkout in `deps/shellguard/`.

```sh
cargo build --locked
```

Cargo fetches Rune and the remaining dependencies. Set `CARGO_BUILD_JOBS=1`
if a cold build runs out of memory. Use `cargo run --locked` to open the
Tailscale picker, or try the demo below without any Tailscale setup.

## Try it over localhost

From the Shellport directory, build the two ShellGuard programs, then
open a scrolling terminal alongside a real, short-lived command.

```sh
cargo build --locked --manifest-path deps/shellguard/Cargo.toml --bin sg --bin sgd
target/debug/shellport-demo --sgd deps/shellguard/target/debug/sgd \
    --sg deps/shellguard/target/debug/sg --jobs --launch --rate 20 --burst 1 \
    --scrollback-lines 1000
```

1. Let the counter pass 100. Scroll up, then use Find to look for
   `0000000020`. Leave Find and press Shift-End to see the latest line.
2. Press Cmd-2. The demo fills in the dedicated jobs endpoint and job
   reference. The inspector requests a snapshot the first time you open it.
3. Press Refresh. The sample writes a line to stdout each second and a
   checkpoint to stderr every ten seconds. Watch the buffered offsets grow.
   The sent offsets should remain zero.
4. Press Cmd-1. The line counter should have advanced. Return to Jobs
   after two minutes and refresh to see the exit report and final sizes.
5. Close the window to stop the demo. The launcher also stops after ten
   minutes or on Ctrl-C.

Add `--question` to the launcher command to have the scrolling program
report a question. After Jobs receives its snapshot, open Activity with
Cmd-0 or Ctrl-0 to see both rows. Select **Question** to return to the shell.

To try the split view, add `--watch` to the command above.

```sh
target/debug/shellport-demo --sgd deps/shellguard/target/debug/sgd \
    --sg deps/shellguard/target/debug/sg --jobs --watch --launch --rate 10 --burst 1
```

The left pane scrolls the terminal. The right pane shows the sample's
stdout. Give it focus, then press Right to see stderr checkpoints every
ten blocks. Choose **Stop watching** and check that the terminal keeps
scrolling. The fixture also prints standalone observer arguments for a
separate run. Use one client at a time per listener.

Omit both `--jobs` and `--watch` for just the scrolling workload. Omit `--launch` to run
the printed Cargo command in another terminal. The optional `Reader` line
gives arguments for `target/debug/shellport` with a separate status key.
Set `SHELLPORT_SGD` and `SHELLPORT_SG` to override the default program
names if you omit their path flags.

The demo binds only to IPv4 loopback. It generates a private temporary
home, two device keys, short-lived Ed25519 certificates, and a fresh
CA. It deletes the CA private key after signing. Expect ShellGuard's
classical-key warnings. The disposable server starts the same Rust binary
as its PTY program. You see numbered Lorem ipsum lines after they have
passed through PTY emulation, screen synchronization, authenticated UDP,
reassembly, validation, and the local renderer. The demo never reads your
usual pairing. A forced kill or machine crash can leave temporary files
behind.

| Choose one workload | What it exercises |
| --- | --- |
| No flags | A target of 4,000 lines/s, 32 per write. Most images replace the viewport. |
| `--rate 20 --burst 1` | Scrolling slow enough to see individual rows move |
| `--sparse --rate 60 --burst 1` | One changing line, using carriage return. Keep at least 68 columns visible. |
| `--rate 10000 --burst 100 --seconds 30` | A short, heavier burst test |
| `--port 51821` | A fixed localhost port for a repeatable route |

The counter measures generated lines. Intermediate display states can
disappear, and backpressure can reduce the actual rate. The client cannot
use the counter to infer dropped packets or display refresh rate.

## Connect to an existing device

First pair the device keys and obtain an authorized SSH signing identity
and certificate as described in the [ShellGuard guide](https://github.com/iqlusioninc/shellguard#readme).
Shellport reads the pairing from `--config-dir`, `SHELLGUARD_DIR`, or
ShellGuard's default directory. By default it looks for `id_ed25519` there.
Use `-i` to specify a key and `--certificate` for a certificate in a different
location. Otherwise it appends `-cert.pub` to the key path.

```sh
cargo run --locked -- --list
cargo run --locked -- -l tony -i ~/.ssh/id_ed25519
cargo run --locked -- -i ~/.ssh/id_ed25519 -S build tony@build.example
cargo run --locked -- -i ~/.ssh/id_ed25519 -r -S build tony@build.example
```

With no host, the picker runs [`tailscale status --json`](https://tailscale.com/kb/1080/cli#status)
on a background thread. Use `--tailscale PATH` for a custom CLI. Type to
filter, use Up and Down to select, Enter to connect, Escape to clear the
filter, and F5 to refresh. The full selected IP must fit in the picker
before Enter can connect. Manual entry wraps long addresses. If only the
end fits you can still edit, but must enlarge the pane before connecting.
Holding Enter through login won't send a carriage return to the shell.
Online peers come first. The list can include
devices with no ShellGuard listener. Each invocation uses one pairing.
Selecting a peer changes the destination address only. Pass another
`--config-dir` to use a different pairing.

A hostname, IP address, or `[IPv6]:port` skips discovery. Use `-p` for
a different default UDP port. The default is 51821. A direct DNS lookup
uses its first address. Both the picker and direct connections reject
unspecified, multicast and IPv4 limited broadcast addresses.

Ctrl-] requests detach. Wait for confirmation, then use the displayed
`-r -S NUMBER` with the same host and pairing to resume that shell.
Escape while connecting abandons the local attempt. Closing the window
also drops the client. Check `sg sessions` after an uncertain login or
detach before starting another shell.

### Embedded Tailscale

**Experimental.** The current lockfile selects `iq-ts-runtime`
`0.1.0+0.8.1`. Keep this mode on a disposable test tailnet until the
peer restrictions, Tailnet Lock refusal, and discovery checks ship and
the lockfile picks them up. The SDK cannot verify Tailnet Lock signatures.

For a direct tailnet peer, Shellport can run its own userspace node
through [ShellGuard's embedded client](https://github.com/iqlusioninc/shellguard#embedded-tailscale-client).
Neither the SDK nor enrollment is enabled by default. The existing
`--tailscale PATH` option selects the discovery CLI only.

Place a Tailscale auth key in `tailscale.authkey` in the ShellGuard
pairing directory, alongside `private.key`. Use a private regular file
with mode 0600. Keep the key out of shell arguments and workflow drafts.
Allow the node to reach the selected host and UDP port in tailnet policy.
Keep the normal ShellGuard pairing, SSH identity, and certificate.

```sh
cargo run --locked --features tailscale -- --embedded-tailscale tony@build
```

Omit the destination for manual entry. Shellport uses the embedded
node's map for peer names. It never sends them to local DNS, invokes
the discovery CLI, or falls back to a system socket. Use a peer name
or direct tailnet IP. This mode excludes subnet routes, `--list`, and
the separate Network service worker.

**Each connection enrolls a new ephemeral node.** This includes a new
tab, reconnect, inspection, observation, and job submission. Registration
can consume a one-off key even if login fails. For repeated connections
use fresh keys or a short-lived reusable key with narrowly scoped access.
Cancelling disconnects the local client. It cannot undo registration.

### Run a job

Choose **Jobs > New job** in an owner window. Supply a dedicated
`sgd --jobs` endpoint, a name, a timeout in seconds, and an executable.
Use **Add argument** once per argument. Spaces stay inside the field,
an empty field means an empty argument, and Shellport adds no shell.
Choose **Review job** to check the pairing, account, transport, limits,
and exact arguments. In quoted values, `\x20` represents one space and
`\\` represents one backslash. Long values wrap without adding a newline.
**Run once** becomes available one system double-click interval after
the review appears. It consumes that choice. Moving or resizing the
review pane cancels a held press and restarts the delay. Switching tabs
or leaving the window before approval drops the review.

**Save workflow** opens a separate review of the name, literal arguments,
and timeout. **Save locally** writes those fields in plaintext on this
computer. Keep secrets out. Under **Workflows**, choose
**Use** to load a new draft with an empty endpoint. Pick a destination
and review it again. The template carries no identity or approval.
One workflow describes one command on one listener. It cannot chain
commands or schedule another run.

**Journal** records the endpoint, account, transport, handshake, server
public key, SSH subject fingerprint and operation ID before reservation.
If that write fails, the client keeps the draft and stops before reserving.
Review the draft again after correcting the problem. A start receipt adds
the job reference.

**Open** shows the recorded choice without dialing. Use the original
pairing, account, transport and handshake. A renewed SSH certificate for
the same key can work if the server accepts it. A different server key,
SSH subject or conflicting `-l` stops recovery. An embedded peer name
cannot become a system DNS lookup through the journal.

Choose **Inspect job** for a confirmed start or **Look up operation** if
the start is uncertain. An unknown operation may already have run.
**New selection** leaves the recorded choice and clears both fields.
Forgetting a record cannot stop a job.

The `local/` directory beside `config.toml` holds separate private files
for workflows, the journal, and alert preferences. Use a configuration
path with no symlinks, including its parent directories. Up to 64
workflows and 128 receipts fit, subject to a 256 KiB limit per document. The journal
evicts the oldest acknowledged start or explicit reservation refusal
first. If all entries are uncertain, you must choose one to forget
before submitting again.

Shellport leaves older versions of `local/journal.json` with missing
account, handshake or identity fields untouched. Keep a private copy
before moving the file aside. Verify the original pairing and signing
identity independently and use the saved operation IDs with the original
account, transport and handshake to check outstanding submissions before
trying them again.

Try a disposable listener after building Shellport and the matching
server as above. Run as an ordinary user.

```sh
target/debug/shellport-demo --empty-jobs --launch --sgd deps/shellguard/target/debug/sgd
```

Copy the printed Jobs endpoint into **New job**. Try the name `hello`,
timeout `30`, executable `/bin/echo`, and one argument `hello world`.
Start a fresh demo for the next job. Loopback journal records can
outlive the demo's temporary pairing.

### Inspect a job

ShellGuard's [jobs experiment](https://github.com/iqlusioninc/shellguard/blob/main/docs/JOBS.md)
accepts one operation per dedicated `sgd --jobs` listener. It has no
list operation. Choose the Jobs tab and enter the endpoint and reference
you saved when submitting the job. A highlighted Tailscale peer can
prefill the address. Check the port before submitting. The inspector
uses the current pairing and signing identity. Choose a separate listener
from the terminal, even when the machine has multiple network addresses.

These invocations start directly in Jobs without creating a shell.

```sh
target/debug/shellport --inspect "$job" tony@build.example:51822
target/debug/shellport --inspect "$op" tony@build.example:51822
target/debug/shellport -i ~/.ssh/status --status "$job" tony@build.example:51822
```

An owner can supply a job reference (32 lowercase hex digits) or an
operation ID (64). Lookup resolves an operation to a job. A separately
signed inspection reads that job. An unknown operation may have run.
The inspector never submits, starts, cancels, attaches, or collects.

The command view separates the worker's exit report from collection.
For each stream, **First kept** is the first retained byte, **Sent to**
and **Buffered to** are exclusive offsets, and **Final size** appears
once EOF is known. A status reader gets only a lifecycle summary.
Use a [status certificate](https://github.com/iqlusioninc/shellguard#grant-status-access)
with `--status`. That window offers no owner actions or terminal.
The client library retains this restriction after extracting the
initial request, even if an owner key was selected by mistake.
Editing the reference authorizes at most a new summary request. Each
signature and accepted reply is bound to its own request. See
[local authority](policy/README.md) for the Shikaku policies and proofs.

Check the full selector below the editing fields. It includes the effective
UDP port and any explicit account, even when set with `-p` or `-l`.
Each result shows the local receipt time. Press Refresh, F5, or Enter
to request a new snapshot. Refresh keeps the first resolved address, server
key, account and SSH subject. Choose Edit to make a new selection after a
change. Switching to Terminal cancels a pending query.
Switching to Jobs cancels a pending terminal paste. The terminal stays
connected and coalesces repaints while hidden.

To open a shell with a job ready for inspection, supply both routes.

```sh
target/debug/shellport -l tony --inspect "$job" --jobs-endpoint build.example:51822 build.example:51821
```

### Watch command output

Use a dedicated observer key and its certificate for one known job on
a listener configured with `--output-observer`. The first command opens
a read-only window. The second opens an independent terminal beside it.

```sh
target/debug/shellport -i ~/.ssh/observer --observe "$job" tony@build.example:51822
target/debug/shellport -i ~/.ssh/owner --observer-identity ~/.ssh/observer \
    --observe "$job" --jobs-endpoint tony@build.example:51822 tony@build.example:51821
```

In a standalone window, choose one key with `-i` or `--observer-identity`.
Use either `--certificate` or `--observer-certificate` to override its
`-cert.pub` path. In a pair, `-i` and `--certificate` belong to the
terminal. Supply a different key with `--observer-identity` and use
`--observer-certificate` for its optional certificate override.

The service chooses the permitted history and lifetime.
Output keeps the last 16 KiB of each stream in memory. **Byte** gives the
next wire offset. **Tail only** means the displayed text starts after
byte zero. Left and Right choose stdout and stderr. Scroll up to read or
press End to return to the tail. Old bytes can still roll out while you read.

A server retention gap stops the attachment. Review the endpoint, full
job reference and both byte offsets before choosing **Skip gap and resume**.
This clears the old view and makes a fresh signed request for the same
job. If the listener address,
paired server key, account or observer key changed, start a new observation.
**Stop watching**
clears the local view and leaves the command running. End of output says
nothing about the exit code. Only an owner inspection can show it.
An observer never advances the owner's collection offsets.

## Network services

With the experimental `network` feature, review a single TCP forward or
file transfer. Use a separate device pair and a dedicated `sgd network`
listener. A terminal can keep scrolling next to the service. Omitting
the terminal destination opens a service-only window.

The [powerbox](DESIGN.md#the-powerbox) stays inside **Network**. Choosing
a lease changes only the review. For limits over 30 seconds, choose **30 s**
to shorten the local lease or keep the configured limit. **Decline** drops
this offer. The action button spends it once. Depending on the operation,
it reads **Listen here**, **Listen on peer**, **Send file**, or **Save file**.
Look for quoted values when comparing paths. In quotes, each space
appears as `\x20` and non-ASCII characters use `\u{…}` escapes.
A forward can carry multiple connections during its lease. You can stop
it from the same pane.

![Network offers one loopback forward. The operator has selected 30 of the 90 seconds offered.](docs/network.png)

### Try a download

After updating the pinned dependency, build the GUI, its sibling worker,
the demo, and a network-enabled server. Run these as an ordinary user.

```sh
cargo build --locked --features network
cargo build --locked --manifest-path deps/shellguard/Cargo.toml --bin sgd --features network
target/debug/shellport-demo --network --launch --rate 10 --burst 1 \
    --sgd deps/shellguard/target/debug/sgd
```

Select **Network** and review the file, byte count, and endpoint. Click
**Save file**. When the panel says **Published**, inspect the file at the
printed path. Closing the demo removes the sample, credentials, and
download. The demo uses an independent pair and a download-only certificate.

Keep `shellport-network` beside `shellport` in a trusted installation.
Building just the GUI with `cargo run` does not build the worker. Both
must come from the same build, including the `ml-kem` feature if used.

### Select an operation

Both operators must agree on the account, service label, and operation.
See the ShellGuard network guide in `deps/shellguard/docs/NETWORK.md` in the
pinned checkout for enrollment, certificate extensions, and server commands.
For example, with a private service pairing in `$HOME/.config/preview`,
review an ephemeral local listener for the peer's loopback port 3000.

```sh
target/debug/shellport --network alice@127.0.0.1:51822 \
    --network-dir "$HOME/.config/preview" --network-identity "$HOME/.ssh/preview" \
    --name preview --lease-seconds 90 -L 127.0.0.1:0:127.0.0.1:3000
```

To open a split, include the ordinary shell destination and credentials
in the same invocation, for example `-i ~/.ssh/login alice@build:51821`.
The service endpoint must be a numeric IP and UDP port. The UI requires an
explicit service key. Its certificate defaults to the key path followed by
`-cert.pub`. Use `--network-certificate` to override that path. A shared
`--ml-kem` selects the hybrid handshake for both links. Choose one operation.

| Option | Service |
| --- | --- |
| `-L 127.0.0.1:0:127.0.0.1:3000` | Listen here and reach port 3000 on the peer. The panel shows the assigned port. |
| `-R 127.0.0.1:0:127.0.0.1:3000` | Listen on the peer and expose port 3000 here. Read the assigned port on the server. |
| `--upload files/report --bytes 4096` | Send a regular local file of exactly 4096 bytes. |
| `--download files/report --bytes 4096` | Publish a new local file of exactly 4096 bytes. |

Time spent waiting to start counts against the lease from approval.
At expiry Shellport requests shutdown. If a file transfer ends without
confirmation, check the destination before retrying.

Both TCP endpoints use IPv4 loopback. Other processes on the listening
host may connect. Protect the backend with application authentication.
Choose a private, owned file directory separate from credentials. Keep
the source stable and use paths without symlinks or parent traversal.
The remote endpoint chooses its own path. No file is opened automatically.

The lease includes setup and may end early. **In progress** does not
promise a connection. **Stop** closes the local worker's control pipe.
An interrupted transfer may already have published its file. Check the
destination before starting another transfer. A new attempt requires
a fresh launch. Neither Activity nor switching tabs starts an operation.

## Paste

Use Cmd-V on macOS or Ctrl-Shift-V or Shift-Insert on Linux. Ctrl-V on
Linux goes to the shell. A pending clipboard read belongs to the current
attachment. Later typing waits for it, even if clipboard reads finish
out of order. Escape or loss of window focus cancels pending reads.
Returning to the same tab cannot revive an earlier clipboard request.

Line breaks can submit commands. Shellport always asks for **Ctrl-Y**
to send a multiline paste, even if the peer enables bracketed paste.
**Escape** cancels it. The prompt counts the original UTF-8 bytes and
how many Returns will be sent. CRLF counts as one Return. The prompt
never displays the clipboard contents. Check that the native window title says
`Shellport - Local paste prompt` before confirming. A remote program can
imitate the text in the grid. Treat pasted text as input to that program
even when it requests bracketed paste.

Shellport accepts up to 64 KiB of UTF-8 text and rejects controls other
than tabs and line breaks. A prompt, rejection or cancellation discards
typing queued behind the paste, including Enter. Resize and detach
requests keep their order.

The optional hybrid handshake requires matching support at both ends.
For a disposable trial, rebuild `sgd` with `--features ml-kem` and add
`--ml-kem` to the demo arguments. For normal use, add `--features ml-kem`
to the Cargo invocation and `--ml-kem` to the program arguments. Keep both
peers on the same ShellGuard framing. The default is ordinary WireGuard.
Shellport delegates handshake choice and fragmentation to ShellGuard.

## What is retained

Shellport follows the worker-per-attachment and fixed-grid approach in
the ShellGuard mux project. Network work, login, validation, and
handover run outside the UI. Each attachment has one pending complete
image and a bounded, ordered input queue. A hidden tab retains only the
newest image while the worker continues protocol processing. Switching
tabs cancels pending paste. Rune reuses the tab bar across PTY repaints.

Each worker runs the matching ShellGuard Tokio driver on its own thread.
It waits for input, network readiness, cancellation, or a deadline. Terminal,
Jobs, and Output share the UDP driver. Only the `network` feature adds
private TCP, `cap-async` file handling, and the separate service worker.

The worker pairs each image with the last acknowledged PTY size. A resize
can leave the serialized image unchanged. In that case the acknowledgment
itself triggers a redraw at the new size. V0.1 does not tag images with
dimensions, so an image in flight during resize can briefly reflect the
previous layout. Layouts with no visible cells leave the PTY size alone.

V0.1 describes differences between serialized repaints. A change to an
escape sequence can shift many cells. After reassembly, Shellport decodes
the latest validated image using the same in-tree `iq-vt100` as the server.
It still visits every cell of that image. Row equality includes colors,
attributes, line wrapping, trailing padding, and positioned Unicode
clusters. Unchanged rows keep their `Arc`,
including across vertical moves. The cursor and input modes update separately.

| Workload on a 120 x 36 screen | Reused rows | New rows |
| --- | ---: | ---: |
| Cursor motion | 36 | 0 |
| Edit one line | 35 | 1 |
| Scroll one line | 35 | 1 |
| Replace all lines with distinct text | 0 | 36 |

These are assertions in `repaint_workloads`, with 40 updates per case.
They count shared row identities. They do not measure glyph rasterization,
GPU work, or throughput. Run the release test below to time validation,
emulation, and row comparison on your machine.

Rune's [terminal grid](https://github.com/anomalyco/rune/blob/ef43ad63b335ac9c91384c97170150255bab46c8/crates/rune-el/src/el/grid.rs)
holds the shaped layout and cached drawing data on each `GridRow`.
Shellport returns the same `Rc<GridRow>` when a row survives. This is
especially useful for cursor movement, editing, and slow scrolling.
At 4,000 lines per second the entire viewport can change between pulls.

GPU work also depends on the target size. Rune's
[Apple GPU policy](https://github.com/anomalyco/rune/blob/ef43ad63b335ac9c91384c97170150255bab46c8/crates/rune-render-core/src/damaged/retained/policy.rs)
skips the retained full-window texture above 8 MiB. At 2x scale, the
initial 1096 x 736 window needs 2192 x 1472 x 4 bytes, about 12.3 MiB
for one RGBA8 target. Text layouts can still be reused when the GPU
draws the whole window.

## Verification

CI regenerates the checked-in policies with Lean, compares their Rust
predicates with the Shikaku interpreter under Kani, and checks how
Shellport uses those decisions. See the [reproduction steps](policy/README.md#reproduction)
to run the policy checks locally. Normal builds use the generated Rust.

```sh
cargo fmt --check
cargo +1.100.0 check --locked --all-features --all-targets
cargo clippy --locked --all-features --all-targets -- -D warnings
typos
cargo test --locked --no-default-features
cargo test --locked
cargo test --locked --all-features --bin shellport pixels_
cargo test --locked --test loopback -- --ignored
cargo test --release --locked --no-default-features --lib repaint_workloads -- --nocapture
```

The version-specific check uses rustup with the minimum toolchain installed.
The loopback tests use both binaries built above or the paths in
`SHELLPORT_SGD` and `SHELLPORT_SG`. They check idle history reads,
reattachment with different viewer limits, idle and scrolling resizes,
ordered paste through PTY echo, detach receipts, reattachment, a duplicate
destination in a second tab, owner and reader inspection, and an observer
reading both streams beside a live shell. The observer test then asks
the owner to verify that neither collection offset moved. To exercise hybrid login
as well, run both commands below.

```sh
cargo build --locked --manifest-path deps/shellguard/Cargo.toml --bin sg --bin sgd --features ml-kem
cargo test --locked --features ml-kem --test loopback -- --ignored
```

To exercise file publication, no replacement, forward and reverse
half-close, and cancellation on parent EOF, run

```sh
cargo build --locked --manifest-path deps/shellguard/Cargo.toml --bin sg --bin sgd --features network,ml-kem
cargo test --locked --all-features --test network -- --ignored
```

Use the CPU renderer to capture the Jobs builder with a local example.
The fixture skips setup, so it neither enrolls a node nor reads a pairing.

```sh
cargo test --locked --bin shellport capture_workflow_builder -- --ignored
```

The fixture writes `docs/workflow.png`. To capture the Activity overview
with the software renderer, run

```sh
RUNE_CPU_FIRST=only cargo run --locked --features snapshots -- --activity-demo \
    -- --settle --snap activity.png --at 6 --scale 2 --size 1096x736
```

To reproduce the terminal image, build with `cargo build --locked --features snapshots`
before starting the demo. In the printed command add `--features snapshots`
after `cargo run`, and append the following flags.

```text
-- --settle --snap screen.png --at 6 --scale 2 --size 673x282
```

Use a disposable session. The snapshot writes remote output to disk and
exits without an explicit detach. Set `RUNE_CPU_FIRST=only` for a software
rendering check. Rune's `--at` uses virtual time while the generator runs
in real time, so the exact lines will vary.

## Scope

Shellport supports ShellGuard shells, synchronized scrollback, reviewed
command submission, inspection, read-only output, optional embedded
Tailscale, and optional private network services.
Local PTYs, SSH transport, multi-step jobs, persistent terminal history,
and full IME support remain future work. The grid preserves
indexed and true colors, bold, faint, italic, underline, and inverse
attributes. Wide and combining text stays pinned to its cells.
V0.1 limits the viewport to 200 x 80. See [AGENTS.md](AGENTS.md) for
design goals and profiling criteria.

The pinned ShellGuard terminal driver validates complete repaints before
Shellport receives them. The tests in `src/validate.rs` exercise that same
validator directly.

Shellport is licensed under [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).
