# Shellport

Shellport is a native terminal for [ShellGuard](https://github.com/iqlusioninc/shellguard)
built with [Rune](https://github.com/anomalyco/rune). Choose a Tailscale peer
or connect directly to a host. Start a shell, detach, and pick it up again
later from the same device.

## Activity

Press **Cmd-0** on macOS or **Ctrl-0** on Linux to see which shells need
you. Choose **Needs attention** to narrow the list to questions, permission
requests, errors, and other interruptions. Select a live row to return to
that terminal or the Jobs inspector.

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
in memory for this demo. ShellGuard does not submit or execute plans yet.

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

All tabs share the window's pairing. A new tab keeps explicit settings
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

**From the source tarball**, start in `shellport/`. The pinned ShellGuard
source is already in `deps/shellguard/`. Skip the checkout commands.

**From a fresh Git clone**, fetch the ShellGuard revision recorded in
[deps/shellguard.rev](deps/shellguard.rev) once before building.

```sh
git clone --no-checkout https://github.com/iqlusioninc/shellguard.git deps/shellguard
git -C deps/shellguard checkout --detach "$(cat deps/shellguard.rev)"
```

ShellGuard uses a SHA-256 Git repository. While `shellguard-client` is
unpublished, Shellport uses path dependencies to avoid relying on Cargo's
Git backend for this checkout. Git tracks the revision file and ignores
the checkout in `deps/shellguard/`.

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
    --sg deps/shellguard/target/debug/sg --jobs --launch --rate 20 --burst 1
```

1. Press Cmd-2. The demo fills in the dedicated jobs endpoint and job
   reference. The inspector requests a snapshot the first time you open it.
2. Press Refresh. The sample writes a line to stdout each second and a
   checkpoint to stderr every ten seconds. Watch the buffered offsets grow.
   The sent offsets should remain zero.
3. Press Cmd-1. The line counter should have advanced. Return to Jobs
   after two minutes and refresh to see the exit report and final sizes.
4. Close the window to stop the demo. The launcher also stops after ten
   minutes or on Ctrl-C.

Add `--question` to the launcher command to have the scrolling program
report a question. After Jobs receives its snapshot, open Activity with
Cmd-0 or Ctrl-0 to see both rows. Select **Question** to return to the shell.

Omit `--jobs` for just the scrolling workload. Omit `--launch` to run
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
before Enter can connect. Holding Enter through login won't send a
carriage return to the shell. Online peers come first. The list can include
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

Each result shows the local receipt time. Press Refresh, F5, or Enter
to request a new snapshot. Switching to Terminal cancels a pending query.
Switching to Jobs cancels a pending terminal paste. The terminal stays
connected and coalesces repaints while hidden.

To open a shell with a job ready for inspection, supply both routes.

```sh
target/debug/shellport -l tony --inspect "$job" --jobs-endpoint build.example:51822 build.example:51821
```

### Paste

Use Cmd-V on macOS or Ctrl-Shift-V or Shift-Insert on Linux. Ctrl-V on
Linux goes to the shell. A pending clipboard read belongs to the current
attachment. Later typing waits for it, even if clipboard reads finish
out of order. Escape or loss of window focus cancels pending reads.
Returning to the same tab cannot revive an earlier clipboard request.

When the remote program has bracketed paste disabled, line breaks can
submit commands. Shellport asks for **Ctrl-Y** to send such a paste.
**Escape** cancels it. Check that the native window title says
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

The worker pairs each image with the last acknowledged PTY size. A resize
can leave the serialized image unchanged. In that case the acknowledgment
itself triggers a redraw at the new size. V0.1 does not tag images with
dimensions, so an image in flight during resize can briefly reflect the
previous layout. Layouts with no visible cells leave the PTY size alone.

V0.1 describes differences between serialized repaints. A change to an
escape sequence can shift many cells. After reassembly, Shellport decodes
the latest validated image using the same `iq-vt100` 0.18.0 as the server.
It still visits every cell of that image. Row equality includes inverse
runs and positioned Unicode clusters. Unchanged rows keep their `Arc`,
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
cargo test --locked --test loopback -- --ignored
cargo test --release --locked --no-default-features --lib repaint_workloads -- --nocapture
```

The version-specific check uses rustup with the minimum toolchain installed.
The loopback tests use both binaries built above or the paths in
`SHELLPORT_SGD` and `SHELLPORT_SG`. They check idle and scrolling resizes,
ordered paste through PTY echo, detach receipts, reattachment, a duplicate
destination in a second tab, and owner and reader inspection alongside a
live shell. To exercise hybrid login
as well, run both commands below.

```sh
cargo build --locked --manifest-path deps/shellguard/Cargo.toml --bin sg --bin sgd --features ml-kem
cargo test --locked --features ml-kem --test loopback -- --ignored
```

To capture the Activity overview with the software renderer, run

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

Shellport supports ShellGuard shells and read-only job inspection.
Local PTYs, SSH transport, split panes, job submission, persistent history, and full
IME support remain future work. The renderer preserves inverse cells and
positions wide and combining text separately. Other styling is monochrome.
V0.1 limits the viewport to 200 x 80. See [AGENTS.md](AGENTS.md) for
design goals and profiling criteria.

The repaint validator in `src/validate.rs` comes from the
[ShellGuard renderer](https://github.com/iqlusioninc/shellguard/blob/008023034a9efb39e7de75446ffd81877cb0a262224e83d0bf165df2fd5a873e/shellguard/src/render.rs).
Shellport is licensed under [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).
