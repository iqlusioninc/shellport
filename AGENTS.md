# Shellport

Build a fast native terminal that can attach to a ShellGuard shell in one
step. Start with macOS on Apple Silicon. Keep the session and screen code
portable and exercise it on Linux. The smallest useful product is one
responsive remote pane, white text on black, and a solid green block cursor.
Keep idle windows quiet. Everything else should earn its way onto the screen.

## Boundaries

- Use Rust and Rune. Keep the Rune window, event translation, and retained
  grid in `src/main.rs`, and the local tabs and inspector in `src/ui.rs`.
  Keep the pane controller, session, key encoding,
  validation, and row model independent of the window. The core must run
  headlessly with `--no-default-features`.
- Follow ShellGuard mux's approach. Isolate network work per attachment,
  notify the UI on change, lay out a fixed grid, and use real listeners
  for integration tests. A remote pane needs only the remote PTY.
- Pin the ShellGuard source revision in `deps/shellguard.rev`. Follow the
  [build instructions](README.md#build) after cloning. Leave the entire
  checkout under `deps/shellguard/` untracked. Update the revision, client
  dependencies, validator, and loopback tests together.
- Use the paired device and signing identity selected by the user. Keep
  authentication, replay handling, delivery decisions, and handover in
  `shellguard-client` and `shellguard-protocol`. Track
  [V0.1](https://github.com/iqlusioninc/shellguard/blob/main/docs/PROTOCOL.md).
  Propose reusable changes upstream.
  In particular, move the shared repaint validator upstream when possible.
- Tailscale supplies candidate addresses through `tailscale status --json`.
  Never infer ShellGuard enrollment, a server key, an account, or login
  authority from a display name, tailnet membership, or online status.
  Never probe every peer for a listener. Support explicit addresses even
  when the CLI is absent, including localhost and hosts behind subnet routers.
  A future LocalAPI watcher should preserve this split and handle peer churn.
- Keep the experimental hybrid handshake off by default. Selecting it
  requires a build feature and a runtime request. Preserve the user's choice
  on errors. Test constrained paths before recommending nested tunnels.
- A login starts a new shell by default. `-S` names it, `-r` resumes, and
  Ctrl-] requests detach. Only a matching receipt confirms detach. Treat
  window close, cancellation, and an ambiguous login as distinct from
  confirmation. Never resubmit pending keystrokes to a fresh attachment.
- Keep Jobs separate from ordinary V0.1. The experimental listener accepts
  one operation. Inspect an explicit reference or resolve an operation
  before signing a separate owner inspection. Restrict a status reader
  to a single-job summary. Never infer authority from a reference or role
  label. No automatic polling, collection, or fallback to owner requests.
  Keep the sample submission in the demo fixture.
- Change local authorization in [policy](policy/README.md). Keep the
  generated Rust and bytecode reproducible. Check the independent Kani
  assertions at the point of use, including denials with owner credentials.
- Keep local tab changes independent of remote attachments. Only the
  focused surface receives input. Cancel pending paste on leaving the
  terminal. Keep processing the wire while hidden, coalesce repaints,
  and resume from the newest complete image.
- Use Rune's measured chrome insets for the tab bar. Test both edges
  and the first frame after full-screen changes. Keep tab hit targets
  clear of the window controls. A new terminal starts at the picker,
  with its own worker and mailbox when connected. Reserve each resolved
  listener for one worker per window, including job inspections.

## The display contract

1. Reassemble and authenticate using the existing transport and client.
   Deltas splice **serialized repaint bytes**. A splice can split UTF-8 or
   change a cursor movement, an erase, or a style affecting every later
   cell. A replacement of zero bytes can still delete visible text.
2. Validate the complete repaint before publishing it. Keep the protocol
   baseline even if a frame is skipped for display. Publish only the latest
   complete validated screen to the pane. Wake on an empty-to-full transition.
   Ordered input, resize, and detach travel in the other direction through a
   separate bounded queue. Stop visibly on overload.
3. Decode the newest complete screen at the negotiated geometry. Honor
   mode-only changes even when no drawing is necessary. Compare visible
   rows by value. Preserve identity when rows move. A hash may select a
   candidate, but full equality decides reuse. Treat the cursor separately.
   A text edit should reshape only the changed lines. Cursor motion alone
   should reshape none. Draw the cursor only when visible.
4. Use one Rune grid. Return the same `Rc<GridRow>` for unchanged rows,
   including after a scroll. Keep the caret separate from the text. Reserve
   the right cell widths for wide and combining text. Keep text, overlay,
   selection, and chrome damage distinct. Invalidate dependent caches when
   font, scale, cell metrics, or theme change. Bound caches by the viewport.
   Prefer Rune's native retained rows to a custom renderer until a trace
   identifies a real bottleneck. Check actual Metal passes and drawable
   lifetime before promising any partial GPU writes.
5. Only consider a cell-oriented wire extension after measuring the full
   repaint cost. It needs explicit geometry, an identified base, recoverable
   snapshots, wide-cell and style semantics, and a tested full-refresh path
   after loss, resize, or handover. Keep V0.1 interoperable.

## What comes next

- Separate the pane from its source. Add a local PTY backend later for
  ordinary shells and tools such as OpenSSH. It must own terminal replies,
  history, resize, and child lifetime. A ShellGuard repaint describes the
  current viewport. It cannot reconstruct lines that scrolled away between
  updates. Expose that limit instead of synthesizing missing history.
- Add selection, clipboard copy, full IME composition, accessibility,
  configurable colors and fonts, native full screen, and preferences in
  stages. Keep a plain fast path for ASCII and prove fallback alignment with
  `A界é🙂B`. Preserve the simple monochrome default. Measure any custom
  Metal atlas experiment against the same recorded inputs.
- Borrow the workspace and automation ideas from
  [Rex](https://www.superlogical.com/rex/docs/what-is-rex). Give workspaces,
  windows, and panes stable local IDs separate from labels, focus, server
  session IDs, and live attachments. A split changes layout. Switching focus
  changes where keyboard events go. Neither operation changes authentication.
- Keep remote job references, stream offsets, and observer grants separate
  from interactive shells. Make retention gaps visible. Future automation
  should address panes without stealing focus, use typed requests, and
  distinguish inspection, capture, and input authority. Introduce a local
  broker only when independent clients need it. Bound captures and journal
  public references alone. Never log keys, paste contents, or remote text by
  default. Require explicit consent for recording and remote control.
- Add an optional connection inspector for discovery source, paired
  identity, session, handshake choice, latency, and path diagnostics.
  Never put a private key or full screen in a diagnostic report.

## Prove changes

Use the commands in [README.md](README.md). Keep Rust formatted and pass
Clippy with warnings denied and `typos`. Exercise Rune and the headless core.

Cover scrolling, single-line changes, cursor-only frames, obscured windows,
high-DPI resize, detach, and reattachment. Include wide text, rejected
repaints, and stale-worker completion in regression tests as the UI evolves.

Profile release builds on the same Mac at the same scale. Record input to
visible echo, server update cadence, decode time, layout work, presentation
latency, missed frames, memory high-water mark, and idle wakeups separately.
A 120 Hz display gives local interaction about 8.33 ms per refresh. Server
frame cadence and PTY line rate are independent. Report distributions and
hardware details. Keep the source workload reproducible.

Use at most one macOS CI job per PR, on stable. Run MSRV checks on Linux.
Only retry confirmed runner-allocation failures, at most twice for the
affected job. Keep GitHub read-only and deliver patches with draft commit
messages. Ask before adding a scripting language. Follow the user's Rust
and documentation conventions.
