# Shellport

Read [DESIGN.md](DESIGN.md) before changing the user interface or adding
a way to act on a local or remote resource. Keep its examples and screenshots
in sync with the controls. Document the requesting component, the object
the user chooses, the handle it receives, and how the grant ends.

Build a fast native terminal that can attach to a ShellGuard shell in one
step. Start with macOS on Apple Silicon. Keep the session and screen code
portable and exercise it on Linux. The smallest useful product is one
responsive remote pane, white text on black, and a solid green block cursor.
Keep idle windows quiet. Everything else should earn its way onto the screen.

## Delegation

**Shellport mediates delegation. ShellGuard enforces the resulting authority.**

**Both the lifetime of the user's decision and the identity of its object
must survive every intermediate representation.** Trace the choice from
the pixels through the pointer gesture to the persisted receipt and the
next process that opens it. At each [handoff](DESIGN.md#identity-and-lifetime),
test what happens if the decision expires or the same name comes to
refer to a different object.

- **Authority follows object identity. Resolve names at admission, retain
  authority on the selected object, and make destruction revoke outstanding
  access. Reusing a name must never resurrect authority.**
- **Authorization extends all the way to the pixels.** Render the facts
  that distinguish two choices from the same object the action consumes.
  Keep complete values reachable and escape ambiguous text. If the pane
  cannot present the choice, withhold the action and its shortcuts.
  Test a one-field change in the [rendered review](src/ui/pixels.rs)
  and a press held across replacement or resize. Include long shared
  prefixes and whitespace at line breaks. A policy proof covers the
  decision given its inputs. It cannot tell what the user saw.
- Carry the selected handle to the effect. Revoke pending callbacks on
  replacement, blur and changes to the choice. Bind both the rendered key
  and its handler to the original review. Never look up a replacement by
  tab index, path, label or job number. Test reuse of the same name.
- Centralize decisions in the authority module. Check each Shikaku rule
  against the generated Rust and test the caller that supplies its facts.
  Keep revocation and comparison next to the effect.
- The powerbox is the trusted UI where the user chooses who may do what,
  to which object, and for how long. Bind the choice to the reviewed peer,
  account, credential, operation, and limits. Give the recipient only the
  handle needed for that task. A label, job reference, or preview grants
  nothing. Changing the target requires a new choice.
- Check the exact request at each signature and match the reply to that
  request before showing data or authorizing the next step. A reader
  denied access to a job stays a reader. Never retry with owner authority.
  Retire the old handle and its pending replies when the grant ends.
- ShellGuard must independently authorize each remote effect against the
  authenticated peer, credential, current binding, and applicable policy,
  including expiry and revocation. A client can skip our UI. Test that
  the server still enforces the same remote limits. For example, a
  monitor can receive a status handle for one job. If its credential
  belongs to the owner, that narrowing holds inside Shellport. For a
  server-enforced restriction, use a dedicated reader credential.
- Name the enforcement point for every promise. Shellport must enforce
  local choices such as which file to open or which pane receives input.
  Only claim a remote restriction when the protocol conveys it and
  ShellGuard checks it. Closing a view alone proves no remote revocation.

## Boundaries

- Use Rust and Rune. Keep window events in `src/main.rs`, split geometry
  in `src/workspace.rs`, and retained grid painting in `src/paint.rs`.
  Keep local tools, tabs, and inspections in the UI modules.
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
  Use the ShellGuard Tokio drivers and their shared repaint validator.
  Wait for readiness, cancellation, or the earliest deadline. Run again
  immediately while buffered work can progress. Avoid periodic wakeups
  just to check whether something changed.
- Tailscale supplies candidate addresses through `tailscale status --json`.
  Never infer ShellGuard enrollment, a server key, an account, or login
  authority from a display name, tailnet membership, or online status.
  Never probe every peer for a listener. Support explicit addresses even
  when the CLI is absent, including localhost and hosts behind subnet routers.
  A future LocalAPI watcher should preserve this split and handle peer churn.
- Embedded Tailscale is an experimental opt-in transport. Carry that choice
  through new tabs, Jobs, and Output. Keep enrollment off the discovery
  and review paths. Never fall back to the CLI, system DNS, or direct UDP.
- Loading a workflow can edit a draft only. Consume the exact reviewed
  command once, persist the operation before reservation, and recover
  uncertain outcomes through explicit lookup. Retain the reviewed server
  key and SSH subject through restart. Test a different pairing at the
  same address. Keep the journal separate from saved arguments. Send
  only a generic attention signal to the OS.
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
  Keep command submission behind its own reviewed owner action.
- Treat Output as a distinct job observer. Launch it for one job with
  its own key, certificate, listener reservation, and stream cursors.
  Accept a gap only from the current view and require an explicit choice
  to skip it. Never interpret log bytes as terminal input or actions.
  Seeing EOF does not establish success. Keep step history in the demo
  until a real workflow protocol can supply it.
- Keep split layout local. Reuse tabs and resize each visible PTY. The
  picker starts a new connection only on an explicit choice. Use the
  network inside the tunnel for future independent connections. Please
  do not reinvent SSH channels in the UI or add a second stream protocol.
- Keep Network opt-in. The window owns the [powerbox](DESIGN.md#the-powerbox).
  Use concrete verbs for one service with its own pairing and unprivileged
  worker. Show both endpoints or the file and byte count, account, credential
  paths, and lease. Let the user shorten the lease or decline. Never turn
  a display copy, peer hint, focus change, or navigation into a grant.
  Use the pinned ShellGuard adapter for private TCP and file publication.
  Preserve unknown outcomes and never automatically repeat a transfer.
- Keep Actions a finite local menu. Never evaluate filter text, a host
  label, or an attention hint as a command. Selecting an alert navigates
  locally. Dismissing it answers nothing on the wire.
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
4. Use one Rune grid per visible terminal. Return the same `Rc<GridRow>` for unchanged rows,
   including after a scroll. Keep the caret separate from the text. Reserve
   the right cell widths for wide and combining text. Keep text, overlay,
   selection, and chrome damage distinct. Invalidate dependent caches when
   font, scale, cell metrics, or theme change. Bound caches by the viewport.
   Prefer Rune's native retained rows to a custom renderer until a trace
   identifies a real bottleneck. Check actual Metal passes and drawable
   lifetime before promising any partial GPU writes.
5. Read history only through ShellGuard's scrollback API. Never infer
   missing rows from repaints or replay history as terminal input.
   Scope row numbers to one attachment and generation. Retire stale
   anchors, selections, and find results on eviction, reset, and rekey.
   Keep viewport demand separate from ordered input and test it against
   an idle listener as well as a moving window.
6. Only consider a cell-oriented wire extension after measuring the full
   repaint cost. It needs explicit geometry, an identified base, recoverable
   snapshots, wide-cell and style semantics, and a tested full-refresh path
   after loss, resize, or handover. Keep V0.1 interoperable.

## What comes next

- Separate the pane from its source. Add a local PTY backend later for
  ordinary shells and tools such as OpenSSH. It must own terminal replies,
  history, resize, and child lifetime. A ShellGuard repaint describes the
  current viewport. It cannot reconstruct lines that scrolled away between
  updates. Expose that limit instead of synthesizing missing history.
- Add full IME composition, accessibility,
  configurable colors and fonts, native full screen, and preferences in
  stages. Keep a plain fast path for ASCII and prove fallback alignment with
  `A界é🙂B`. Keep white on black for unstyled cells. Measure any custom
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
