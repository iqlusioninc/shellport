# Shellport local authority

A server can legitimately accept an owner signature from a user who meant
to open a status window. The client must enforce the narrower choice even
if its certificate is stronger. ShellGuard still decides what that device,
credential and account may do. A client restriction cannot protect a server
from a modified client.

## From intent to effect

[The argument adapter](../src/args.rs) captures the launch options. A
`--status` launch stays restricted after its destination moves into the
Jobs tab, across new tab requests and when the user edits the job field.
The restriction applies to the entire launch. Each individual query is
bound to one job. An owner may also request a summary for one query.

[The authority module](../src/authority.rs) issues a private `Permit` before
a worker starts. A permit holds the exact typed request. A retry borrows
the same permit. The signer checks the candidate against it and signs the
frozen request. A Jobs reply consumes the permit. Only a successful operation
lookup can produce a follow-up permit, for a separately signed inspection
of the returned job on the same link. A job reference alone grants nothing.

| Policy | Decision in the application |
| --- | --- |
| [request.shk](request.shk) | Allow the selected create or resume, owner lookup or inspection, or reader status. Deny network logins from `--list`. |
| [sign.shk](sign.shk) | Invoke the signing callback only for an unchanged request when cancellation has not been observed. |
| [reply.shk](reply.shk) | Release the correct reply class for the signed verb and job, or authorize the single lookup follow-up. Reject cancelled replies. |
| [focus.shk](focus.shk) | Give focus to the selected terminal only while the native window is active. Jobs selects no terminal. |
| [ticket.shk](ticket.shk) | Accept clipboard text only for the current focus interval and the exact reserved read. |
| [input.shk](input.shk) | Accept new keys and paste reads on a focused live terminal with no prompt. |
| [paste.shk](paste.shk) | Release a validated paste after a ticket match. Once prompted, require a visible confirmation and Ctrl-Y even if the remote mode changes. |
| [reserve.shk](reserve.shk) | Reject a duplicate listener and defer inspection while terminal addresses are resolving. The check and insert share one lock. |

A single-destination `--inspect` consumes that destination. An owner can
open a fresh picker afterward. With `--jobs-endpoint` the explicit terminal
destination survives. A reader gets neither path. Tab switches and blur
retire pending paste tickets and typeahead. Hidden panes can keep receiving
frames. A queued resize or detach can still drain.

## What is checked

Each Shikaku v0.1 source uses the named syntax or the core expression
syntax for rules with alternatives. The pinned Lean compiler builds
`.shkc` bytecode from `.shk` and specializes that bytecode to a Rust
function. Shellport includes the checked-in Rust. Ordinary builds need
neither Lean nor a runtime policy loader. The VM is a test and Kani
dependency only. CI checks the normal dependency graph.

1. Recompile all eight sources in a temporary directory. Compare both
   artifacts byte for byte, so editing generated Rust alone fails.
2. For each fixed program, validate the bytecode and run the Rust VM
   under Kani. Compare its result to the compiled Rust function for
   arbitrary flags, full-width words and 128-bit IDs. A VM error fails
   the proof. The VM loop bounds are one more than the instruction
   counts. Kani checks unwinding assertions.
3. [Independent Rust assertions](../src/authority/proofs.rs) check the
   production adapters against the expected behavior. A shared mistake
   in the two implementations or a misplaced fact can pass step 2 and
   still fail here. A counter at the signing callback checks that rejection
   causes zero calls. The reply proof checks the actual returned variant
   and any follow-up permit.
4. [The runner](../examples/policy.rs) requires all 16 named harnesses to
   succeed and all 56 cover properties to be reachable, with counts checked
   per harness. [Clippy](../clippy.toml) restricts raw identity loading,
   signing and login construction to the reviewed entry points. Rust tests
   exercise the parser, tabs, unsupported operations, clipboard queues,
   address normalization and live owner and reader credentials.

The application proofs vary launch facts even in combinations that the CLI
rejects. They cover the five supported verbs, arbitrary numeric selectors
including absence, both halves of an operation ID, job IDs and every Jobs
reply class. The payloads for owner detail and reader summary are
representative. Named selectors and unsupported wire operations have
concrete regression tests. Signing checks stop at the callback. Both signing
and disclosure exercise a status handle derived from an unrestricted
launch as well as one restricted at startup. A reader with owner credentials
must still reject an owner request, owner detail or a lookup follow-up.

`selected_pane_only` checks arbitrary pane indices and selection, including
no selection. It checks exclusivity and composes the result with the
production input predicate. The [clipboard harness](../src/clipboard.rs)
uses the actual `Arc` and `Weak` identities. It issues a read, varies blur
and refocus, then independently varies the pending read and the pane's
focus bit. It verifies the acceptance decision before retaining text.
The unwind bound is six with unwinding assertions enabled. The harness
models sequential UI operations. It assumes no concurrent reference-count
updates. It does not establish the correctness of OS focus delivery.

The Rune regression switches from Jobs to Terminal during a blur. The
loopback tests check the bytes echoed by a PTY after a stale completion
and exercise a derived status handle with both certificate types.

These checks assume the host supplies the right facts. They do not prove
CLI parsing, Rune event delivery, thread scheduling, address aliasing,
the completeness of cancellation, clipboard contents, rendering, transport
authentication, certificate checks or server authorization. Cancellation
cannot retract a packet already sent. The live tests use real listeners
to exercise paths outside the symbolic model.

## Reproduction

Start in the project root with [the normal dependencies](../README.md#build).
Use a clean Shikaku checkout with the toolchain in its `lean/lean-toolchain`
(Lean 4.37.1). CI pins both tool archives in
[the authorization workflow](../.github/workflows/authority.yml).

```sh
git clone --no-checkout https://github.com/shikaku-lang/shikaku.git ../shikaku
git -C ../shikaku checkout --detach "$(cat policy/shikaku.rev)"
cargo run --locked --no-default-features --example policy -- check ../shikaku
cargo install --locked --version '=0.68.0' kani-verifier
cargo kani setup
cargo run --locked --no-default-features --example policy -- prove
```

To change a rule, edit its `.shk` file and run the generator before changing
call sites. Commit the source, bytecode and Rust together.

```sh
cargo run --locked --no-default-features --example policy -- write ../shikaku
```

Review any change in fact order, instruction bounds or disclosure policy
against the independent assertions. To exercise a negative control, omit
the status restriction in `Launch::read` in a disposable copy. Leave the
policy and compiled artifacts unchanged. The following must fail.

```sh
cargo kani --lib --no-default-features --harness launch_limits
```
