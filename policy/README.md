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

An `--observe` launch binds a dedicated reader to one exact job. Its
only signed verb is Observe. An explicit gap continuation may advance
stdout and stderr separately. Each new signature checks the fixed job and
both proposed cursors against the frozen permit. A paired launch selects
a separate observer identity. Only the independent terminal
retains its own login authority. The server still decides whether to
admit the observer, what history it can receive, and when to revoke it.

[The authority module](../src/authority.rs) issues a private `Permit` for
each signed request. A retry borrows the same permit. The signer checks
the candidate against it and signs the frozen request. An inspection
reply consumes its permit. Only a successful operation lookup can produce
a follow-up for the inspector, a separately signed inspection of the
returned job on the same link. A job reference alone grants nothing.

The trusted picker can also offer one [command](../src/authority/command.rs)
for approval. This requires both the interactive and owner decisions from
the request policy. The ordinary permit factories still reject Window,
Reserve, Stage, and Start. Only a consumed command review gives a worker
the exact plan and the private sequence of permits for submission. Rust
checks each typed receipt before proceeding. See [the command
boundary](../docs/authority.md#one-command) for the limits on this grant.

| Policy | Decision in the application |
| --- | --- |
| [request.shk](request.shk) | Allow the selected create or resume, owner lookup or inspection, reader status, or observer access to the exact selected job. Deny network logins from `--list`. |
| [sign.shk](sign.shk) | Require an unchanged request, no cancellation and a matching signer. An observer signer is scoped to Observe for one job. Other signers cannot sign Observe. |
| [reply.shk](reply.shk) | Release the correct reply class for the signed verb and job, or authorize the single lookup follow-up. Reject cancelled replies. |
| [focus.shk](focus.shk) | Give focus to the selected terminal only while the native window is active. Jobs selects no terminal. |
| [ticket.shk](ticket.shk) | Accept clipboard text only for the current focus interval and the exact reserved read. |
| [input.shk](input.shk) | Accept new keys and paste reads on a focused live terminal with no prompt. |
| [paste.shk](paste.shk) | Require visible local confirmation and Ctrl-Y for line breaks, regardless of peer mode. |
| [review.shk](review.shk) | Accept a callback only for the current nonzero revision of a focused, live choice. |
| [destination.shk](destination.shk) | Keep a handle bound to its address, paired key, account and subject. Require separate subjects for paired roles. |
| [resolution.shk](resolution.shk) | Require an unchanged operation window, nonce and resolved job before authorizing another inspection. |
| [lease.shk](lease.shk) | Admit a service start only within the original budget on both clocks. |
| [reserve.shk](reserve.shk) | Reject a duplicate listener and defer jobs connections while terminal addresses are resolving. The check and insert share one lock. |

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

1. Recompile all twelve sources in a temporary directory. Compare both
   artifacts byte for byte, so editing generated Rust alone fails.
2. For each fixed program, validate the bytecode and run the Rust VM
   under Kani. Compare its result to the compiled Rust function for
   arbitrary flags, full-width words and 128-bit IDs. A VM error fails
   the proof. The VM bounds allow one more iteration than each program's
   instruction count. Kani checks unwinding assertions.
3. [Independent Rust assertions](../src/authority/proofs.rs) check the
   production adapters against the expected behavior. A shared mistake
   in the two implementations or a misplaced fact can pass step 2 and
   still fail here. A counter at the signing callback checks that rejection
   causes zero calls. The reply proof checks the actual returned variant
   and any follow-up permit.
4. [The runner](../examples/policy.rs) requires all 27 named harnesses to
   succeed and all 99 cover properties to be reachable, with counts checked
   per harness. [Clippy](../clippy.toml) restricts raw identity loading,
   signing and login construction to the reviewed entry points. Rust tests
   exercise the parser, tabs, unsupported operations, clipboard queues,
   address normalization, and live owner, reader, and observer credentials.

The application proofs vary launch facts even in combinations that the CLI
rejects. They cover the six ordinary verbs, arbitrary numeric selectors
including absence, both halves of an operation ID, job IDs and every Jobs
reply class. The payloads for owner detail and reader summary are
representative. Named selectors and unsupported wire operations have
concrete regression tests. Signing checks stop at the callback. Both signing
and disclosure exercise a status handle derived from an unrestricted
launch as well as one restricted at startup. A reader with owner credentials
must still reject an owner request, owner detail or a lookup follow-up.

`command_limits` independently checks command eligibility, rejection of
Stop, and the lack of Start authority in both inspection factories. It
varies the approved job and ready token, the candidate pair, and the
cancellation flag. This harness stops at the signing callback. The live
loopback test covers a changed pairing and a failed journal write, then
submits a command and looks it up through a separate connection.
The harness does not prove the complete transaction or journal durability.

`journal_identity` checks the local identity comparison used before a
recovery connects. It varies both full server keys, both SSH subject
fingerprints, the account match and role separation. The
[destination rule](destination.shk) also checks the address when the
handle binds its first resolved peer. The proof does not cover routing,
storage or the review UI. Rust tests change each key independently,
reject a stale press and recover both an operation and a confirmed job.

`observer_limits` varies the signer's observer job independently of the
permit and of the request presented for signing. Rust supplies Shikaku
with the results of the signer and request comparisons. The
[observer binding](../docs/authority.md#one-output-observer) checks the
actual endpoint and public credentials in Rust. The VM never sees key
material. `gap_is_monotone` checks the two cursor calculations for
arbitrary requested offsets, starting positions and gaps. The UI still
owns the decision to ask for consent and the transport checks the binding.

`selected_pane_only` checks arbitrary pane indices and selection, including
no selection. It checks exclusivity and composes the result with the
production input predicate. The [clipboard harness](../src/clipboard.rs)
uses the actual `Arc` and `Weak` identities. It issues a read, varies blur
and refocus, then independently varies the pending read and the pane's
focus bit. It verifies the acceptance decision before retaining text.
The unwind bound is six with unwinding assertions enabled. The harness
models sequential UI operations. It assumes no concurrent reference-count
updates. It does not establish the correctness of OS focus delivery.

`review_lifetime` considers any previously issued revision at or below
the high-water mark. It checks replacement, focus, retirement and counter
exhaustion. It assumes serialized allocation. `service_lifetime` checks
strict expiry on either clock and the exact remaining duration.
`stable_resolution` checks the job authorized after an authenticated
lookup against arbitrary original and candidate operation and job IDs.
The VM receives boolean equality results for the mapping, address
and key. Rust tests supply real
destination changes, retained callbacks and certificate substitutions.
The proofs do not model file system races or the OS scheduler.

The Rune regression switches from Jobs to Terminal during a blur. The
loopback tests check the bytes echoed by a PTY after a stale completion
and exercise a derived status handle with both certificate types. A paired
loopback observer follows stdout and stderr, stops locally, and leaves
the owner's collection offsets at zero while the shell keeps running.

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
