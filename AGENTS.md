# zcash_script - Agent Guidelines

> This file is read by AI coding agents (Claude Code, GitHub Copilot, Cursor, Devin, etc.).
> It gives project context and the checks to run before a change is done.

This repository holds the `zcash_script` crate, a Rust implementation of Zcash transparent
script: parsing, building, classifying, and evaluating the scripts that lock and unlock
transparent outputs. Zebra and other node and wallet software use it to validate
transactions, so the evaluator is **consensus-critical**.

The C++ interpreter from zcashd is the reference behaviour. The FFI wrapper around it
(`libzcash_script`) was removed from this repository after its 0.2.0 release; its source
remains in the Git history.

## Consensus-Critical Code: Rules Above All Others

- **A change to what a script evaluates to is a consensus change.** For every script, flag set,
  and signature checker, the evaluator must accept exactly what zcashd accepts and reject exactly
  what zcashd rejects. A node that disagrees forks off the network. "More correct" than zcashd is
  still wrong.
- **Do not change evaluation behaviour unless the task asks for it.** A refactor of
  `interpreter.rs`, `opcode/`, `script/`, `num.rs`, `signature.rs`, or `pq.rs` must leave every
  result and every error unchanged. If you think zcashd behaves strangely, report it; do not "fix"
  it. Examples of deliberate quirks: `OP_ELSE` may appear several times in one conditional and
  toggles the branch each time; operations in a branch that does not execute still count toward
  the 201-operation limit; disabled opcodes fail even in a branch that does not execute.
- **Cite the source of every rule.** When code follows zcashd, link the zcashd source at a tagged
  version (see `opcode/push_value.rs` for the existing form). When it follows a ZIP, name the ZIP
  and its section. ZIP 273 (`pq` module) is still a Draft; keep the code and the docs in step with
  the ZIP as merged, and say so in the changelog when it changes.
- **Errors are API too.** `interpreter::Error`, `pq::Error`, and `script::Error` are matched on by
  downstream crates. Keep the error a script fails with stable, including which opcode is
  reported. `interpreter::Error` and `pq::Error` are `#[non_exhaustive]`; `script::Error` is not,
  so a new variant there is a breaking change.
- **Byte encodings must round-trip.** Serializing a parsed script must give back the original
  bytes. The `OP_PUSHDATA` length bug fixed in 0.6.1 (see `CHANGELOG.md`) broke real P2SH spends.
- **Builders must not produce unspendable or insecure scripts.** `pattern` and `descriptor` are
  used by wallets to create outputs. A builder that accepts an input no spend can satisfy, or that
  lets someone other than the intended party spend, is a security bug (see the 0.6.1 and 0.7.0
  `Security` and `Fixed` entries).

## The Model to Preserve

Keep these structural facts true. A change that breaks one is a behaviour change, even if the
tests still pass.

- **A script is a word over opcodes; evaluation is a fold.** `script::iter::eval` is a `try_fold`
  of per-opcode step functions `State -> Result<State, Error>`. Evaluating a concatenation is
  evaluating the parts in sequence, threading the whole `State` (both stacks, the condition
  stack `vexec`, and the operation count). Keep every opcode a pure step on `State`.
- **There are no jumps or loops.** Each opcode is visited once, left to right, so evaluation always
  terminates, in time bounded by the script size (`script::Code::MAX_SIZE`, 10,000 bytes), with at
  most 201 counted operations and 1,000 stack items (`interpreter.rs`). Do not add an opcode or
  helper that revisits earlier opcodes.
- **Conditionals are a stack of booleans, not a tree.** `IF`/`NOTIF` push onto `vexec`, `ELSE`
  negates its top, `ENDIF` pops it; a script ends with `vexec` empty or fails with
  `UnclosedConditional`. Control opcodes run even in a branch that does not execute.
- **The script sig and the script pubkey are evaluated separately.** `eval_script` runs the sig
  from an empty stack, then runs the pubkey from a fresh `State` that keeps only the resulting
  stack. Never evaluate the two as one concatenated script; conditionals and the operation count
  must not carry across.
- **Opcode types form a refinement chain.** `Component<PushValue>` (sig),
  `Component<Opcode>` (authored pubkey or redeem script), and `Component<PossiblyBad>` (anything
  read from the chain). `weaken` is total; `refine` is partial, and `refine` after `weaken` must
  return the original. Chain data is evaluated as `PossiblyBad`, so an unknown opcode fails only if
  it is reached, as in zcashd; the stricter types are for scripts this crate builds.
- **The stack-effect notation in `pattern.rs` is a type system for scripts.** When you add or
  change a builder, write its effect in that notation and check that concatenated pieces compose.

## Repository Layout

- `Cargo.toml`: workspace with members `zcash_script` (the default member) and `fuzz`.
- `rust-toolchain.toml`: pins Rust 1.85, the MSRV (`rust-version` in `Cargo.toml`).
- `zcash_script/src/`:
  - `lib.rs`: the `Opcode` and `Script` types, the `testing` module (behind `test-dependencies`).
  - `interpreter.rs`: `Flags`, `State`, `Stack`, the signature checker traits, `Error`.
  - `opcode/`: the opcode types and the step function of each opcode; `push_value.rs` for pushes.
  - `op.rs`, `pv.rs`: constants for every opcode and push value.
  - `script/`: `Code` (raw bytes), `Component`, `Raw`, the parser, and `iter.rs`, which holds
    `eval_script` and the evaluation loop shared by all script kinds.
  - `num.rs`: script numbers; `signature.rs`: signature and hash type decoding.
  - `pattern.rs`: builders for common scripts; `solver.rs`: classification of standard scripts.
  - `descriptor.rs`, `descriptor/`: BIP 380 output descriptors (feature `descriptor`).
  - `pq.rs`, `pq/`: ZIP 273 post-quantum transparent scripts, with the ZIP's vectors.
  - `external/`: code that parallels zcashd outside its script directory (public keys).
  - `test_vectors.rs`: the script test vectors (feature `test-dependencies`).
- `fuzz/fuzz_targets/eval.rs`: evaluates arbitrary scripts under arbitrary flags; a panic is a
  failure.
- `zcash_script/README.md`: the release process (`cargo release`). Follow it; do not restate it.

The crate is `#![no_std]` with `alloc` and `#![deny(missing_docs)]`. CI builds it with
`--no-default-features` for `wasm32-wasip1` and `thumbv7em-none-eabihf`, so do not use `std`
outside the `std` feature.

## Features

- `std` (default), `signature-validation` (default, enables ECDSA via `secp256k1`).
- `descriptor`: BIP 380 descriptors.
- `test-dependencies`: the `testing` module and test vectors, for tests in other crates.

Check that a change builds and tests with default features, with `--all-features`, and with
`--no-default-features`.

## Build, Test, Lint

These are the commands CI runs (`.github/workflows/ci.yml`), from the repository root:

```sh
cargo check
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo package
```

Also run, because they cover code CI's default invocation does not:

```sh
cargo test --all-features
cargo test --no-default-features
```

The full test suite takes a few seconds; run all of it.

Fuzzing (CI runs it on nightly for 100 seconds):

```sh
cargo +nightly fuzz build --sanitizer none eval
cargo +nightly fuzz run --sanitizer none eval -- -max_len=20000 -max_total_time=100
```

Dependency checks (`.github/workflows/dependencies.yml`) run `cargo deny check bans` and
`cargo deny check sources` with no features, `--all-features`, and `--no-default-features`,
configured by `deny.toml`. A new duplicate crate version fails them; record an unavoidable one in
`deny.toml`'s `skip` list with its reason.

Known issue on `master`: `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps` fails with "this URL is
not a hyperlink" at `zcash_script/src/opcode/push_value.rs:354`. CI does not run it. Do not add
new rustdoc warnings.

## Writing Tests

- Pin every behaviour change with a test that fails before the change and passes after.
- For evaluator changes, add a case to `test_vectors.rs` or next to the opcode, with the expected
  result and the expected error.
- For a law that holds for all inputs (a round trip, `refine` after `weaken`, a builder whose
  output always evaluates to true with the right witness), prefer a test over many generated
  inputs to a single example. The `pq` tests (`pq/check_tests.rs`) show the exhaustive form for
  small inputs.
- Use published vectors (zcashd, ZIPs) as fixed values, and say where they come from.
- When the fuzzer finds a crash, add the input as a named unit test.

## Changelog

`zcash_script/CHANGELOG.md` follows Keep a Changelog and Semantic Versioning.

- Add entries under `## [Unreleased] - ReleaseDate`, in the sections `Added`, `Changed`,
  `Deprecated`, `Removed`, `Fixed`, `Security`. `cargo release` rewrites that heading and the
  compare links, so do not edit `<!-- next-header -->`, `<!-- next-url -->`, or the
  `[Unreleased]` link.
- Write for users of the crate: name the item by path (`interpreter::Flags::SigHashAllOnly`), say
  what changed and what a user must do. Leave implementation details out.
- Record any change to evaluation results, to errors, or to a public signature. A change that
  breaks the public API needs a minor version bump while the crate is `0.x`.
- Do not edit a released section except to correct an entry that was wrong as written.

## Commits and Pull Requests

- Branch from `master`. Pull requests are merged with merge commits.
- One logical change per commit. Keep mechanical changes (renames, moves) in their own commits,
  separate from behaviour changes.
- Title: a short imperative sentence with no prefix, for example "Mark pq::Error as
  non-exhaustive". Body: what was wrong or missing, what the commit changes, and the ZIP or zcashd
  reference, wrapped at about 72 columns.
- Do not add dependencies without asking the maintainers; the dependency list is deliberately
  small, and some versions must match Zebra and the ECC crates (see the notes in `Cargo.toml`).

### AI Disclosure

- If AI tools helped prepare a commit, its message MUST end with a `Co-Authored-By:` trailer
  naming the AI system and model, for example:

  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  ```

- The same applies to an issue, a pull request, or a review comment prepared with AI help: say so
  in it, naming the system and model.
- The contributor is the sole responsible author. "The AI generated it" is not an answer in
  review.
- Never put a link to an AI session or transcript in a commit, issue, or pull request. A transcript
  can hold file contents, paths, and unreleased findings, and git history cannot be retracted.

## Before You Call a Change Done

1. `cargo fmt --all -- --check`
2. `cargo clippy --all-targets --all-features -- -D warnings`
3. `cargo test`, `cargo test --all-features`, `cargo test --no-default-features`
4. `cargo package`
5. For changes to evaluation or parsing: a short fuzz run, and a statement of why the change
   keeps parity with zcashd, or which ZIP rule it implements.
6. `CHANGELOG.md` updated under `[Unreleased]` for any user-visible change.
7. Each commit made with AI help ends with a `Co-Authored-By:` trailer naming the model.
8. Report which commands you ran and their results. Do not claim "tests pass" for a narrower run.
