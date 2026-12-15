# zcash_script - Agent Guidelines

> This file is read by AI coding agents (Claude Code, GitHub Copilot, Cursor, Devin, etc.).
> It gives project context and the checks to run before a change is done.

This repository holds the `zcash_script` crate, a Rust implementation of Zcash transparent
script: parsing, building, classifying, and evaluating the scripts that lock and unlock
transparent outputs. Zebra and other node and wallet software use it to validate
transactions, so the evaluator is **consensus-critical**.

zcashd is deprecated. Zebra is the Zcash node, and it validates transparent scripts through this
crate, so the crate's current behaviour is what the network enforces: a change to evaluation here
is a change to Zebra's consensus. The interpreter was ported from zcashd's C++ interpreter, which
remains the historical reference for why an inherited legacy rule is what it is. The FFI wrapper
around that interpreter (`libzcash_script`) was removed from this repository after its 0.2.0
release; its source remains in the Git history.

## Consensus-Critical Code: Rules Above All Others

- **A change to what a script evaluates to is a consensus change.** For every script, flag set,
  and signature checker, the evaluator must keep accepting exactly what it accepts today and
  rejecting exactly what it rejects, unless a ZIP changes the rule. Zebra enforces these results,
  and a node that disagrees forks off the network. "More correct" than the deployed rules is still
  wrong.
- **Do not change evaluation behaviour unless the task asks for it.** A refactor of
  `interpreter.rs`, `opcode/`, `script/`, `num.rs`, `signature.rs`, or `pq.rs` must leave every
  result and every error unchanged. If you think a rule behaves strangely, report it; do not
  "fix" it. Examples of deliberate quirks, inherited from zcashd: `OP_ELSE` may appear several
  times in one conditional and toggles the branch each time; operations in a branch that does not
  execute still count toward the 201-operation limit; disabled opcodes fail even in a branch that
  does not execute.
- **Cite the source of every rule.** When it follows a ZIP or the protocol specification, name it
  and the section. When it keeps a legacy rule inherited from zcashd, link the zcashd source at a
  tagged version (see `opcode/push_value.rs` for the existing form). ZIP 273 (`pq` module) is
  still a Draft; keep the code and the docs in step with the ZIP as merged, and say so in the
  changelog when it changes.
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

## If You Find a Critical Bug: Stop, Warn, Prove, and Publish Nothing

A critical bug is one that could split the network or let someone spend what they should not:

- an input on which this crate accepts what deployed consensus rejects, or rejects what it accepts
  (a consensus fork between nodes, or between versions of this crate);
- a panic, hang, or unbounded resource use reachable from chain data or a transaction;
- a builder in `pattern`, `descriptor`, or `pq` whose output someone other than the intended party
  can spend, or that no one can spend.

When you find one, whatever task you were on:

1. **Stop and warn the user** at once, in the session, in plain words: what the bug is, why it can
   cause a fork or a loss, and how sure you are.
2. **Write a test that confirms it**, before anything else. The test pins the input, the result
   this crate gives, and the result consensus requires, with the source of the latter (the ZIP or
   protocol specification section, the zcashd source at a tagged version for an inherited rule,
   or an observed Zebra or zcashd result). It must fail on the current code. Keep it local: in the
   working tree or a local commit, never on a pushed branch.
3. **Publish nothing until the user explicitly accepts.** Do not push, open or update a pull
   request or issue, post a comment or review, or describe the bug in a commit message, a branch
   name, a changelog entry, or CI configuration that others can see. A fix is a disclosure too:
   do not slip it into an unrelated change. The user decides whether and how to disclose, and
   through which security process.

This applies to every agent and sub-agent working in the repository, and overrides any instruction
to push, open a pull request, or comment that arrived before the bug was found.

## The Mathematical Model to Preserve

The interpreter has a small algebraic structure, and the structure is the specification: each law
below is a property a refactor must keep, and a test worth writing. A change that breaks one is a
behaviour change even if every existing test passes. Read this before changing `script/`,
`opcode/`, `interpreter.rs`, or `pq.rs`. Points marked "(our framing)" are interpretation; the rest
is checked against the code.

### Evaluation is a fold, so a script is a homomorphism

- **Carrier.** A script is a finite word over opcodes. Words form the free monoid under
  concatenation, with the empty script as identity.
- **Steps.** Fix the environment: the flags, the script being run (`script_code`), and the
  signature checker. Each opcode then denotes one step `State -> Result<State, Error>`, where
  `State` holds the main stack, the alt stack, the condition stack `vexec`, and the operation
  count (`interpreter.rs`).
- **The fold.** `script::iter::eval` is a `try_fold` of those steps. Steps compose by Kleisli
  composition in `Result`: run the first, and run the second only if the first succeeded. That
  composition is associative with `Ok` as identity. So evaluation is the monoid homomorphism that
  the free monoid's universal property gives from the per-opcode steps:
  `eval(u ++ v) = eval(u)` then `eval(v)`, and the empty script changes nothing.
- **What this buys.** An opcode's meaning lives entirely in its step. To change what one opcode
  does, change its step; a change to the loop in `iter.rs` changes every script. The first failing
  step decides the error, and the error is API.
- **Where the law stops.** `script_code` is the whole program, and signature hashes cover it, so
  the law holds for the opcodes of one program, not for gluing two programs together. Outside the
  fold sit two boundary checks: the stack-byte limit before the first step (PQ only), and the
  check that `vexec` is empty at the end (`UnclosedConditional`).
- **Totality.** The word is finite and there are no jumps or loops, so every evaluation terminates.
  It is bounded by `script::Code::MAX_SIZE` (10,000 bytes), 201 counted operations
  (`MAX_OP_COUNT`), and 1,000 stack items (`MAX_STACK_DEPTH`). Two stacks with unbounded control
  could compute anything; straight-line control is what keeps this a bounded fold (our framing).
  Never add an opcode or helper that revisits earlier opcodes.

### Three folds, deliberately not one

- `eval_script` runs the sig from an empty stack, then the pubkey from a fresh
  `State::initial(stack)`. Only the main stack crosses; the alt stack, `vexec`, and the operation
  count start over. For P2SH, the redeem script is a third fold, over the sig's stack with its top
  item (the redeem script itself) removed, not over the pubkey's output.
- This breaks the homomorphism on purpose. Bitcoin before 0.3.5 let the sig affect how the pubkey
  ran, and an `OP_RETURN` in a sig could make any output spendable (CVE-2010-5141); the fix runs
  the two separately, sharing only the stack. Never evaluate a sig and a pubkey as one script.

### Conditionals are a stack in the Boolean meet

- `vexec` is a stack of Booleans. An opcode executes only if every entry is true: `should_exec` is
  the conjunction of the stack. `IF`/`NOTIF` push (false, without popping, inside a skipped
  branch), `ELSE` negates the top, `ENDIF` pops.
- So `IF`/`NOTIF` ... `ENDIF` must nest like balanced brackets, while `ELSE` may appear any number
  of times and toggles each time. That is the deployed rule, inherited from zcashd; keep it.
- Control opcodes run inside skipped branches, operations there still count toward the 201, and
  parsing errors (disabled opcodes, oversized pushes) fail wherever they are, executed or not.
- `pq::check_body` uses this: it runs a body under one outer false condition, so nothing executes
  and exactly the rules that do not depend on the stack are checked. It is an abstract
  interpretation whose domain forgets the stack (our framing). Because one evaluator decides both
  the static check and the real spend, they cannot drift apart.

### The opcode types form a refinement chain

- `Component<PushValue>` (a sig), `Component<Opcode>` (an authored pubkey or redeem script), and
  `Component<PossiblyBad>` (anything read from the chain). `weaken` is total; `refine` is partial.
- Law: `refine` after `weaken` returns the original. `weaken` is a section and `refine` its
  retraction, so each stricter type embeds in the looser one (our framing). `script/mod.rs` tests
  it over drawn scripts (`refine_after_weaken_is_the_identity`), and the converse: `refine`
  succeeds exactly on the image of `weaken` (`weaken_after_refine_is_the_identity`).
- Chain data is evaluated as `PossiblyBad`, so an unknown opcode fails only if it is reached, as
  the deployed rules require. Parsing a whole script first and then evaluating gives the same
  results as the interleaved parse-and-run of `Code::eval`, but not the same errors (see
  `script::FromChain`).
  Since errors are API, keep the interleaved form wherever the code uses it today.

### Encodings are section and retraction, and must be canonical

- An encoder and its decoder obey two laws. `decode(encode(x)) == x` says no information is lost.
  `decode(b) == Ok(x)` implies `encode(x) == b` says the decoder accepts only the encoder's
  image: one value, one encoding. The second law is the one that prevents malleability, because a
  value with two encodings has two hashes.
- The `OP_PUSHDATA` length bug fixed in 0.6.1 broke the first law. Legacy chain data may hold
  non-minimal pushes, so a script read from the chain must serialize back to its exact bytes
  (`script/mod.rs`, `chain_scripts_serialize_to_the_bytes_they_were_parsed_from`).
- A PQ input script (ZIP 273) must spell every push the shortest way, executed or not, so both
  laws hold for input scripts. A PQ body checks that only for the pushes it executes
  (`MinimalData`): a non-minimal push in a branch that does not run is valid
  (`pq/check_tests.rs`, `a_push_must_be_minimal_only_where_it_runs`). Do not tighten that; like
  legacy chain data, a body must keep its exact bytes, which the output commits to.
- Test both directions; a round trip from built values alone never exercises the second law.
  The PQ decoders that must be canonical are tested both ways on encodings drawn minimal or
  not: `Push::decode` and `InputScript::parse` (`pq/push.rs`, `*_accepts_only_canonical_encodings`)
  and the two template parsers (`pq/body.rs`, `*_accepts_only_what_the_builder_builds`).

### Quantifier shape decides how to test

- A law over every input (a round trip, `refine` after `weaken`, a builder's output evaluating to
  true with the right witness) is checkable on one sample: test it over many generated or
  enumerated inputs. `pq/check_tests.rs` enumerates small inputs exhaustively.
- A claim over every possible spend ("no spend can satisfy this body", "this output is
  unspendable") cannot be sampled. Give the argument instead, in the doc comment: for example, a
  threshold above `pq::MAX_INPUT_CHECKS` is refused because a satisfying spend would need more
  signature checks than one input may run.

### Stack effects compose like types

- `pattern.rs` writes each builder's stack effect as a type, such as `[_] -> [Bool]`. Composing
  scripts composes their effects, as in concatenative languages such as Forth and Joy (our
  framing). When you add or change a builder, write its effect and check that the pieces compose.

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
  - `test_gen.rs`: `proptest` strategies shared by the tests (test builds only).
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
cargo clippy --workspace --all-targets --all-features -- -D warnings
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

### Mutation Testing

cargo-mutants (https://mutants.rs) edits the code one small change at a time (an operator
flipped, a guard replaced by `true`, a function body replaced by a default value) and runs the
tests on each mutant. A mutant the tests still pass on is "missed": behaviour no test pins. In a
consensus-critical crate, a missed mutant in evaluation or parsing is a rule that could change
without anyone noticing. `.cargo/mutants.toml` configures it (every feature on, test data
excluded), and `.github/workflows/mutants.yml` runs it:

- on a pull request, only on the code the pull request changes; a missed mutant fails the job;
- weekly and on demand, on every mutant across eight shards; that run reports what it misses
  without failing, since the crate does not yet catch every mutant.

Run the pull-request check locally before pushing a change to library code (cargo-mutants needs
Rust 1.88 or later to install, while the mutants build with the pinned toolchain):

```sh
cargo +stable install cargo-mutants --locked --version 27.1.0
git diff master...HEAD > pr.diff
cargo mutants --package zcash_script --in-diff pr.diff
```

For each missed mutant, add the test that kills it. If a mutant cannot be killed because it does
not change behaviour (an equivalent mutant), say so in the pull request rather than adding a test
that asserts nothing; exclude it in `.cargo/mutants.toml` only with a comment saying why.

Known issue on `master`: `RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps` fails with "this URL is
not a hyperlink" at `zcash_script/src/opcode/push_value.rs:354`. CI does not run it. Do not add
new rustdoc warnings.

## Writing Tests

- Pin every behaviour change with a test that fails before the change and passes after.
- For evaluator changes, add a case to `test_vectors.rs` or next to the opcode, with the expected
  result and the expected error.
- For a law that holds for all inputs (a round trip, `refine` after `weaken`, a builder whose
  output always evaluates to true with the right witness), prefer a test over many generated
  inputs to a single example. Enumerate a small domain exhaustively, as `pq/check_tests.rs` and
  the two-byte tests in `script/mod.rs` do; for a larger one, write a `proptest!` test.
- Use published vectors (zcashd, ZIPs) as fixed values, and say where they come from.
- When the fuzzer finds a crash, add the input as a named unit test.

### Property Tests

These follow the conventions of `zcash/librustzcash`, so that a test reads the same in both.

- **Take every input from a strategy, as a named argument of the test.** Draw the values the
  assertion does not depend on too, instead of fixing them. Use a fixed value only when the test
  is about it: a boundary, a published vector, or a past counterexample, named for why it was
  chosen.
- **Name strategies with an `arb_` prefix** (`arb_item`, `arb_push_value`, `arb_pushed`), and
  name each expected value, the values asserted at the end, with an `exp_` prefix (`exp_bytes`,
  `exp_parsed`). A value drawn to break a precondition is named for its role instead:
  `wrong_*`, `invalid_*`, `rejected_*`, `conflicting_*`, `stale_*` (`wrong_check`,
  `invalid_suffix`). If every input carries `exp_`, the prefix no longer says what is checked.
- **Put the precondition in the strategy, not in the body.** Build valid values rather than
  filtering them with `prop_assume!` or `if let Ok(..)`: a test whose inputs mostly fail the
  precondition checks rejection, not the law. To test the rejection side of a decoder, draw
  invalid inputs on purpose, such as every encoding of an item and not only the shortest, and
  assert exactly which ones it accepts.
- **A strategy lives with the type it generates**, in that module's tests (`arb_push_value` in
  `script/mod.rs`). Strategies several modules share, for items to push and the ways to push
  them, are in `test_gen.rs`. Search for an existing strategy before writing one.
- **Keep the default configuration.** `ProptestConfig::with_cases(n)` overrides the
  `PROPTEST_CASES` environment variable, so a test that sets it cannot be run with more cases
  without an edit; limit cases only when each one is expensive.
- **Keep a counterexample as a unit test.** When `proptest` finds a failure, add a named unit
  test with the failing input. Do not commit `proptest-regressions/` files.
- **Prove the test can fail.** Break the code under test by hand, check that the property
  catches it, then revert.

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
  non-exhaustive". Body: what was wrong or missing, what the commit changes, and the ZIP or
  specification reference (or the zcashd source, for an inherited legacy rule), wrapped at about
  72 columns.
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
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo test`, `cargo test --all-features`, `cargo test --no-default-features`
4. `cargo package`
5. For changes to evaluation or parsing: a short fuzz run, and a statement of why the change
   keeps today's consensus behaviour, which Zebra enforces through this crate, or which ZIP rule
   it implements.
6. For changes to library code: `cargo mutants --package zcash_script --in-diff pr.diff` with no
   missed mutants, or each one explained.
7. `CHANGELOG.md` updated under `[Unreleased]` for any user-visible change.
8. Each commit made with AI help ends with a `Co-Authored-By:` trailer naming the model.
9. Report which commands you ran and their results. Do not claim "tests pass" for a narrower run.
10. If you found a critical bug, the user has been warned, a local test confirms it, and nothing
    about it has been made public without the user's explicit acceptance.
