//! Evaluation of the scripts that spend post-quantum (PQ) transparent outputs, as ZIP 273
//! ("Post-Quantum Transparent Protocol") specifies.
//!
//! The caller supplies the coin's commitment and the verifier. This module checks the script
//! against the commitment and runs it. Legacy parsers and evaluators keep their
//! existing limits.
//!
//! Only the push-only input may hold larger items, up to [`MAX_ARGUMENT_BYTES`] each, so that it
//! can carry PQ signatures. The script itself keeps the existing opcode parser, size limit and
//! shared execution loop.
//!
//! Unlike the legacy evaluator, this one requires a canonical input, because ZIP 248 leaves
//! the serialized input out of the transaction identifier and a third party could otherwise
//! edit someone else's spend and keep it valid:
//!
//! - every item the input pushes, and every push the script executes, uses its shortest
//!   encoding;
//! - every item read as a number is minimally encoded, so `1` has one spelling;
//! - `IF` and `NOTIF` take only an empty item or `0x01`, so a true `OP_1` cannot become
//!   `OP_2`, nor a false `OP_0` a pushed `0x00` or `0x80` (Bitcoin's `MINIMALIF`);
//! - execution ends with exactly one item on the stack.
//!
//! An item a script reads only for its truth elsewhere, through `VERIFY`, `IFDUP` or as the
//! final result, is not constrained; a script that takes such an item from its input
//! accepts every value of the same truth.
//!
//! A PQ script checks signatures only with opcodes of its own, which no legacy script
//! defines: [`OP_CHECKPQSIG`], [`OP_CHECKPQSIGVERIFY`] and [`OP_CHECKPQSIGADD`].
//! Their bytes are unknown opcodes to the legacy evaluator, which fails a script that
//! executes one. The legacy `CHECKSIG`, `CHECKSIGVERIFY`, `CHECKMULTISIG` and
//! `CHECKMULTISIGVERIFY` are invalid wherever they appear in a PQ script, executed or not,
//! so no opcode means one thing in a legacy script and another here.
//!
//! The 160-bit hash opcodes `RIPEMD160`, `SHA1` and `HASH160` are invalid wherever they
//! appear in a PQ script too. Generic attacks on a 160-bit hash find a collision in about
//! 2^80 evaluations, and Grover's algorithm finds a preimage in about 2^80 quantum
//! evaluations; for SHA-256, and for the 32-byte commitment, both are about 2^128. Practical
//! collisions are known for SHA-1. SHA extensions accelerate SHA-1 and SHA-256 but not
//! RIPEMD-160, which on such CPUs makes it the costliest of the three per byte hashed.
//! `SHA256` and `HASH256` remain. A hash lock that pairs with a
//! `HASH160` lock elsewhere can use `SHA256` of the same preimage: `HASH160(x)` is
//! `RIPEMD160(SHA256(x))`, so the other party can check that the two locks match from the
//! SHA-256 digest alone. Legacy scripts keep all three opcodes.
//!
//! Of the opcodes that copy stack items, a PQ script keeps only `DUP` and `IFDUP`, which
//! copies the top item only when it is true. `2DUP`, `3DUP`, `OVER`, `2OVER`, `PICK` and
//! `TUCK` are invalid wherever they appear in it, executed or not. None of the six ran in
//! any of the 164,332,016 transparent inputs of Zcash mainnet up to block 3,653,787, while
//! `DUP` copied only 33- and 65-byte items, almost always public keys for
//! pay-to-public-key-hash. Leaving them out keeps
//! the PQ interpreter's surface to what scripts use; a later network upgrade can allow one
//! when a script needs it. Legacy scripts keep all eight.
//!
//! The signature checks a spend may run are bounded by its size. A legacy script can check
//! one signature many times, by copying it or through the key trials of `CHECKMULTISIG`,
//! so the number of checks a block demands is not bounded by how many signatures fit in it.
//! Here:
//!
//! - `CHECKPQSIGADD` (Bitcoin's BIP 342 `CHECKSIGADD`) is the threshold primitive. A k-of-n
//!   gives every key its own slot, and each slot holds a signature or an empty item, so it
//!   runs exactly k checks for k signatures.
//! - A non-empty signature that fails makes the spend invalid; only an empty one is false.
//! - Every check run with a non-empty signature costs [`SchemeSizes::signature_bytes`] of the
//!   input, one signature's worth, and a spend whose checks cost more than its input is
//!   invalid. An honest check is paid for by its own signature; a copy is a check with no
//!   bytes behind it. So a block can never demand more checks than its size divided by the
//!   signature size, however its scripts are written.
//! - `DUP` and `IFDUP` take an item of at most 520 bytes, the legacy limit on a stack
//!   element. A PQ input may push items up to [`MAX_ARGUMENT_BYTES`]. Each round of
//!   `DUP SHA256 DROP` hashes at most 520 bytes because `DUP` rejects a larger item before
//!   copying it. `IFDUP` rejects a larger item whether or not it is true, so it neither
//!   copies one nor scans one for its truth.
//! - `SHA256`, `HASH256`, `EQUAL`, `EQUALVERIFY` and `VERIFY` read only items of at most
//!   520 bytes too, since a script has no need to hash, compare or test the truth of a
//!   signature-size argument. `SIZE` takes any item, because it reads only its length.
//! - `SWAP`, `ROT`, `2SWAP`, `2ROT` and `ROLL` reorder only items of at most 520 bytes:
//!   every item whose position they change is bounded. For `ROLL n` that is the `n + 1`
//!   items under `n`, or none for `0 ROLL`, which moves nothing. Scripts such as
//!   Lightning's HTLCs reorder keys, preimages, numbers and empty items, all far smaller.
//!   A signature-size argument keeps its place: a PQ check can consume it, and it can be
//!   dropped, moved to the alternate stack and back in order, have its length read, or be
//!   left as the final result, but not copied, hashed, compared, reordered or tested for
//!   truth by an opcode. The final result is the one exception to the 520-byte bound: its
//!   truth is checked once per input, over at most one argument the input already pays
//!   for, so it cannot be repeated the way an opcode can.
//! - No input runs more than [`MAX_INPUT_CHECKS`] such checks, however large it is. Legacy
//!   consensus caps a `CHECKMULTISIG` threshold at twenty keys; a PQ script has no such
//!   opcode, so the cap is on the input. It also bounds how many checks one input runs in
//!   sequence, and so how much of a block's verification it can keep from running in
//!   parallel.
//!
//! ## How a spend runs
//!
//! The caller first finds the script with [`SpendingInput::scan`]. [`eval_script`] checks it
//! against the coin's commitment, then runs it on the shared legacy interpreter, with the PQ
//! rules added around it:
//!
//! 1. `parse_input_stack` reads the input's pushes onto the starting stack, refusing
//!    anything that is not a push in its shortest encoding.
//! 2. The shared parser decodes each opcode of the script, and
//!    `PqInstruction::from_parsed_opcode` gives it its PQ meaning: the unknown bytes `0xba`
//!    to `0xbc` become PQ checks ([`CheckOpcode`]), the legacy signature checks, the
//!    160-bit hashes and the copy opcodes other than `DUP` and `IFDUP` are refused
//!    (`reject_legacy_signature_checks`, `reject_160_bit_hashes`, `reject_copy_opcodes`),
//!    and every other opcode keeps its legacy meaning.
//! 3. The shared evaluation loop runs those instructions. A PQ check goes to
//!    `BudgetedChecker`, which charges it to the spend's `CheckBudget` and requires
//!    the scheme's [`SchemeSizes`] before the caller's
//!    [`SignatureChecker`] does the cryptography. An executed `IF` or `NOTIF` must take an
//!    empty item or `0x01` (`reject_non_minimal_if_argument`).
//! 4. The spend is valid only if exactly one item is left, and it is true.

use alloc::vec::Vec;
use core::{cell::Cell, num::NonZeroUsize};

use crate::{
    interpreter::{self, Flags, Stack},
    num,
    opcode::{self, Bad, Control, Operation, PossiblyBad},
    script, signature, Opcode,
};

mod body;
mod push;

pub use body::{
    parse_single_key_body, parse_threshold_body, single_key_body, threshold_body, BodyError,
    BodyParseError, ThresholdBody,
};
pub use push::{InputScript, InputScriptError, Push, PushError};

/// `OP_CHECKPQSIG` `(sig pubkey -- bool)`: checks a PQ signature, pushing whether it signed.
///
/// A failure at any of the three PQ checking opcodes names the opcode as
/// [`Bad::Unknown`] holding its byte, since only PQ scripts define it.
///
/// Only PQ scripts define it. Legacy scripts decode it as an unknown opcode, which fails
/// when executed.
pub const OP_CHECKPQSIG: u8 = 0xba;
/// `OP_CHECKPQSIGVERIFY` `(sig pubkey --)`: [`OP_CHECKPQSIG`], then fails unless it
/// signed.
///
/// Only PQ scripts define it; legacy scripts decode it as an unknown opcode.
pub const OP_CHECKPQSIGVERIFY: u8 = 0xbb;
/// `OP_CHECKPQSIGADD` `(sig n pubkey -- n')`: checks a PQ signature and adds one to `n` when
/// it signed, as Bitcoin's BIP 342 `CHECKSIGADD` does.
///
/// Only PQ scripts define it; legacy scripts decode it as an unknown opcode.
pub const OP_CHECKPQSIGADD: u8 = 0xbc;

/// The largest input script, including all arguments and the final pushed body.
/// It fits twenty Bonsai signature pushes and a maximum-size body, or twenty-two
/// pushes with a smaller body. [`MAX_INPUT_CHECKS`] still limits checks to twenty.
pub const MAX_INPUT_SCRIPT_BYTES: usize = 170 * 1024;
/// One Bonsai signature, the largest argument an input script may push.
pub const MAX_ARGUMENT_BYTES: usize = 7_812;
/// Combined primary and alternate stack payload bytes, checked before the first opcode and
/// after every opcode.
pub const MAX_STACK_BYTES: usize = 1024 * 1024;
/// The longest item an executed `DUP` or `IFDUP` may take: the legacy limit on a stack
/// element.
const MAX_DUP_BYTES: usize = opcode::push_value::LargeValue::MAX_SIZE;
/// The longest item an executed `SHA256`, `HASH256`, `EQUAL`, `EQUALVERIFY` or `VERIFY` may
/// read, or `SWAP`, `ROT`, `2SWAP`, `2ROT` or `ROLL` may reorder: the legacy limit on a
/// stack element.
const MAX_OPERAND_BYTES: usize = opcode::push_value::LargeValue::MAX_SIZE;
/// The largest body, the script an output commits to. It keeps the existing script-size
/// bound.
pub const MAX_BODY_BYTES: usize = script::Code::MAX_SIZE;
/// The most checks with a non-empty signature one input may run, whatever its size.
pub const MAX_INPUT_CHECKS: usize = 20;
/// The most items an input script may push, its body included: the stack-depth limit that
/// legacy scripts share.
pub const MAX_INPUT_PUSHES: usize = interpreter::MAX_STACK_DEPTH;

/// The legacy flags a PQ script runs under, the same for every spend. Locktimes have to mean
/// what they say, and numbers and the script's own pushes have one encoding each. Every other
/// legacy flag is either specific to ECDSA or multisig, relay policy, or a rule this
/// evaluator already applies unconditionally.
const PQ_FLAGS: Flags = Flags::CHECKLOCKTIMEVERIFY.union(Flags::MinimalData);

/// Failure before or during PQ script execution.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The input script exceeds [`MAX_INPUT_SCRIPT_BYTES`].
    #[error("PQ input exceeds {MAX_INPUT_SCRIPT_BYTES} bytes")]
    InputSize,
    /// A declared pushed item exceeds the bound, before allocating its payload.
    #[error("PQ push exceeds {MAX_ARGUMENT_BYTES} bytes")]
    PushSize,
    /// A pushed item is encoded with a longer push than its payload needs.
    #[error("PQ input push is not minimally encoded")]
    PushEncoding,
    /// A push length or payload runs past the end of the input.
    #[error("truncated PQ input push")]
    TruncatedPush,
    /// The input contains an instruction other than a push.
    #[error("PQ input must be push-only")]
    NotPushOnly,
    /// The input script pushes nothing, so it has no body.
    #[error("PQ input script has no push")]
    MissingBody,
    /// The body the input reveals is not the one the coin commits to.
    #[error("PQ body does not match the coin's commitment")]
    Commitment,
    /// Existing script parsing or execution rules rejected the spending program.
    #[error("spending script failed: {0}")]
    Script(#[from] script::Error),
}

/// The sizes a PQ signature scheme fixes, which the evaluator enforces at every check.
///
/// The output names the scheme, so the caller supplies these alongside the scheme's
/// [`SignatureChecker`]; no script bytes can select them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeSizes {
    /// `PublicKeyBytes`: the size of every key a check is given, whether or not it signs.
    pub public_key_bytes: usize,
    /// `SignatureBytes`: the size of a signature. It is also what each check costs in the
    /// input's bytes.
    pub signature_bytes: NonZeroUsize,
}

impl SchemeSizes {
    /// The sizes of a scheme whose keys are `public_key_bytes` long and whose signatures are
    /// `signature_bytes` long, or `None` if `signature_bytes` is 0.
    ///
    /// It is `const`, so a scheme can name its sizes in a constant.
    pub const fn new(public_key_bytes: usize, signature_bytes: usize) -> Option<Self> {
        match NonZeroUsize::new(signature_bytes) {
            Some(signature_bytes) => Some(Self {
                public_key_bytes,
                signature_bytes,
            }),
            None => None,
        }
    }
}

/// Checks the signatures and absolute locktimes of a PQ spend.
///
/// The PQ evaluator calls [`SignatureChecker::check_signature`] for [`OP_CHECKPQSIG`],
/// [`OP_CHECKPQSIGVERIFY`] and [`OP_CHECKPQSIGADD`] only, and
/// [`SignatureChecker::check_lock_time`] for `CHECKLOCKTIMEVERIFY`. No PQ opcode reaches the
/// legacy [`interpreter::SignatureChecker`]'s signature check.
pub trait SignatureChecker {
    /// Checks `signature` against `public_key` for the input being spent.
    ///
    /// The evaluator calls this only for a non-empty signature, once it has applied every
    /// other rule of the check. It has charged the check to the input's budget, and required
    /// `public_key` to be [`SchemeSizes::public_key_bytes`] long and `signature` to be
    /// [`SchemeSizes::signature_bytes`] long, so only the cryptography is left. A PQ
    /// signature carries no hash type byte.
    ///
    /// Under ZIP 273 ("Signed message"), an implementation verifies `signature` with the
    /// scheme, passing two byte strings: the input's ZIP 248 signature digest as the message,
    /// and the 6-byte ASCII string `ZcashT` as the context, the same on every network and for
    /// every format and scheme. The digest commits to the spent coin, its commitment included,
    /// so the body is not passed here.
    ///
    /// An empty `signature` is how a key declines to sign. The evaluator decides that one
    /// alone, with no cryptography, as false for a well-formed key.
    ///
    /// The evaluator aborts the spend with [`interpreter::Error::PqNullFail`] when this
    /// returns false, and any `Err` aborts it too.
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, interpreter::Error>;

    /// Returns whether the spending transaction satisfies a `CHECKLOCKTIMEVERIFY` argument of
    /// `lock_time`: the transaction's lock time is of the same kind (height or time) and at
    /// least `lock_time`, and the input is not final. This is the rule the legacy
    /// `CallbackTransactionSignatureChecker` applies.
    fn check_lock_time(&self, lock_time: i64) -> bool;
}

/// Accepts no signature and no locktime, like its legacy namesake. Test-only, because a
/// scheme's checker must do real cryptography.
#[cfg(test)]
impl SignatureChecker for interpreter::NullSignatureChecker {
    fn check_signature(&self, _: &[u8], _: &[u8]) -> Result<bool, interpreter::Error> {
        Ok(false)
    }

    fn check_lock_time(&self, _: i64) -> bool {
        false
    }
}

/// The signature checks a spend may run: one per signature's worth of its input script, and
/// never more than [`MAX_INPUT_CHECKS`].
///
/// Only checks given a non-empty signature are charged; an empty one runs no cryptography.
/// The bytes counted are the whole input script, arguments and body, without its length
/// prefix, so a spend can raise its budget only by carrying bytes, at the same rate a real
/// signature would. That is what bounds a block's checks by its size, whatever its scripts do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CheckBudget {
    max_checks: usize,
}

impl CheckBudget {
    /// The budget of an input script of `input_bytes`, where each check costs
    /// `signature_bytes`, capped at [`MAX_INPUT_CHECKS`].
    const fn new(input_bytes: usize, signature_bytes: NonZeroUsize) -> Self {
        let by_size = input_bytes / signature_bytes.get();
        Self {
            max_checks: if by_size < MAX_INPUT_CHECKS {
                by_size
            } else {
                MAX_INPUT_CHECKS
            },
        }
    }

    /// The most checks with a non-empty signature a spend under this budget may run.
    const fn max_checks(&self) -> usize {
        self.max_checks
    }
}

/// The caller's [`SignatureChecker`], wrapped with the rules every PQ check opcode
/// shares: a non-empty signature is charged to the spend's budget before any cryptography
/// runs, must have the scheme's sizes, and must then be valid.
struct BudgetedChecker<'a> {
    /// The checker the caller supplied, which does the cryptography and the locktime.
    caller_checker: &'a dyn SignatureChecker,
    /// The sizes of the caller's scheme, which every key and signature must have.
    sizes: SchemeSizes,
    /// How many more checks with a non-empty signature this spend may run.
    checks_left: Cell<usize>,
}

impl BudgetedChecker<'_> {
    /// Checks one signature for a PQ check opcode, returning whether the key signed.
    ///
    /// An empty `signature` is the key declining to sign: it is free and returns false, once
    /// the key has the scheme's size. A non-empty one is charged to the budget, must have
    /// the scheme's sizes, and aborts the spend if it does not verify, so for a non-empty
    /// signature the only result is `true`.
    ///
    /// The size checks are here rather than in the caller's checker because a checker that
    /// skipped them would still be consistent with itself, but not with the ZIP: one that
    /// returned false for every empty signature would let any key decline.
    fn charge_and_check(
        &self,
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, interpreter::Error> {
        if signature.is_empty() {
            return self.check_public_key_size(public_key).map(|()| false);
        }
        // Charge first, so a check over budget never reaches the cryptography.
        let checks_left = self
            .checks_left
            .get()
            .checked_sub(1)
            .ok_or(interpreter::Error::PqCheckBudget)?;
        self.checks_left.set(checks_left);
        self.check_public_key_size(public_key)?;
        if signature.len() != self.sizes.signature_bytes.get() {
            Err(interpreter::Error::PqSignatureSize)
        } else if self.caller_checker.check_signature(signature, public_key)? {
            Ok(true)
        } else {
            Err(interpreter::Error::PqNullFail)
        }
    }

    /// Fails unless `public_key` is the scheme's size, whether or not it signs.
    fn check_public_key_size(&self, public_key: &[u8]) -> Result<(), interpreter::Error> {
        if public_key.len() == self.sizes.public_key_bytes {
            Ok(())
        } else {
            Err(interpreter::Error::PubKeyType)
        }
    }
}

/// What the shared opcodes see: the caller's locktime check, and no signature check at all.
impl interpreter::SignatureChecker for BudgetedChecker<'_> {
    /// Never true. A PQ script has no opcode that reaches it, since the legacy checking
    /// opcodes are refused before evaluation; a path that did would fail rather than run a
    /// check outside the budget.
    fn check_sig(&self, _: &signature::Decoded, _: &[u8], _: &script::Code) -> bool {
        false
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.caller_checker.check_lock_time(lock_time)
    }
}

/// One of the three signature-checking opcodes only PQ scripts define, `0xba` to `0xbc`.
///
/// The opcode tables don't include these, so the shared parser decodes each as
/// [`Bad::Unknown`] holding its byte, in a PQ script as in a legacy one. This type names them:
/// [`CheckOpcode::from_opcode`] recognizes one among parsed opcodes, and
/// `PossiblyBad::from` gives the opcode to build a [`script::Component`] with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckOpcode {
    /// [`OP_CHECKPQSIG`].
    Sig,
    /// [`OP_CHECKPQSIGVERIFY`].
    SigVerify,
    /// [`OP_CHECKPQSIGADD`].
    SigAdd,
}

impl CheckOpcode {
    /// The PQ check opcode `byte` encodes, if any.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            OP_CHECKPQSIG => Some(Self::Sig),
            OP_CHECKPQSIGVERIFY => Some(Self::SigVerify),
            OP_CHECKPQSIGADD => Some(Self::SigAdd),
            _ => None,
        }
    }

    /// The PQ check opcode a parsed opcode is, if any: the [`Bad::Unknown`] opcode holding
    /// its byte.
    pub fn from_opcode(op: &PossiblyBad) -> Option<Self> {
        match op {
            PossiblyBad::Bad(Bad::Unknown(byte)) => Self::from_byte(*byte),
            _ => None,
        }
    }

    /// The opcode's byte.
    pub fn byte(self) -> u8 {
        match self {
            Self::Sig => OP_CHECKPQSIG,
            Self::SigVerify => OP_CHECKPQSIGVERIFY,
            Self::SigAdd => OP_CHECKPQSIGADD,
        }
    }

    /// Pops this opcode's arguments from `stack`, checks the signature with `checker`, and
    /// pushes the result.
    ///
    /// An empty signature is false and runs no cryptography. A non-empty one has to be
    /// valid, as [`BudgetedChecker`] enforces, so `CHECKPQSIGADD`'s count is exactly the number of
    /// signatures supplied. Its `n` is a minimally encoded number of at most four bytes.
    fn run_on_stack(
        self,
        checker: &BudgetedChecker<'_>,
        stack: &mut Stack<Vec<u8>>,
    ) -> Result<(), interpreter::Error> {
        match self {
            // (sig pubkey -- bool) and (sig pubkey --)
            Self::Sig | Self::SigVerify => {
                let public_key = stack.pop()?;
                let signature = stack.pop()?;
                let signed = checker.charge_and_check(&signature, &public_key)?;
                if self == Self::Sig {
                    stack.push(if signed { alloc::vec![1] } else { Vec::new() });
                    Ok(())
                } else if signed {
                    Ok(())
                } else {
                    Err(interpreter::Error::Verify)
                }
            }
            // (sig n pubkey -- n')
            Self::SigAdd => {
                stack.check_len(3)?;
                let public_key = stack.pop()?;
                let count = num::parse(&stack.pop()?, true, None)?;
                let signature = stack.pop()?;
                let signed = checker.charge_and_check(&signature, &public_key)?;
                stack.push(num::serialize(count + i64::from(signed)));
                Ok(())
            }
        }
    }
}

/// An instruction of a PQ script: an opcode with its legacy meaning, or a PQ signature
/// check bound to the spend's budgeted checker.
///
/// [`PqInstruction::from_parsed_opcode`] builds one from each opcode the shared parser
/// decodes, and the shared evaluation loop runs it as a [`script::iter::Instruction`].
/// Mapping here leaves the opcode tables and legacy decoding unchanged: `0xba` to `0xbc`
/// stay unknown opcodes everywhere else.
#[derive(Clone)]
enum PqInstruction<'a> {
    /// An opcode a PQ script shares with legacy scripts, run with its legacy meaning.
    SharedOpcode(PossiblyBad),
    /// A PQ signature check, charged to and checked by the spend's checker.
    PqCheck(CheckOpcode, &'a BudgetedChecker<'a>),
}

impl<'a> PqInstruction<'a> {
    /// Gives an opcode decoded by the shared parser its meaning in a PQ script.
    ///
    /// The bytes `0xba` to `0xbc`, which the shared parser decodes as unknown opcodes,
    /// become PQ checks bound to `checker`. The legacy signature checks, the 160-bit hashes
    /// and the copy opcodes other than `DUP` and `IFDUP` are refused. Every other opcode
    /// keeps its legacy meaning; other unknown bytes still fail when executed.
    fn from_parsed_opcode(
        op: PossiblyBad,
        checker: &'a BudgetedChecker<'a>,
    ) -> Result<Self, script::Error> {
        match CheckOpcode::from_opcode(&op) {
            Some(check) => Ok(Self::PqCheck(check, checker)),
            None => reject_refused_opcodes(op).map(Self::SharedOpcode),
        }
    }
}

/// Refuses every opcode that is invalid anywhere in a PQ script, executed or not, and
/// returns every other opcode unchanged. The bytes of the PQ checks are unknown opcodes to
/// the shared parser, so they pass through.
fn reject_refused_opcodes(op: PossiblyBad) -> Result<PossiblyBad, script::Error> {
    reject_legacy_signature_checks(op)
        .and_then(reject_160_bit_hashes)
        .and_then(reject_copy_opcodes)
}

/// Refuses a body that no spend could execute, whatever its arguments:
///
/// - one longer than [`MAX_BODY_BYTES`];
/// - one the shared parser cannot read, or that holds a disabled opcode;
/// - one holding an opcode refused anywhere in a PQ script: a legacy signature check, a
///   160-bit hash, or a copy opcode other than `DUP` and `IFDUP`;
/// - one holding `VERIF` or `VERNOTIF`, which fail even in a branch that does not run;
/// - one with more than 201 operations, which count whether or not they run;
/// - one whose `IF`, `NOTIF`, `ELSE` and `ENDIF` do not balance.
///
/// It runs the body with every opcode in a branch that does not execute, so it applies the
/// rules a spend applies there and nothing that depends on the arguments. Every spend of a
/// body it refuses fails, so a wallet should check a body with this before committing an
/// output to it. A body this accepts may still be unsatisfiable.
pub fn check_body(program: &script::Code) -> Result<(), Error> {
    if program.0.len() > MAX_BODY_BYTES {
        Err(script::Error::ScriptSize(Some(program.0.len())).into())
    } else {
        run_unexecuted(program).map_err(Error::from)
    }
}

/// A [`SignatureChecker`] for [`check_body`], which runs nothing that could reach one.
struct NeverAsked;

impl SignatureChecker for NeverAsked {
    fn check_signature(&self, _: &[u8], _: &[u8]) -> Result<bool, interpreter::Error> {
        Ok(false)
    }

    fn check_lock_time(&self, _: i64) -> bool {
        false
    }
}

/// Runs `program` as the body of a spend would run, but inside a branch that does not
/// execute: under an outer false condition that no opcode of the body may close.
///
/// So each opcode meets exactly the rules it meets in a skipped branch of a real spend, and
/// none that depends on the stack. An `ELSE` or `ENDIF` that would reach the outer condition
/// is unbalanced in the body itself, and is reported as a spend reports it.
fn run_unexecuted(program: &script::Code) -> Result<(), script::Error> {
    let checker = BudgetedChecker {
        caller_checker: &NeverAsked,
        sizes: SchemeSizes {
            public_key_bytes: 0,
            signature_bytes: NonZeroUsize::MIN,
        },
        checks_left: Cell::new(0),
    };
    let mut skipping = interpreter::State::initial(Stack::new());
    skipping.vexec.push(false);
    program
        .parse()
        .try_fold(skipping, |state, parsed| {
            parsed
                .map_err(script::Error::Opcode)
                .and_then(|op| PqInstruction::from_parsed_opcode(op, &checker))
                .and_then(|instruction| {
                    let closes_the_outer_condition = state.vexec.len() == 1
                        && matches!(
                            instruction,
                            PqInstruction::SharedOpcode(PossiblyBad::Good(Opcode::Control(
                                Control::OP_ELSE | Control::OP_ENDIF
                            )))
                        );
                    if closes_the_outer_condition {
                        Err(interpreter::Error::UnbalancedConditional)
                    } else {
                        script::iter::Instruction::eval(
                            &instruction,
                            PQ_FLAGS,
                            program,
                            &checker,
                            state,
                        )
                    }
                    .map_err(|e| script::Error::Interpreter(Some(instruction.into()), e))
                })
        })
        .and_then(|state| match state.vexec.len() {
            1 => Ok(()),
            n => Err(script::Error::UnclosedConditional(n - 1)),
        })
}

/// Refuses the legacy signature-checking opcodes, which are invalid anywhere in a PQ
/// script, executed or not, and returns every other opcode unchanged.
///
/// A PQ script checks signatures only with the PQ check opcodes, so no opcode means one
/// thing in a legacy script and another here, and a PQ coin has no path to an ECDSA check.
fn reject_legacy_signature_checks(op: PossiblyBad) -> Result<PossiblyBad, script::Error> {
    match op {
        PossiblyBad::Good(Opcode::Operation(
            Operation::OP_CHECKSIG | Operation::OP_CHECKSIGVERIFY,
        )) => Err(script::Error::Interpreter(
            Some(op),
            interpreter::Error::PqLegacyCheckSig,
        )),
        PossiblyBad::Good(Opcode::Operation(
            Operation::OP_CHECKMULTISIG | Operation::OP_CHECKMULTISIGVERIFY,
        )) => Err(script::Error::Interpreter(
            Some(op),
            interpreter::Error::PqMultisig,
        )),
        op => Ok(op),
    }
}

/// Refuses the 160-bit hash opcodes `RIPEMD160`, `SHA1` and `HASH160`, which are invalid
/// anywhere in a PQ script, executed or not, and returns every other opcode unchanged.
///
/// A 160-bit hash gives a lock about 2^80 resistance to collisions and to a quantum preimage
/// search, against about 2^128 for the 32-byte commitment. `SHA256` and `HASH256` remain.
fn reject_160_bit_hashes(op: PossiblyBad) -> Result<PossiblyBad, script::Error> {
    match op {
        PossiblyBad::Good(Opcode::Operation(
            Operation::OP_RIPEMD160 | Operation::OP_SHA1 | Operation::OP_HASH160,
        )) => Err(script::Error::Interpreter(
            Some(op),
            interpreter::Error::Pq160BitHash,
        )),
        op => Ok(op),
    }
}

/// Refuses the copy opcodes other than `DUP` and `IFDUP` (`2DUP`, `3DUP`, `OVER`, `2OVER`,
/// `PICK` and `TUCK`), which are invalid anywhere in a PQ script, executed or not, and
/// returns every other opcode unchanged.
///
/// No transparent input of Zcash mainnet up to block 3,653,787 ran any of them; `DUP` and
/// `IFDUP` remain.
fn reject_copy_opcodes(op: PossiblyBad) -> Result<PossiblyBad, script::Error> {
    match op {
        PossiblyBad::Good(Opcode::Operation(
            Operation::OP_2DUP
            | Operation::OP_3DUP
            | Operation::OP_OVER
            | Operation::OP_2OVER
            | Operation::OP_PICK
            | Operation::OP_TUCK,
        )) => Err(script::Error::Interpreter(
            Some(op),
            interpreter::Error::PqCopyOpcode,
        )),
        op => Ok(op),
    }
}

/// Fails an executed `DUP` or `IFDUP` whose top item is longer than [`MAX_DUP_BYTES`], so a
/// script copies no more than a legacy script could. `IFDUP` fails on such an item even
/// when it is false and would not be copied. A skipped one reads nothing and passes.
fn reject_long_dup(state: &interpreter::State) -> Result<(), interpreter::Error> {
    if interpreter::should_exec(&state.vexec)
        && state
            .stack
            .rget(0)
            .is_ok_and(|top| top.len() > MAX_DUP_BYTES)
    {
        return Err(interpreter::Error::PqDupSize);
    }
    Ok(())
}

/// How many items from the top of the stack `operation` reads or reorders whose length
/// [`MAX_OPERAND_BYTES`] bounds: one for `SHA256`, `HASH256` and `VERIFY`, two for `EQUAL`,
/// `EQUALVERIFY` and `SWAP`, three for `ROT`, four for `2SWAP`, six for `2ROT`, and none for
/// every other opcode. A reorder counts every item whose position it changes.
fn bounded_operands(operation: Operation) -> usize {
    match operation {
        Operation::OP_SHA256 | Operation::OP_HASH256 | Operation::OP_VERIFY => 1,
        Operation::OP_EQUAL | Operation::OP_EQUALVERIFY | Operation::OP_SWAP => 2,
        Operation::OP_ROT => 3,
        Operation::OP_2SWAP => 4,
        Operation::OP_2ROT => 6,
        _ => 0,
    }
}

/// Fails an executed opcode when any of the top `count` items is longer than
/// [`MAX_OPERAND_BYTES`]. Missing items are left for the opcode to report, and a skipped
/// opcode reads nothing and passes.
fn reject_long_operands(
    state: &interpreter::State,
    count: usize,
) -> Result<(), interpreter::Error> {
    if interpreter::should_exec(&state.vexec)
        && (0..count).any(|i| {
            state
                .stack
                .rget(i)
                .is_ok_and(|item| item.len() > MAX_OPERAND_BYTES)
        })
    {
        return Err(interpreter::Error::PqOperandSize);
    }
    Ok(())
}

/// Fails an executed `ROLL` when any item whose position it changes is longer than
/// [`MAX_OPERAND_BYTES`]. For `n` of one or more, `ROLL n` lifts the item `n` deep under its
/// argument and moves the `n` items above it down one, so all `n + 1` are bounded: it can
/// neither lift a signature-size item nor move other items past one. `0 ROLL` moves nothing,
/// so it checks nothing. An argument that is not a minimally encoded depth within the stack
/// is left for `ROLL` to report, and a skipped `ROLL` passes.
fn reject_long_roll(state: &interpreter::State) -> Result<(), interpreter::Error> {
    if !interpreter::should_exec(&state.vexec) {
        return Ok(());
    }
    let Some(depth) = state
        .stack
        .rget(0)
        .ok()
        .and_then(|argument| num::parse(argument, true, None).ok())
        .and_then(|depth| usize::try_from(depth).ok())
        .filter(|depth| state.stack.rget(depth.saturating_add(1)).is_ok())
    else {
        return Ok(());
    };
    if depth > 0
        && (1..=depth + 1).any(|i| {
            state
                .stack
                .rget(i)
                .is_ok_and(|item| item.len() > MAX_OPERAND_BYTES)
        })
    {
        return Err(interpreter::Error::PqOperandSize);
    }
    Ok(())
}

/// Fails an executed `IF` or `NOTIF` whose argument is anything but an empty item or
/// `0x01` (Bitcoin's `MINIMALIF`), so a third party cannot swap the spender's branch choice
/// for another value of the same truth.
///
/// An `IF` in a branch that does not execute reads nothing, and a missing argument is the
/// shared evaluator's error to report.
fn reject_non_minimal_if_argument(state: &interpreter::State) -> Result<(), interpreter::Error> {
    if interpreter::should_exec(&state.vexec)
        && state
            .stack
            .rget(0)
            .is_ok_and(|argument| !matches!(argument.as_slice(), [] | [1]))
    {
        return Err(interpreter::Error::PqMinimalIf);
    }
    Ok(())
}

impl From<CheckOpcode> for u8 {
    fn from(check: CheckOpcode) -> Self {
        check.byte()
    }
}

/// The opcode as the shared parser decodes it, [`Bad::Unknown`] holding its byte.
impl From<CheckOpcode> for PossiblyBad {
    fn from(check: CheckOpcode) -> Self {
        PossiblyBad::Bad(Bad::Unknown(check.byte()))
    }
}

impl From<PqInstruction<'_>> for PossiblyBad {
    fn from(instruction: PqInstruction<'_>) -> Self {
        match instruction {
            PqInstruction::SharedOpcode(op) => op,
            PqInstruction::PqCheck(check, _) => check.into(),
        }
    }
}

impl script::iter::Instruction for PqInstruction<'_> {
    fn eval(
        &self,
        flags: Flags,
        script: &script::Code,
        checker: &dyn interpreter::SignatureChecker,
        mut state: interpreter::State,
    ) -> Result<interpreter::State, interpreter::Error> {
        match self {
            Self::SharedOpcode(
                op @ PossiblyBad::Good(Opcode::Control(Control::OP_IF | Control::OP_NOTIF)),
            ) => {
                reject_non_minimal_if_argument(&state)?;
                opcode::Evaluable::eval(op, flags, script, checker, state)
            }
            Self::SharedOpcode(
                op @ PossiblyBad::Good(Opcode::Operation(Operation::OP_DUP | Operation::OP_IFDUP)),
            ) => {
                reject_long_dup(&state)?;
                opcode::Evaluable::eval(op, flags, script, checker, state)
            }
            Self::SharedOpcode(op @ PossiblyBad::Good(Opcode::Operation(Operation::OP_ROLL))) => {
                reject_long_roll(&state)?;
                opcode::Evaluable::eval(op, flags, script, checker, state)
            }
            Self::SharedOpcode(op @ PossiblyBad::Good(Opcode::Operation(operation)))
                if bounded_operands(*operation) > 0 =>
            {
                reject_long_operands(&state, bounded_operands(*operation))?;
                opcode::Evaluable::eval(op, flags, script, checker, state)
            }
            Self::SharedOpcode(op) => opcode::Evaluable::eval(op, flags, script, checker, state),
            Self::PqCheck(check, budgeted_checker) => {
                // An operation like any other, counted whether or not its branch executes.
                state.increment_op_count(1)?;
                if interpreter::should_exec(&state.vexec) {
                    check.run_on_stack(budgeted_checker, &mut state.stack)?;
                }
                Ok(state)
            }
        }
    }
}

/// Counts the signature checks a PQ script can run: every `CHECKPQSIG`, `CHECKPQSIGVERIFY`
/// and `CHECKPQSIGADD`, in every branch.
///
/// Scripts have no loops, and a PQ script has no other checking opcode, so each of these
/// runs at most once and this is an upper bound, not an estimate. The legacy counter reads
/// these bytes as unknown opcodes and counts nothing for them, so it must not be used for a
/// PQ script.
///
/// As in the legacy counter, a disabled opcode or a push over the 520-byte limit is read past,
/// and counting stops only where parsing does, at a push that runs past the end of the
/// script. A script with any of these cannot be spent, so a valid block's count never depends
/// on them.
fn signature_check_count(program: &script::Code) -> u32 {
    let mut count = 0;
    for instruction in program.parse() {
        match instruction {
            Ok(op) if CheckOpcode::from_opcode(&op).is_some() => count += 1,
            Ok(_) | Err(opcode::Error::Disabled(_) | opcode::Error::PushSize(_)) => {}
            Err(opcode::Error::Read { .. }) => break,
        }
    }
    count
}

// Large pushes borrow their payload; small integer opcodes store one decoded byte.
// Scanning never allocates an argument stack or copies pushed payloads.
enum PushedValue<'a> {
    Bytes(&'a [u8]),
    Small(u8),
}

impl PushedValue<'_> {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Small(value) => core::slice::from_ref(value),
        }
    }
}

fn read_push(mut bytes: &[u8], limit: usize) -> Result<(PushedValue<'_>, &[u8]), Error> {
    let (&opcode, rest) = bytes.split_first().ok_or(Error::TruncatedPush)?;
    bytes = rest;
    let value = match opcode {
        0x00 => PushedValue::Bytes(&[]),
        0x4f => PushedValue::Small(0x81),
        0x51..=0x60 => PushedValue::Small(opcode - 0x50),
        0x01..=0x4e => {
            let length = match opcode {
                0x01..=0x4b => usize::from(opcode),
                _ => {
                    let width = match opcode {
                        0x4c => 1,
                        0x4d => 2,
                        _ => 4,
                    };
                    let (prefix, rest) =
                        bytes.split_at_checked(width).ok_or(Error::TruncatedPush)?;
                    bytes = rest;
                    let mut encoded = [0; 4];
                    encoded[..width].copy_from_slice(prefix);
                    usize::try_from(u32::from_le_bytes(encoded)).map_err(|_| Error::PushSize)?
                }
            };
            if length > limit {
                return Err(Error::PushSize);
            }
            let (value, rest) = bytes.split_at_checked(length).ok_or(Error::TruncatedPush)?;
            bytes = rest;
            if !is_minimal_push(opcode, value) {
                return Err(Error::PushEncoding);
            }
            PushedValue::Bytes(value)
        }
        _ => return Err(Error::NotPushOnly),
    };
    Ok((value, bytes))
}

/// Whether this payload has no shorter encoding, mirroring `LargeValue::is_minimal_push`
/// and the legacy `MinimalData` rule: a wider length prefix than the payload needs, or a
/// one-byte payload that `OP_1NEGATE` or `OP_1`..`OP_16` would have pushed, is not minimal.
fn is_minimal_push(opcode: u8, value: &[u8]) -> bool {
    match opcode {
        0x4c => 0x4c <= value.len(),
        0x4d => 0x100 <= value.len(),
        0x4e => 0x10000 <= value.len(),
        // A direct push. Note that a single zero byte is minimal: `OP_0` pushes no bytes.
        _ => match value {
            [byte] => *byte != 0x81 && (*byte < 1 || 16 < *byte),
            _ => true,
        },
    }
}

/// Reads the spending input's pushes onto a fresh stack, bottom first, the stack the script
/// starts from.
///
/// The input must be push-only, each push in its shortest encoding and at most
/// [`MAX_ARGUMENT_BYTES`], and it may push at most [`MAX_INPUT_PUSHES`] items.
fn parse_input_stack(mut bytes: &[u8]) -> Result<Stack<Vec<u8>>, Error> {
    if bytes.len() > MAX_INPUT_SCRIPT_BYTES {
        return Err(Error::InputSize);
    }
    let mut stack = Stack::new();
    while !bytes.is_empty() {
        let (value, rest) = read_push(bytes, MAX_ARGUMENT_BYTES)?;
        bytes = rest;
        if stack.len() == MAX_INPUT_PUSHES {
            return Err(
                script::Error::Interpreter(None, interpreter::Error::StackSize(None)).into(),
            );
        }
        stack.push(value.as_bytes().to_vec());
    }
    Ok(stack)
}

/// A non-executing, allocation-free scan of a push-only input script, which finds the body it
/// reveals in its final push.
///
/// A spend runs in two steps: [`SpendingInput::scan`], then [`eval_script`], which checks
/// [`SpendingInput::body`] against the coin's commitment and runs it on
/// [`SpendingInput::arguments`]. [`SpendingInput::sigop_count`] gives what the input
/// adds to its block's signature operation count.
pub struct SpendingInput<'a> {
    arguments: &'a [u8],
    body: PushedValue<'a>,
    len: usize,
}

impl<'a> SpendingInput<'a> {
    /// Locates the final pushed value without executing any input instructions.
    ///
    /// Checks only what is cheap, so a caller can run it before hashing the script: the
    /// input fits [`MAX_INPUT_SCRIPT_BYTES`], every push is minimal, there are at most
    /// [`MAX_INPUT_PUSHES`] pushes, the script's own included, and the script fits
    /// [`MAX_BODY_BYTES`]. A push here may be as long as the input, because the script can
    /// be longer than [`MAX_ARGUMENT_BYTES`]; [`eval_script`] applies that bound to the arguments.
    pub fn scan(input: &'a [u8]) -> Result<Self, Error> {
        if input.len() > MAX_INPUT_SCRIPT_BYTES {
            return Err(Error::InputSize);
        }
        let mut remaining = input;
        let mut last = None;
        let mut pushes = 0;
        while !remaining.is_empty() {
            if pushes == MAX_INPUT_PUSHES {
                return Err(
                    script::Error::Interpreter(None, interpreter::Error::StackSize(None)).into(),
                );
            }
            let arguments = &input[..input.len() - remaining.len()];
            let (value, rest) = read_push(remaining, MAX_INPUT_SCRIPT_BYTES)?;
            remaining = rest;
            last = Some((arguments, value));
            pushes += 1;
        }
        let (arguments, body) = last.ok_or(Error::MissingBody)?;
        if body.as_bytes().len() > MAX_BODY_BYTES {
            return Err(script::Error::ScriptSize(Some(body.as_bytes().len())).into());
        }
        Ok(Self {
            arguments,
            body,
            len: input.len(),
        })
    }

    /// The input script's length, arguments and body included, without its length prefix:
    /// what the check budget is made from.
    pub fn input_bytes(&self) -> usize {
        self.len
    }

    /// The input's check budget under a scheme of `sizes`: the most checks with a non-empty
    /// signature the spend may run. For an input script of `L` bytes, that is
    /// `min(floor(L / sizes.signature_bytes), MAX_INPUT_CHECKS)`.
    pub fn check_budget(&self, sizes: SchemeSizes) -> usize {
        self.budget(sizes).max_checks()
    }

    fn budget(&self, sizes: SchemeSizes) -> CheckBudget {
        CheckBudget::new(self.len, sizes.signature_bytes)
    }

    /// What the input adds to its block's signature operation count under a scheme of `sizes`:
    /// the number of PQ checking opcodes in the body, executed or not, but no more than
    /// [`SpendingInput::check_budget`]. The legacy count must not be used for a PQ input; it
    /// reads these opcodes as unknown ones worth nothing.
    pub fn sigop_count(&self, sizes: SchemeSizes) -> u32 {
        let opcodes = signature_check_count(&script::Code(self.body().to_vec()));
        opcodes.min(u32::try_from(self.check_budget(sizes)).unwrap_or(u32::MAX))
    }

    /// Returns the final pushed item, the body: the script the output commits to.
    pub fn body(&self) -> &[u8] {
        self.body.as_bytes()
    }

    /// Returns the argument bytes, everything before the final push. They still go through
    /// [`eval_script`]'s per-push and execution rules.
    pub fn arguments(&self) -> &'a [u8] {
        self.arguments
    }
}

/// Checks that the body `spend` reveals is the one `commitment` names, and runs it on its
/// arguments with the check budget its whole input script buys under a scheme of `sizes`.
///
/// `commitment` is the `commitment` field of the PQ coin being spent. A body that does not
/// hash to it fails with [`Error::Commitment`] before anything runs, so no spend can
/// substitute a body of its own.
///
/// The caller selects the verifier and the sizes of its scheme; no script bytes can select or
/// downgrade either. A false final stack item returns `Ok(false)`; parsing/encoding errors,
/// failed VERIFY operations, a failed non-empty signature and a check over the budget abort.
/// Unlike the legacy evaluator, a final stack holding anything other than exactly one item
/// aborts, so leftover or prepended arguments are rejected rather than ignored. Non-minimal
/// pushes in the input abort before execution. Absolute locktimes use the caller's checker. No
/// relay-policy flags are added.
pub fn eval_script(
    spend: &SpendingInput<'_>,
    commitment: &[u8; COMMITMENT_BYTES],
    sizes: SchemeSizes,
    checker: &dyn SignatureChecker,
) -> Result<bool, Error> {
    if script_commitment(spend.body()) == *commitment {
        eval_body(
            spend.arguments(),
            &script::Code(spend.body().to_vec()),
            sizes,
            checker,
            spend.budget(sizes),
        )
    } else {
        Err(Error::Commitment)
    }
}

/// The size of a format 0 commitment, ZIP 273's `CommitmentBytes`.
pub const COMMITMENT_BYTES: usize = 32;

/// The commitment a format 0 PQ output makes to `body`: its BLAKE2b-256 hash, personalized
/// with `ZcashIP273Script`, as ZIP 273 ("PQ outputs") specifies. A wallet pays to a body with
/// this; [`eval_script`] checks a spend against it.
pub fn script_commitment(body: &[u8]) -> [u8; COMMITMENT_BYTES] {
    let hash = blake2b_simd::Params::new()
        .hash_length(COMMITMENT_BYTES)
        .personal(b"ZcashIP273Script")
        .hash(body);
    let mut commitment = [0; COMMITMENT_BYTES];
    commitment.copy_from_slice(hash.as_bytes());
    commitment
}

/// [`eval_script`], with the arguments, the body, and the budget supplied separately, so the
/// tests can reach each rule on its own.
fn eval_body(
    input: &[u8],
    program: &script::Code,
    sizes: SchemeSizes,
    checker: &dyn SignatureChecker,
    budget: CheckBudget,
) -> Result<bool, Error> {
    // Bound both byte streams before allocating argument values or executing anything.
    if input.len() > MAX_INPUT_SCRIPT_BYTES {
        return Err(Error::InputSize);
    }
    if program.0.len() > MAX_BODY_BYTES {
        return Err(script::Error::ScriptSize(Some(program.0.len())).into());
    }
    let budgeted_checker = BudgetedChecker {
        caller_checker: checker,
        sizes,
        checks_left: Cell::new(budget.max_checks()),
    };
    // The shared parser decodes each opcode, and the PQ meaning is given to it just before
    // the shared loop runs it, so every opcode is mapped, in executed branches or not.
    let pq_instructions = program.parse().map(|parsed| {
        parsed
            .map_err(script::Error::Opcode)
            .and_then(|op| PqInstruction::from_parsed_opcode(op, &budgeted_checker))
    });
    let stack = script::iter::eval(
        pq_instructions,
        PQ_FLAGS,
        program,
        parse_input_stack(input)?,
        &budgeted_checker,
        Some(MAX_STACK_BYTES),
    )?;
    // Exactly one item, so neither an extra argument nor an unconsumed result can be
    // ignored. The legacy evaluator applies this only as the optional `CleanStack` policy.
    if stack.len() != 1 {
        return Err(script::Error::CleanStack.into());
    }
    // The result's truth is read whatever its length. This runs once per input, so unlike
    // the opcodes bounded by `MAX_OPERAND_BYTES` it cannot be repeated over a long item.
    Ok(stack
        .last()
        .is_ok_and(|item| interpreter::cast_to_bool(item)))
}

#[cfg(test)]
mod check_tests;

#[cfg(test)]
mod zip_vectors;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interpreter::NullSignatureChecker;

    /// No check with a non-empty signature may run.
    const NO_CHECKS: CheckBudget = CheckBudget::new(0, NonZeroUsize::MIN);
    /// Keys of no bytes, so `0 0 CHECKPQSIG` declines.
    const SIZES: SchemeSizes = SchemeSizes {
        public_key_bytes: 0,
        signature_bytes: NonZeroUsize::MIN,
    };

    #[test]
    fn scheme_sizes_refuse_empty_signatures() {
        assert_eq!(SchemeSizes::new(0, 1), Some(SIZES));
        assert_eq!(SchemeSizes::new(40, 0), None);
    }

    /// The shortest push of a `length`-byte payload of `0x01` bytes.
    fn push_len(length: usize) -> Vec<u8> {
        check_tests::push(&vec![1; length])
    }

    /// The number of items an ordinary legacy run of this program would leave behind.
    fn final_items(input: &[u8], program: &script::Code) -> Option<usize> {
        script::iter::eval(
            program
                .parse()
                .map(|instruction| instruction.map_err(script::Error::Opcode)),
            Flags::CHECKLOCKTIMEVERIFY,
            program,
            parse_input_stack(input).ok()?,
            &NullSignatureChecker(),
            None,
        )
        .ok()
        .map(|stack| stack.len())
    }

    #[test]
    fn scan_borrows_payloads_and_decodes_small_pushes() {
        let mut input = push_len(MAX_ARGUMENT_BYTES);
        let prefix = input.len();
        input.extend_from_slice(&[0x02, 0x51, 0x75]);
        let scanned = SpendingInput::scan(&input).unwrap();
        assert!(core::ptr::eq(
            scanned.body().as_ptr(),
            input[prefix + 1..].as_ptr()
        ));
        assert_eq!(scanned.arguments(), &input[..prefix]);
        for (opcode, expected) in [
            (0x00, &[][..]),
            (0x4f, &[0x81][..]),
            (0x51, &[1][..]),
            (0x60, &[16][..]),
        ] {
            let bytes = [opcode];
            assert_eq!(SpendingInput::scan(&bytes).unwrap().body(), expected);
        }
        let over_argument_limit = push_len(MAX_ARGUMENT_BYTES + 1);
        assert!(SpendingInput::scan(&over_argument_limit).is_ok());
        assert!(matches!(
            SpendingInput::scan(&[0x4e, 255, 255, 255, 255]),
            Err(Error::PushSize)
        ));
    }

    #[test]
    fn serialized_push_bounds_and_truncation() {
        let drop_then_true = script::Code(vec![0x75, 0x51]);
        let check = |input: &[u8]| {
            eval_body(
                input,
                &drop_then_true,
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        assert_eq!(check(&push_len(MAX_ARGUMENT_BYTES)), Ok(true));
        assert_eq!(
            check(&push_len(MAX_ARGUMENT_BYTES + 1)),
            Err(Error::PushSize)
        );
        assert_eq!(check(&[0x4e, 255, 255, 255, 255]), Err(Error::PushSize));
        for input in [&[0x4d][..], &[0x4d, 1], &[0x4d, 1, 0]] {
            assert_eq!(check(input), Err(Error::TruncatedPush));
        }
        assert_eq!(check(&[0x76]), Err(Error::NotPushOnly));
    }

    #[test]
    fn longer_than_necessary_push_encodings_are_rejected() {
        let drop_then_true = script::Code(vec![0x75, 0x51]);
        let check = |input: &[u8]| {
            eval_body(
                input,
                &drop_then_true,
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        // The same single payload byte, encoded four ways. Only the direct push is minimal.
        assert_eq!(check(&[0x01, 0x20]), Ok(true));
        for wider in [
            vec![0x4c, 1, 0x20],
            vec![0x4d, 1, 0, 0x20],
            vec![0x4e, 1, 0, 0, 0, 0x20],
        ] {
            assert_eq!(check(&wider), Err(Error::PushEncoding));
            assert_eq!(
                SpendingInput::scan(&wider).map(|_| ()),
                Err(Error::PushEncoding),
                "a non-minimal push must not even reach commitment authentication"
            );
        }
        // A one-byte payload that a small-integer opcode would have pushed.
        for value in [0x01, 0x10, 0x81] {
            assert_eq!(check(&[0x01, value]), Err(Error::PushEncoding));
        }
        // A single zero byte is minimal: OP_0 pushes an empty item, not a zero byte.
        assert_eq!(check(&[0x01, 0x00]), Ok(true));
        // Boundaries: each wider prefix becomes minimal exactly at its own length.
        assert_eq!(check(&push_len(0x4b)), Ok(true));
        assert_eq!(check(&push_len(0x4c)), Ok(true));
        assert_eq!(check(&push_len(0xff)), Ok(true));
        assert_eq!(check(&push_len(0x100)), Ok(true));
        let mut barely_short = vec![0x4c, 0x4b];
        barely_short.resize(2 + 0x4b, 1);
        assert_eq!(check(&barely_short), Err(Error::PushEncoding));
        let mut two_byte_prefix = vec![0x4d, 0xff, 0x00];
        two_byte_prefix.resize(3 + 0xff, 1);
        assert_eq!(check(&two_byte_prefix), Err(Error::PushEncoding));
    }

    #[test]
    fn extra_and_leftover_stack_items_are_rejected() {
        let true_script = script::Code(vec![0x51]);
        let check = |input: &[u8], program: &script::Code| {
            eval_body(input, program, SIZES, &NullSignatureChecker(), NO_CHECKS)
        };
        let clean_stack = Err(Error::Script(script::Error::CleanStack));
        assert_eq!(check(&[], &true_script), Ok(true));
        // An argument the program never consumes, which the legacy evaluator would ignore.
        assert_eq!(check(&[0x51], &true_script), clean_stack);
        assert_eq!(check(&[0x00], &true_script), clean_stack);
        // Prepending a junk push to someone else's otherwise valid input.
        assert_eq!(check(&[0x51], &script::Code(vec![])), Ok(true));
        assert_eq!(check(&[0x51, 0x51], &script::Code(vec![])), clean_stack);
        // An empty final stack is rejected, where the legacy evaluator returns false.
        assert_eq!(check(&[], &script::Code(vec![])), clean_stack);
        assert_eq!(check(&[0x51], &script::Code(vec![0x75])), clean_stack);
        // A result left beside a consumed argument.
        assert_eq!(check(&[0x51, 0x51], &script::Code(vec![0x75])), Ok(true));
    }

    #[test]
    fn ordinary_programs_keep_legacy_results_and_errors() {
        let mut programs = vec![
            vec![],
            vec![0],
            vec![0x51],
            vec![0x75],    // DROP can underflow or expose a different final value.
            vec![0, 0x69], // A false VERIFY aborts.
            vec![0x51, 0x63, 0x51], // An unclosed conditional aborts.
            vec![0, 0x63, 0, 0x67, 0x51, 0x68], // ELSE selects the true branch.
            vec![0, 0x63, 0x7e, 0x68, 0x51], // Disabled opcodes abort even in inactive branches.
            vec![0x4d, 2, 0, 1], // Truncated program push.
            push_len(521), // Larger PQ arguments do not relax pushes inside the program.
        ];
        for count in [201, 202] {
            let mut program = vec![0x61; count]; // NOP at either side of the operation limit.
            program.push(0x51);
            programs.push(program);
        }
        for program in programs {
            for input in [vec![], vec![0], vec![0x51], vec![0, 0x51], push_len(520)] {
                let legacy = script::Raw::from_raw_parts(input.clone(), program.clone())
                    .eval(Flags::CHECKLOCKTIMEVERIFY, &NullSignatureChecker())
                    .map_err(|(_, error)| Error::Script(error));
                // Identical results and errors, except that the PQ rules additionally
                // require a single final item where the legacy evaluator ignores the rest.
                let expected = match final_items(&input, &script::Code(program.clone())) {
                    Some(1) => legacy,
                    Some(_) => Err(Error::Script(script::Error::CleanStack)),
                    None => legacy,
                };
                assert_eq!(
                    eval_body(
                        &input,
                        &script::Code(program.clone()),
                        SIZES,
                        &NullSignatureChecker(),
                        NO_CHECKS,
                    ),
                    expected,
                    "input {input:?}, program {program:?}",
                );
            }
        }
    }

    #[test]
    fn executed_pq_checks_stop_at_the_operation_limit() {
        struct CountingChecker(core::cell::Cell<usize>);
        impl SignatureChecker for CountingChecker {
            fn check_signature(&self, _: &[u8], _: &[u8]) -> Result<bool, interpreter::Error> {
                self.0.set(self.0.get() + 1);
                Ok(false)
            }
            fn check_lock_time(&self, _: i64) -> bool {
                unreachable!()
            }
        }
        for count in [201, 202] {
            let checker = CountingChecker(core::cell::Cell::new(0));
            let code = script::Code([0, 0, OP_CHECKPQSIG].repeat(count));
            let result = eval_body(&[], &code, SIZES, &checker, NO_CHECKS);
            if count == 201 {
                // Each check leaves its own result behind, which the clean-stack rule
                // rejects only after all 201 operations ran.
                assert_eq!(result, Err(Error::Script(script::Error::CleanStack)));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Script(script::Error::Interpreter(
                        _,
                        interpreter::Error::OpCount
                    )))
                ));
            }
            // Every check declined, which the evaluator decides without the caller's checker.
            assert_eq!(checker.0.get(), 0);
        }
    }

    #[test]
    fn twenty_signature_pushes_fit_with_a_maximum_size_body() {
        let mut input = push_len(MAX_ARGUMENT_BYTES).repeat(20);
        input.extend(push_len(MAX_BODY_BYTES));
        assert_eq!(input.len(), 166_303);
        let scanned = SpendingInput::scan(&input).unwrap();
        assert_eq!(scanned.body().len(), MAX_BODY_BYTES);
        assert_eq!(parse_input_stack(scanned.arguments()).unwrap().len(), 20);
    }

    #[test]
    fn complete_serialized_input_fits_at_the_byte_boundary() {
        let mut input = Vec::new();
        let mut full_pushes = 0;
        // Stop a few hundred bytes short, room for a filler push and the revealed script.
        while input.len() + MAX_ARGUMENT_BYTES + 400 < MAX_INPUT_SCRIPT_BYTES {
            input.extend(push_len(MAX_ARGUMENT_BYTES));
            full_pushes += 1;
        }
        // The script drops every argument but one, and a filler push with a three-byte
        // prefix makes the input end exactly at the bound.
        let program = vec![0x75; full_pushes];
        let revealed = check_tests::push(&program);
        input.extend(push_len(
            MAX_INPUT_SCRIPT_BYTES - input.len() - 3 - revealed.len(),
        ));
        input.extend(revealed);
        assert_eq!(full_pushes, 22);
        assert_eq!(input.len(), 174_080);
        let scanned = SpendingInput::scan(&input).unwrap();
        assert_eq!(scanned.body(), &program[..]);
        let check = |input: &[u8]| {
            eval_body(
                input,
                &script::Code(program.clone()),
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        assert_eq!(check(scanned.arguments()), Ok(true));
        input.push(0);
        assert!(matches!(SpendingInput::scan(&input), Err(Error::InputSize)));
        assert_eq!(check(&input), Err(Error::InputSize));
    }

    fn failed_with_dup_size(result: Result<bool, Error>) -> bool {
        matches!(
            result,
            Err(Error::Script(script::Error::Interpreter(
                Some(PossiblyBad::Good(Opcode::Operation(Operation::OP_DUP))),
                interpreter::Error::PqDupSize
            )))
        )
    }

    fn failed_with_operand_size(result: Result<bool, Error>) -> bool {
        matches!(
            result,
            Err(Error::Script(script::Error::Interpreter(
                Some(_),
                interpreter::Error::PqOperandSize
            )))
        )
    }

    fn run_program(input: &[u8], program: &[u8]) -> Result<bool, Error> {
        eval_body(
            input,
            &script::Code(program.to_vec()),
            SIZES,
            &NullSignatureChecker(),
            NO_CHECKS,
        )
    }

    #[test]
    fn hashing_and_verify_read_at_most_a_legacy_stack_element() {
        assert_eq!(MAX_OPERAND_BYTES, 520);
        // SHA256 and HASH256 leave a digest; VERIFY consumes the item, then 1 is the result.
        for program in [vec![0xa8], vec![0xaa], vec![0x69, 0x51]] {
            let opcode = program[0];
            assert_eq!(
                run_program(&push_len(MAX_OPERAND_BYTES), &program),
                Ok(true),
                "{opcode:#x}"
            );
            for length in [MAX_OPERAND_BYTES + 1, MAX_ARGUMENT_BYTES] {
                assert!(
                    failed_with_operand_size(run_program(&push_len(length), &program)),
                    "{opcode:#x} on {length} bytes"
                );
            }
            // In a branch that does not run, the opcode reads nothing: 0 IF <op> ENDIF.
            assert_eq!(
                run_program(&push_len(MAX_ARGUMENT_BYTES), &[0x00, 0x63, opcode, 0x68]),
                Ok(true),
                "{opcode:#x}"
            );
        }
    }

    #[test]
    fn equal_and_equalverify_read_at_most_a_legacy_stack_element_on_either_side() {
        let two = |first: usize, second: usize| {
            let mut input = push_len(first);
            input.extend(push_len(second));
            input
        };
        // EQUAL leaves its result; EQUALVERIFY consumes it, then 1 is the result.
        for program in [vec![0x87], vec![0x88, 0x51]] {
            let opcode = program[0];
            assert_eq!(
                run_program(&two(MAX_OPERAND_BYTES, MAX_OPERAND_BYTES), &program),
                Ok(true),
                "{opcode:#x}"
            );
            for (first, second) in [
                (MAX_OPERAND_BYTES + 1, MAX_OPERAND_BYTES),
                (MAX_OPERAND_BYTES, MAX_OPERAND_BYTES + 1),
                (MAX_ARGUMENT_BYTES, MAX_ARGUMENT_BYTES),
            ] {
                assert!(
                    failed_with_operand_size(run_program(&two(first, second), &program)),
                    "{opcode:#x} on {first} and {second} bytes"
                );
            }
        }
    }

    #[test]
    fn swap_rot_2swap_and_2rot_reorder_only_legacy_size_items() {
        // <items> | op DROP x window 1: reorders the items, then discards them.
        for (opcode, window) in [(0x7c, 2), (0x7b, 3), (0x72, 4), (0x71, 6)] {
            let program = |prefix: &[u8]| {
                let mut program = prefix.to_vec();
                program.extend(core::iter::repeat_n(0x75, window));
                program.push(0x51);
                program
            };
            let items = |long: Option<(usize, usize)>| {
                (0..window)
                    .flat_map(|position| match long {
                        Some((at, length)) if at == position => push_len(length),
                        _ => push_len(MAX_OPERAND_BYTES),
                    })
                    .collect::<Vec<u8>>()
            };
            assert_eq!(
                run_program(&items(None), &program(&[opcode])),
                Ok(true),
                "{opcode:#x}"
            );
            // A longer item anywhere in the window is refused.
            for position in 0..window {
                for length in [MAX_OPERAND_BYTES + 1, MAX_ARGUMENT_BYTES] {
                    assert!(
                        failed_with_operand_size(run_program(
                            &items(Some((position, length))),
                            &program(&[opcode])
                        )),
                        "{opcode:#x} at {position} with {length} bytes"
                    );
                }
            }
            // A reorder in a branch that does not run moves nothing: 0 IF op ENDIF.
            assert_eq!(
                run_program(
                    &items(Some((0, MAX_ARGUMENT_BYTES))),
                    &program(&[0x00, 0x63, opcode, 0x68])
                ),
                Ok(true),
                "{opcode:#x}"
            );
        }
    }

    #[test]
    fn roll_moves_only_legacy_size_items_within_its_reach() {
        let items = |lengths: &[usize]| -> Vec<u8> {
            lengths
                .iter()
                .flat_map(|&length| push_len(length))
                .collect()
        };
        // <items> | <n> ROLL, then DROP each item and push 1.
        let roll = |depth: u8, count: usize| {
            let mut program = vec![0x50 + depth, 0x7a];
            program.extend(core::iter::repeat_n(0x75, count));
            program.push(0x51);
            program
        };
        let refused = |result: Result<bool, Error>| {
            matches!(
                result,
                Err(Error::Script(script::Error::Interpreter(
                    Some(PossiblyBad::Good(Opcode::Operation(Operation::OP_ROLL))),
                    interpreter::Error::PqOperandSize
                )))
            )
        };
        let (small, large) = (MAX_OPERAND_BYTES, MAX_ARGUMENT_BYTES);
        assert_eq!(
            run_program(&items(&[small, small, small]), &roll(2, 3)),
            Ok(true)
        );
        // Lifting a signature-size item, or moving an item past one, is refused.
        assert!(refused(run_program(&items(&[large, small]), &roll(1, 2))));
        assert!(refused(run_program(&items(&[small, large]), &roll(1, 2))));
        assert!(refused(run_program(
            &items(&[small, small, MAX_OPERAND_BYTES + 1]),
            &roll(2, 3)
        )));
        // 0 ROLL leaves the top item where it is, so a long one is not bounded.
        assert_eq!(
            run_program(&items(&[large]), &[0x00, 0x7a, 0x75, 0x51]),
            Ok(true)
        );
        // An item below the reach of ROLL stays where it is and is not bounded.
        assert_eq!(
            run_program(&items(&[large, small, small]), &roll(1, 3)),
            Ok(true)
        );
        // A depth past the stack is still ROLL's own error.
        assert!(matches!(
            run_program(&items(&[large]), &roll(5, 1)),
            Err(Error::Script(script::Error::Interpreter(
                _,
                interpreter::Error::InvalidStackOperation(_)
            )))
        ));
        // A ROLL in a branch that does not run moves nothing: 0 IF 1 ROLL ENDIF.
        assert_eq!(
            run_program(
                &items(&[large, small]),
                &[0x00, 0x63, 0x51, 0x7a, 0x68, 0x75, 0x75, 0x51]
            ),
            Ok(true)
        );
    }

    #[test]
    fn an_htlc_style_swap_of_a_key_and_a_preimage_still_runs() {
        use sha2::{Digest, Sha256};
        // <preimage> | <key> SWAP SIZE 32 EQUALVERIFY SHA256 <digest> EQUALVERIFY DROP 1: the
        // way Lightning's HTLCs bring a preimage above a key to check it.
        let preimage = [7; 32];
        let mut program = check_tests::push(&[9; 40]);
        program.extend([0x7c, 0x82, 0x01, 0x20, 0x88, 0xa8]);
        program.extend(check_tests::push(&Sha256::digest(preimage)));
        program.extend([0x88, 0x75, 0x51]);
        assert_eq!(
            run_program(&check_tests::push(&preimage), &program),
            Ok(true)
        );
        // A signature-size item in the preimage's place is refused at the SWAP.
        assert!(matches!(
            run_program(&push_len(MAX_ARGUMENT_BYTES), &program),
            Err(Error::Script(script::Error::Interpreter(
                Some(PossiblyBad::Good(Opcode::Operation(Operation::OP_SWAP))),
                interpreter::Error::PqOperandSize
            )))
        ));
    }

    #[test]
    fn size_still_reads_the_length_of_a_signature_size_argument() {
        // <argument> | SIZE DROP: reads only the length, so no bound applies.
        assert_eq!(
            run_program(&push_len(MAX_ARGUMENT_BYTES), &[0x82, 0x75]),
            Ok(true)
        );
    }

    #[test]
    fn dup_copies_at_most_a_legacy_stack_element() {
        // <argument> | DUP DROP: copies the argument, then leaves it as the result.
        let dup_drop = script::Code(vec![0x76, 0x75]);
        let check = |length: usize| {
            eval_body(
                &push_len(length),
                &dup_drop,
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        assert_eq!(MAX_DUP_BYTES, 520);
        assert_eq!(check(MAX_DUP_BYTES), Ok(true));
        assert!(failed_with_dup_size(check(MAX_DUP_BYTES + 1)));
        // A whole signature argument cannot be copied.
        assert!(failed_with_dup_size(check(MAX_ARGUMENT_BYTES)));
        // A DUP in a branch that does not run copies nothing: <argument> | 0 IF DUP ENDIF.
        assert_eq!(
            eval_body(
                &push_len(MAX_ARGUMENT_BYTES),
                &script::Code(vec![0x00, 0x63, 0x76, 0x68]),
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            ),
            Ok(true)
        );
    }

    #[test]
    fn ifdup_takes_at_most_a_legacy_stack_element_true_or_false() {
        let failed_with_ifdup_size = |result: Result<bool, Error>| {
            matches!(
                result,
                Err(Error::Script(script::Error::Interpreter(
                    Some(PossiblyBad::Good(Opcode::Operation(Operation::OP_IFDUP))),
                    interpreter::Error::PqDupSize
                )))
            )
        };
        // <argument> | IFDUP DROP: a true argument is copied, then the copy is dropped.
        let ifdup_drop = script::Code(vec![0x73, 0x75]);
        let true_item = |length: usize| {
            eval_body(
                &push_len(length),
                &ifdup_drop,
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        assert_eq!(true_item(MAX_DUP_BYTES), Ok(true));
        assert!(failed_with_ifdup_size(true_item(MAX_DUP_BYTES + 1)));
        assert!(failed_with_ifdup_size(true_item(MAX_ARGUMENT_BYTES)));
        // <zeros> | IFDUP: a false argument is not copied and ends the script false, but a
        // long one is refused before its truth is read.
        let false_item = |length: usize| {
            eval_body(
                &check_tests::push(&vec![0; length]),
                &script::Code(vec![0x73]),
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        assert_eq!(false_item(MAX_DUP_BYTES), Ok(false));
        assert!(failed_with_ifdup_size(false_item(MAX_DUP_BYTES + 1)));
        // An IFDUP in a branch that does not run reads nothing: <argument> | 0 IF IFDUP ENDIF.
        assert_eq!(
            eval_body(
                &push_len(MAX_ARGUMENT_BYTES),
                &script::Code(vec![0x00, 0x63, 0x73, 0x68]),
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            ),
            Ok(true)
        );
    }

    #[test]
    fn repeated_hashing_of_a_copy_is_bounded_by_the_legacy_element_size() {
        // <argument> | (DUP SHA256 DROP) x 66: 198 operations, each hashing a copy.
        let rounds = 66;
        let program = script::Code([0x76, 0xa8, 0x75].repeat(rounds));
        let check = |length: usize| {
            eval_body(
                &push_len(length),
                &program,
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS,
            )
        };
        // At most 66 x 520 bytes hashed, as a legacy script could.
        assert_eq!(check(MAX_DUP_BYTES), Ok(true));
        // A signature-size argument would be hashed 66 times over (about 515 KB) for one
        // 7,812-byte push; the first DUP refuses it before any hashing.
        assert!(failed_with_dup_size(check(MAX_ARGUMENT_BYTES)));
    }

    #[test]
    fn a_copied_signature_buys_no_second_check_even_without_the_dup_limit() {
        // <signature> | DUP <key> CHECKPQSIGVERIFY <key> CHECKPQSIG at real sizes: one
        // argument of a signature, and a 40-byte key. The DUP limit stops
        // the copy, but the budget would refuse its check anyway: the input pays for one.
        let signature_bytes = MAX_ARGUMENT_BYTES;
        let key = check_tests::push(&[0x11; 40]);
        let mut body = vec![0x76];
        body.extend(&key);
        body.push(OP_CHECKPQSIGVERIFY);
        body.extend(&key);
        body.push(OP_CHECKPQSIG);
        let input_bytes = push_len(MAX_ARGUMENT_BYTES).len() + check_tests::push(&body).len();
        let budget = CheckBudget::new(
            input_bytes,
            core::num::NonZeroUsize::new(signature_bytes).unwrap(),
        );
        assert_eq!(signature_check_count(&script::Code(body)), 2);
        assert_eq!(budget.max_checks(), 1);
        assert!(input_bytes < 2 * signature_bytes);
    }

    #[test]
    fn additional_stack_byte_limit_counts_main_and_alternate_payloads() {
        // DUP TOALTSTACK 1 leaves one copy on each stack and pushes one more byte.
        // Use a small limit to test the exact boundary with a permitted copy.
        let program = script::Code(vec![0x76, 0x6b, 0x51]);
        let check = |limit| {
            script::iter::eval(
                program
                    .parse()
                    .map(|instruction| instruction.map_err(script::Error::Opcode)),
                Flags::MinimalData,
                &program,
                parse_input_stack(&push_len(MAX_DUP_BYTES)).unwrap(),
                &NullSignatureChecker(),
                Some(limit),
            )
        };
        let copies = 2 * MAX_DUP_BYTES;
        assert!(check(copies + 1).is_ok());
        assert!(matches!(
            check(copies),
            Err(script::Error::Interpreter(
                Some(_),
                interpreter::Error::StackBytes
            ))
        ));
    }

    #[test]
    fn input_rejects_more_than_the_stack_depth_limit() {
        assert!(eval_body(
            &vec![0; 1001],
            &script::Code(vec![0x51]),
            SIZES,
            &NullSignatureChecker(),
            NO_CHECKS,
        )
        .is_err());
    }

    #[test]
    fn a_third_party_cannot_respell_an_if_argument_or_a_number() {
        let error = |input: &[u8], program: &[u8]| match eval_body(
            input,
            &script::Code(program.to_vec()),
            SIZES,
            &NullSignatureChecker(),
            NO_CHECKS,
        ) {
            Err(Error::Script(script::Error::Interpreter(_, error))) => Some(error),
            _ => None,
        };
        // IF 1 ELSE 1 ENDIF: both branches pass, so under legacy rules any argument does,
        // and a third party could respell the spender's choice without invalidating it.
        for opcode in [0x63, 0x64] {
            let program = [opcode, 0x51, 0x67, 0x51, 0x68];
            for canonical in [&[0x00][..], &[0x51]] {
                let run = eval_body(
                    canonical,
                    &script::Code(program.to_vec()),
                    SIZES,
                    &NullSignatureChecker(),
                    NO_CHECKS,
                );
                assert_eq!(run, Ok(true));
            }
            for respelled in [
                &[0x52][..],
                &[0x60],
                &[0x4f],
                &[0x01, 0x00],
                &[0x01, 0x80],
                &[0x02, 0x01, 0x00],
            ] {
                assert_eq!(
                    error(respelled, &program),
                    Some(interpreter::Error::PqMinimalIf),
                    "{opcode:#x} with {respelled:?}"
                );
            }
        }
        // An IF that does not execute reads nothing, so its would-be argument is not judged.
        assert_eq!(
            eval_body(
                &[],
                &script::Code(vec![0x00, 0x63, 0x52, 0x63, 0x68, 0x68, 0x51]),
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS
            ),
            Ok(true)
        );
        // A number from the input has one spelling: 1 is OP_1, not 0x01 0x00.
        let one_equals = [0x51, 0x9c];
        assert_eq!(
            eval_body(
                &[0x51],
                &script::Code(one_equals.to_vec()),
                SIZES,
                &NullSignatureChecker(),
                NO_CHECKS
            ),
            Ok(true)
        );
        assert!(matches!(
            error(&[0x02, 0x01, 0x00], &one_equals),
            Some(interpreter::Error::Num(_))
        ));
        // And the committed script spells its own pushes the shortest way.
        assert_eq!(
            error(&[], &[0x4c, 0x01, 0x20, 0x75, 0x51]),
            Some(interpreter::Error::MinimalData)
        );
    }

    /// The three PQ check opcodes round-trip through their bytes and their parsed opcodes,
    /// which the shared parser still decodes as unknown, and no neighboring byte is one.
    #[test]
    fn check_opcodes_name_their_bytes() {
        for (check, byte) in [
            (CheckOpcode::Sig, OP_CHECKPQSIG),
            (CheckOpcode::SigVerify, OP_CHECKPQSIGVERIFY),
            (CheckOpcode::SigAdd, OP_CHECKPQSIGADD),
        ] {
            assert_eq!(u8::from(check), byte);
            assert_eq!(CheckOpcode::from_byte(byte), Some(check));
            let parsed = script::Code(vec![byte]).parse().next().unwrap().unwrap();
            assert_eq!(parsed, PossiblyBad::Bad(Bad::Unknown(byte)));
            assert_eq!(PossiblyBad::from(check), parsed);
            assert_eq!(CheckOpcode::from_opcode(&parsed), Some(check));
        }
        for byte in [OP_CHECKPQSIG - 1, OP_CHECKPQSIGADD + 1] {
            assert_eq!(CheckOpcode::from_byte(byte), None);
            let parsed = script::Code(vec![byte]).parse().next().unwrap().unwrap();
            assert_eq!(CheckOpcode::from_opcode(&parsed), None);
        }
    }
}
