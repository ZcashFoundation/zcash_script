//! The examples of the draft ZIP "Post-Quantum Transparent Protocol" (zcash/zips#1518), at the
//! real Bonsai sizes.
//!
//! These pin the numbers the ZIP states, in its "Single-key body" and "Worked example"
//! sections, to this evaluator: the bytes of a single-key body and its commitment, the size of
//! the input scripts that spend it and a 2-of-3, the check budgets those sizes buy, and the
//! claims about how many keys and checks a threshold body may have.
//!
//! No Bonsai implementation is used. The stand-in signer accepts a signature exactly when
//! every byte equals the first byte of the key, which keeps the sizes real
//! and the checks countable.

use alloc::{vec, vec::Vec};
use core::{cell::Cell, num::NonZeroUsize};

use super::{
    check_tests::push, eval_script, signature_check_count, Error, SchemeSizes, SignatureChecker,
    SpendingInput, MAX_INPUT_SCRIPT_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD,
};
use crate::{interpreter, script};

/// `PublicKeyBytes`, the size of a Bonsai public key.
const PUBLIC_KEY_BYTES: usize = 40;
/// `SignatureBytes`, the size of a Bonsai signature.
const SIGNATURE_BYTES: usize = 7_812;
/// Bonsai's sizes.
const SIZES: SchemeSizes = SchemeSizes {
    public_key_bytes: PUBLIC_KEY_BYTES,
    signature_bytes: NonZeroUsize::MIN.saturating_add(SIGNATURE_BYTES - 1),
};
const OP_NUMEQUAL: u8 = 0x9c;
/// The `SIGHASH_ALL` byte that PQ signatures carried before ZIP 273 dropped it.
const FORMER_HASH_TYPE: u8 = 0x01;

/// Accepts a signature when every byte equals the key's first byte, and
/// counts the checks with a non-empty signature that reach it.
struct Signer {
    checks: Cell<usize>,
}

impl SignatureChecker for Signer {
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
        _: &script::Code,
    ) -> Result<bool, interpreter::Error> {
        // The evaluator decides declines and wrong sizes itself, before any check reaches here.
        assert_eq!(
            (signature.len(), public_key.len()),
            (SIGNATURE_BYTES, PUBLIC_KEY_BYTES)
        );
        self.checks.set(self.checks.get() + 1);
        Ok(signature.iter().all(|byte| *byte == public_key[0]))
    }

    fn check_lock_time(&self, _: i64) -> bool {
        false
    }
}

fn key(id: u8) -> Vec<u8> {
    vec![id; PUBLIC_KEY_BYTES]
}

/// A valid bare signature by `key(id)`.
fn sig(id: u8) -> Vec<u8> {
    vec![id; SIGNATURE_BYTES]
}

/// The ZIP's k-of-n template: `<K1> CHECKPQSIG <K2> CHECKPQSIGADD … <Kn> CHECKPQSIGADD <k>
/// NUMEQUAL`.
fn threshold(keys: &[Vec<u8>], required: i64) -> Vec<u8> {
    let mut body = Vec::new();
    for (i, key) in keys.iter().enumerate() {
        body.extend(push(key));
        body.push(if i == 0 {
            OP_CHECKPQSIG
        } else {
            OP_CHECKPQSIGADD
        });
    }
    body.extend(push(&crate::num::serialize(required)));
    body.push(OP_NUMEQUAL);
    body
}

/// The input script that pushes `arguments`, bottom of the stack first, and then `body`.
fn input_script(arguments: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let mut input: Vec<u8> = arguments.iter().flat_map(|item| push(item)).collect();
    input.extend(push(body));
    input
}

/// Spends `body` with the input script `input`, as a validator would after checking the
/// commitment, returning the result and the number of checks that ran.
fn spend(input: &[u8]) -> (Result<bool, Error>, usize) {
    let scanned = SpendingInput::scan(input).expect("the input scans");
    let signer = Signer {
        checks: Cell::new(0),
    };
    let result = eval_script(&scanned, SIZES, &signer);
    (result, signer.checks.get())
}

fn budget_of(input: &[u8]) -> usize {
    SpendingInput::scan(input).unwrap().check_budget(SIZES)
}

fn sigop_count_of(input: &[u8]) -> u32 {
    SpendingInput::scan(input).unwrap().sigop_count(SIZES)
}

fn failed_with(result: &Result<bool, Error>, expected: interpreter::Error) -> bool {
    matches!(result, Err(Error::Script(script::Error::Interpreter(_, error))) if *error == expected)
}

/// "Worked example": the single-key body of the ZIP's key, its commitment, and the
/// 7,858-byte bare-signature input script that spends it with one check.
#[test]
fn the_worked_example() {
    let public_key = hex::decode(
        "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
    )
    .unwrap();
    let mut body = push(&public_key);
    body.push(OP_CHECKPQSIG);
    assert_eq!(
        hex::encode(&body),
        "28c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07ba"
    );
    // BLAKE2b-256 of the body, personalized with "ZcashIP273Script".
    let commitment = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"ZcashIP273Script")
        .hash(&body);
    assert_eq!(
        commitment.to_hex().as_str(),
        "40ea1dc25507b3479d9b268a47f3fd5b69abab599f6291780fb799d9ea5f1303"
    );

    let signature = vec![public_key[0]; SIGNATURE_BYTES];
    let input = input_script(&[signature.clone()], &body);
    // A push of the bare signature (4d 84 1e, then 7,812 bytes), and a push of the body
    // (2a, then 42 bytes).
    assert_eq!(input[..3], [0x4d, 0x84, 0x1e]);
    assert_eq!(input[3 + SIGNATURE_BYTES], 0x2a);
    assert_eq!(input.len(), 7_858);
    assert_eq!(budget_of(&input), 1);
    assert_eq!(signature_check_count(&script::Code(body.clone())), 1);
    assert_eq!(sigop_count_of(&input), 1);

    assert_eq!(spend(&input), (Ok(true), 1));

    // The former 7,813-byte encoding (signature + trailing hash type byte) exceeds
    // MAX_ARGUMENT_BYTES and is rejected.
    let mut suffixed = signature;
    suffixed.push(FORMER_HASH_TYPE);
    let old_input = input_script(&[suffixed], &body);
    assert_eq!(old_input.len(), 7_859);
    let scanned = SpendingInput::scan(&old_input).expect("scan finds body");
    assert_eq!(
        eval_script(
            &scanned,
            SIZES,
            &Signer {
                checks: Cell::new(0),
            }
        ),
        Err(Error::PushSize)
    );
}

/// "Single-key body": a 2-of-3, spent with one argument per key in reverse order of the keys,
/// is a 128-byte body and a 15,761-byte bare-signature input script that buys two checks.
#[test]
fn a_two_of_three() {
    let body = threshold(&[key(0xa), key(0xb), key(0xc)], 2);
    assert_eq!(body.len(), 128);
    assert_eq!(signature_check_count(&script::Code(body.clone())), 3);

    // A and C sign; B declines.
    let input = input_script(&[sig(0xc), vec![], sig(0xa)], &body);
    assert_eq!(input.len(), 15_761);
    assert_eq!(budget_of(&input), 2);
    // Three checking opcodes, but the input pays for only two.
    assert_eq!(sigop_count_of(&input), 2);
    assert_eq!(spend(&input), (Ok(true), 2));

    // One signature is not enough, and costs one check.
    let input = input_script(&[vec![], vec![], sig(0xa)], &body);
    assert_eq!(spend(&input), (Ok(false), 1));
}

/// "Single-key body": "A 20-of-21 spend with twenty valid signatures and one empty item uses
/// twenty checks and can satisfy consensus. A 21-of-21 spend would require a twenty-first
/// check and is invalid."
#[test]
fn twenty_of_twenty_one_but_not_twenty_one_of_twenty_one() {
    let keys: Vec<_> = (1..=21).map(key).collect();
    let signed_by = |signers: &dyn Fn(u8) -> bool| -> Vec<Vec<u8>> {
        (1..=21)
            .rev()
            .map(|id| if signers(id) { sig(id) } else { vec![] })
            .collect()
    };

    let body = threshold(&keys, 20);
    let input = input_script(&signed_by(&|id| id != 21), &body);
    assert!(input.len() <= MAX_INPUT_SCRIPT_BYTES);
    assert_eq!(budget_of(&input), 20);
    assert_eq!(sigop_count_of(&input), 20);
    assert_eq!(spend(&input), (Ok(true), 20));

    let body = threshold(&keys, 21);
    let input = input_script(&signed_by(&|_| true), &body);
    assert!(input.len() <= MAX_INPUT_SCRIPT_BYTES);
    assert_eq!(budget_of(&input), 20);
    let (result, checks) = spend(&input);
    assert!(failed_with(&result, interpreter::Error::PqCheckBudget));
    // The twenty-first check fails before its signature is verified.
    assert_eq!(checks, 20);
}

/// "Single-key body": "The n checking opcodes and the final `OP_NUMEQUAL` count as n + 1
/// operations, so the 201-operation limit permits up to 200 candidate keys in this template."
#[test]
fn the_operation_limit_permits_two_hundred_candidate_keys() {
    let arguments = |n: u8| -> Vec<Vec<u8>> {
        // Keys 1 and 2 sign; the rest decline. One argument per key, last key first.
        (1..=n)
            .rev()
            .map(|id| if id <= 2 { sig(id) } else { vec![] })
            .collect()
    };

    let keys: Vec<_> = (1..=200).map(key).collect();
    let input = input_script(&arguments(200), &threshold(&keys, 2));
    assert_eq!(spend(&input), (Ok(true), 2));

    let keys: Vec<_> = (1..=201).map(key).collect();
    let input = input_script(&arguments(201), &threshold(&keys, 2));
    let (result, _) = spend(&input);
    assert!(failed_with(&result, interpreter::Error::OpCount));
}
