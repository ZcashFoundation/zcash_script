//! Tests of the PQ check opcodes: what they cost, the limits on how many run, the rules
//! on signatures and keys, the legacy opcodes a PQ script may not contain (signature checks,
//! 160-bit hashes and every copy opcode but `DUP`), and that legacy scripts keep their
//! meaning.
//!
//! A stand-in signer keeps these exact and fast: a signature is valid when every byte
//! equals the first byte of its four-byte key, and every check with a
//! non-empty signature that reaches the signer is counted, so each test can assert both the
//! outcome and how much cryptography ran.

use alloc::{vec, vec::Vec};
use core::{cell::Cell, num::NonZeroUsize};

use ripemd::{Digest, Ripemd160};
use sha1::Sha1;
use sha2::Sha256;

use super::{
    check_body, eval_body, eval_script, script_commitment, signature_check_count, CheckBudget,
    Error, SchemeSizes, SignatureChecker, SpendingInput, MAX_INPUT_CHECKS, OP_CHECKPQSIG,
    OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY,
};
use crate::{
    interpreter::{self, Flags},
    script,
};

/// The stand-in signature size: what each check costs.
const SIG: usize = 100;
const KEY: usize = 4;
/// The `SIGHASH_ALL` byte that PQ signatures carried before ZIP 273 dropped it.
const FORMER_HASH_TYPE: u8 = 0x01;
const SIZES: SchemeSizes = SchemeSizes {
    public_key_bytes: KEY,
    signature_bytes: NonZeroUsize::MIN.saturating_add(SIG - 1),
};

// The PQ checking opcodes, which the comments below call by these short names.
const CHECKSIG: u8 = OP_CHECKPQSIG;
const CHECKSIGVERIFY: u8 = OP_CHECKPQSIGVERIFY;
const CHECKSIGADD: u8 = OP_CHECKPQSIGADD;
// The legacy checking opcodes, which a PQ script may not contain.
const LEGACY_CHECKSIG: u8 = 0xac;
const LEGACY_CHECKSIGVERIFY: u8 = 0xad;
const CHECKMULTISIG: u8 = 0xae;
const CHECKMULTISIGVERIFY: u8 = 0xaf;
const NUMEQUAL: u8 = 0x9c;
const NOT: u8 = 0x91;
const DUP: u8 = 0x76;
const DROP: u8 = 0x75;
const SWAP: u8 = 0x7c;
const ROT: u8 = 0x7b;
const NIP: u8 = 0x77;
// The copy opcodes other than DUP, which a PQ script may not contain.
const TWO_DUP: u8 = 0x6e;
const THREE_DUP: u8 = 0x6f;
const TWO_OVER: u8 = 0x70;
const IFDUP: u8 = 0x73;
const OVER: u8 = 0x78;
const PICK: u8 = 0x79;
const TUCK: u8 = 0x7d;
const REFUSED_COPIES: [u8; 6] = [TWO_DUP, THREE_DUP, OVER, TWO_OVER, PICK, TUCK];
const IF: u8 = 0x63;
const ENDIF: u8 = 0x68;
const EQUALVERIFY: u8 = 0x88;
// The 160-bit hashes, which a PQ script may not contain, and the hashes it keeps.
const RIPEMD160: u8 = 0xa6;
const SHA1: u8 = 0xa7;
const SHA256: u8 = 0xa8;
const HASH160: u8 = 0xa9;
const HASH256: u8 = 0xaa;

struct Signer {
    checks: Cell<usize>,
}

impl Signer {
    fn new() -> Self {
        Self {
            checks: Cell::new(0),
        }
    }
}

impl SignatureChecker for Signer {
    fn check_signature(
        &self,
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, interpreter::Error> {
        // The evaluator decides declines and wrong sizes itself, before any check reaches here.
        assert_eq!((signature.len(), public_key.len()), (SIG, KEY));
        self.checks.set(self.checks.get() + 1);
        Ok(signature.iter().all(|byte| *byte == public_key[0]))
    }

    fn check_lock_time(&self, _: i64) -> bool {
        false
    }
}

fn key(id: u8) -> Vec<u8> {
    vec![id; KEY]
}

/// A valid signature by `key(id)`.
fn sig(id: u8) -> Vec<u8> {
    vec![id; SIG]
}

/// The shortest push of `data`, as both the input and a script body must use.
pub(super) fn push(data: &[u8]) -> Vec<u8> {
    let mut bytes = match data {
        [] => return vec![0x00],
        [0x81] => return vec![0x4f],
        [n @ 1..=16] => return vec![0x50 + n],
        _ if data.len() < 0x4c => vec![data.len() as u8],
        _ if data.len() < 0x100 => vec![0x4c, data.len() as u8],
        _ if data.len() < 0x10000 => {
            let mut bytes = vec![0x4d];
            bytes.extend_from_slice(&(data.len() as u16).to_le_bytes());
            bytes
        }
        _ => {
            let mut bytes = vec![0x4e];
            bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
            bytes
        }
    };
    bytes.extend_from_slice(data);
    bytes
}

fn number(n: u8) -> u8 {
    assert!((1..=16).contains(&n));
    0x50 + n
}

/// The input script that pushes `arguments`, bottom of the stack first, and then `body`.
fn input_script(arguments: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    let mut input: Vec<u8> = arguments.iter().flat_map(|item| push(item)).collect();
    input.extend(push(body));
    input
}

/// Spends `body` with `arguments` (bottom of the stack first) as a real input would, returning
/// the result and the number of checks that reached the signer.
fn run(arguments: &[Vec<u8>], body: &[u8]) -> (Result<bool, Error>, usize) {
    let signer = Signer::new();
    let result = run_with(&signer, arguments, body);
    (result, signer.checks.get())
}

/// Spends `body` with `arguments` as a real input would, checking signatures with `checker`.
fn run_with(
    checker: &dyn SignatureChecker,
    arguments: &[Vec<u8>],
    body: &[u8],
) -> Result<bool, Error> {
    let input = input_script(arguments, body);
    let spend = SpendingInput::scan(&input).expect("the input scans");
    eval_script(&spend, &script_commitment(spend.body()), SIZES, checker)
}

/// The check budget of a real input carrying these arguments and this body.
fn budget(arguments: &[Vec<u8>], body: &[u8]) -> usize {
    SpendingInput::scan(&input_script(arguments, body))
        .expect("the input scans")
        .check_budget(SIZES)
}

fn failed_with(result: &Result<bool, Error>, expected: interpreter::Error) -> bool {
    matches!(result, Err(Error::Script(script::Error::Interpreter(_, error))) if *error == expected)
}

/// `<K1> CHECKSIG <K2> CHECKSIGADD ... <Kn> CHECKSIGADD <k> NUMEQUAL`.
fn threshold(keys: &[Vec<u8>], required: u8) -> Vec<u8> {
    let mut body = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        body.extend(push(key));
        body.push(if index == 0 { CHECKSIG } else { CHECKSIGADD });
    }
    body.extend(push(&[required]));
    body.push(NUMEQUAL);
    body
}

/// The arguments for `threshold`, one per key, the first key's on top of the stack.
fn slots(signers: &[Option<u8>]) -> Vec<Vec<u8>> {
    signers
        .iter()
        .rev()
        .map(|signer| signer.map_or_else(Vec::new, sig))
        .collect()
}

#[test]
fn a_k_of_n_runs_exactly_k_checks_up_to_the_input_cap() {
    // Well past the twenty keys CHECKMULTISIG allows, and the twenty checks an input may run.
    let n = 30u8;
    let keys: Vec<_> = (1..=n).map(key).collect();
    for required in 1..=n {
        let body = threshold(&keys, required);
        // Signers spread across the slots, not only the first ones.
        let signers: Vec<_> = (1..=n)
            .map(|id| {
                (u32::from(id) * u32::from(required) % u32::from(n) < u32::from(required))
                    .then_some(id)
            })
            .collect();
        let signed = signers.iter().flatten().count();
        let arguments = slots(&signers);
        let (result, checks) = run(&arguments, &body);
        assert_eq!(signature_check_count(&script::Code(body)), u32::from(n));
        if signed > MAX_INPUT_CHECKS {
            // Every signature pays for its check, but no input runs more than the cap.
            assert!(
                failed_with(&result, interpreter::Error::PqCheckBudget),
                "{required}-of-{n}"
            );
            assert_eq!(checks, MAX_INPUT_CHECKS, "{required}-of-{n}");
            continue;
        }
        assert_eq!(checks, signed, "{required}-of-{n}");
        assert_eq!(
            result,
            Ok(signed == usize::from(required)),
            "{required}-of-{n}"
        );
    }
}

#[test]
fn no_input_runs_more_than_twenty_checks_however_large() {
    // The spec's cap: min(floor(L / signature size), 20).
    assert_eq!(MAX_INPUT_CHECKS, 20);
    let per_check = SIZES.signature_bytes;
    assert_eq!(
        CheckBudget::new(19 * SIG + SIG - 1, per_check).max_checks(),
        19
    );
    assert_eq!(CheckBudget::new(20 * SIG, per_check).max_checks(), 20);
    assert_eq!(CheckBudget::new(21 * SIG, per_check).max_checks(), 20);
    assert_eq!(CheckBudget::new(usize::MAX, per_check).max_checks(), 20);

    // A 20-of-20 with every signature passes; a 21-of-21 with every signature carries the
    // bytes for 21 checks but stops at the twenty-first, before its signature is checked.
    for (n, passes) in [(20u8, true), (21, false)] {
        let keys: Vec<_> = (1..=n).map(key).collect();
        let body = threshold(&keys, n);
        let signers: Vec<_> = (1..=n).map(Some).collect();
        let arguments = slots(&signers);
        assert!(budget(&arguments, &body) == MAX_INPUT_CHECKS);
        let (result, checks) = run(&arguments, &body);
        if passes {
            assert_eq!((result, checks), (Ok(true), 20));
        } else {
            assert!(failed_with(&result, interpreter::Error::PqCheckBudget));
            assert_eq!(checks, MAX_INPUT_CHECKS);
        }
    }
}

#[test]
fn every_k_of_n_with_k_signers_passes() {
    let keys: Vec<_> = (1..=5).map(key).collect();
    let body = threshold(&keys, 2);
    for first in 1..=5u8 {
        for second in first + 1..=5 {
            let signers: Vec<_> = (1..=5)
                .map(|id| (id == first || id == second).then_some(id))
                .collect();
            assert_eq!(run(&slots(&signers), &body), (Ok(true), 2));
        }
    }
    // One signer short is false, not an error: the count simply does not match.
    assert_eq!(
        run(&slots(&[Some(1), None, None, None, None]), &body),
        (Ok(false), 1)
    );
    // A signature in the wrong key's slot is an invalid non-empty signature.
    let (result, checks) = run(&slots(&[Some(2), Some(1), None, None, None]), &body);
    assert!(failed_with(&result, interpreter::Error::PqNullFail));
    assert_eq!(checks, 1, "the spend stops at the first failed signature");
}

#[test]
fn checking_a_copied_signature_is_over_budget() {
    // DUP <A> CHECKSIGVERIFY <A> CHECKSIG: one signature, checked twice. The stand-in
    // signature is under the 520 bytes DUP may copy, so the budget, not the DUP limit,
    // refuses the copy's check.
    let mut body = vec![DUP];
    body.extend(push(&key(1)));
    body.push(CHECKSIGVERIFY);
    body.extend(push(&key(1)));
    body.push(CHECKSIG);
    let (result, checks) = run(&[sig(1)], &body);
    assert!(failed_with(&result, interpreter::Error::PqCheckBudget));
    assert_eq!(checks, 1, "the copy is refused before its check runs");
    // The same body is fine when the copy is not a copy.
    let mut honest = vec![];
    honest.extend(push(&key(1)));
    honest.push(CHECKSIGVERIFY);
    honest.extend(push(&key(1)));
    honest.push(CHECKSIG);
    assert_eq!(run(&[sig(1), sig(1)], &honest), (Ok(true), 2));
}

#[test]
fn checks_of_a_copied_signature_stop_at_the_budget() {
    // (DUP <A> CHECKSIGVERIFY) x 99 then <A> CHECKSIG: 199 operations, 100 checks of one
    // signature.
    let mut verify_copies = Vec::new();
    for _ in 0..99 {
        verify_copies.push(DUP);
        verify_copies.extend(push(&key(1)));
        verify_copies.push(CHECKSIGVERIFY);
    }
    verify_copies.extend(push(&key(1)));
    verify_copies.push(CHECKSIG);

    // The CHECKSIGADD form: 0, then (SWAP DUP ROT <A> CHECKSIGADD) x 45, NIP, then
    // count = 45. Each round copies the signature from under the count.
    let mut add_copies = vec![0x00];
    for _ in 0..45 {
        add_copies.extend([SWAP, DUP, ROT]);
        add_copies.extend(push(&key(1)));
        add_copies.push(CHECKSIGADD);
    }
    add_copies.push(NIP);
    add_copies.extend(push(&[45]));
    add_copies.push(NUMEQUAL);

    for (body, intended) in [(verify_copies, 100u32), (add_copies, 45)] {
        assert_eq!(signature_check_count(&script::Code(body.clone())), intended);
        // Every byte of the input pays, the revealed script's included, so the long script
        // buys a few checks of its own here; with real signature sizes a script (at most
        // 10,000 bytes) is worth at most one. What it cannot do is run more checks than
        // its bytes pay for.
        let affordable = budget(&[sig(1)], &body);
        assert!(affordable < intended as usize);
        let (result, checks) = run(&[sig(1)], &body);
        assert!(failed_with(&result, interpreter::Error::PqCheckBudget));
        assert_eq!(
            checks, affordable,
            "the first check past the budget never runs"
        );
    }
}

/// `SWAP DROP`, which discards a junk argument, then `copies` checks of the one signature.
fn padded_body(copies: usize) -> Vec<u8> {
    let mut body = vec![SWAP, DROP];
    for _ in 1..copies {
        body.push(DUP);
        body.extend(push(&key(1)));
        body.push(CHECKSIGVERIFY);
    }
    body.extend(push(&key(1)));
    body.push(CHECKSIG);
    body
}

/// Runs [`padded_body`] on `<junk> <sig>`.
fn padded(junk: usize, copies: usize) -> (Result<bool, Error>, usize) {
    run(&[vec![0xee; junk], sig(1)], &padded_body(copies))
}

/// The serialized size of the input [`padded`] runs.
fn padded_input_bytes(junk: usize, copies: usize) -> usize {
    push(&vec![0xee; junk]).len() + push(&sig(1)).len() + push(&padded_body(copies)).len()
}

#[test]
fn padding_buys_checks_only_at_the_price_of_a_signature() {
    for copies in [2, 3, 5] {
        // The least junk that pays for every check, found by search, since push prefixes
        // grow with the junk.
        let junk = (0..copies * SIG)
            .find(|&junk| padded_input_bytes(junk, copies) >= copies * SIG)
            .unwrap();
        assert_eq!(padded(junk, copies), (Ok(true), copies), "{copies} checks");
        // A byte less, and the last check is refused before it runs.
        let (result, checks) = padded(junk - 1, copies);
        assert!(failed_with(&result, interpreter::Error::PqCheckBudget));
        assert_eq!(checks, copies - 1);
        // Never more checks than the input's bytes divided by the signature size.
        assert!(padded_input_bytes(junk, copies) / SIG >= copies);
        assert!(padded_input_bytes(junk - 1, copies) / SIG < copies);
    }
}

#[test]
fn empty_signatures_are_free() {
    // 99 declined checks and a true result: no budget is needed for any of them.
    let mut body = Vec::new();
    for _ in 0..99 {
        body.push(0x00);
        body.extend(push(&key(1)));
        body.extend([CHECKSIG, DROP]);
    }
    body.push(number(1));
    assert_eq!(run(&[], &body), (Ok(true), 0));
}

#[test]
fn a_failed_non_empty_signature_invalidates_the_spend() {
    let wrong = sig(2);
    for opcode in [CHECKSIG, CHECKSIGVERIFY] {
        let mut body = push(&key(1));
        body.push(opcode);
        if opcode == CHECKSIGVERIFY {
            body.push(number(1));
        }
        let (result, checks) = run(core::slice::from_ref(&wrong), &body);
        assert!(
            failed_with(&result, interpreter::Error::PqNullFail),
            "{opcode:#x}"
        );
        assert_eq!(checks, 1);
    }
    // NOT cannot turn a bad signature into a passing spend.
    let mut negated = push(&key(1));
    negated.extend([CHECKSIG, NOT]);
    assert!(failed_with(
        &run(core::slice::from_ref(&wrong), &negated).0,
        interpreter::Error::PqNullFail
    ));
    // Nor can CHECKSIGADD count it as a decline.
    let mut added = vec![0x00];
    added.extend(push(&key(1)));
    added.extend([CHECKSIGADD, 0x00, NUMEQUAL]);
    assert!(failed_with(
        &run(&[wrong], &added).0,
        interpreter::Error::PqNullFail
    ));
}

#[test]
fn checkpqsigadd_counts_signers_and_checks_its_operands() {
    // (sig n pubkey -- n'), with n taken from the script.
    let mut body = vec![number(5)];
    body.extend(push(&key(1)));
    body.extend([CHECKSIGADD, number(6), NUMEQUAL]);
    assert_eq!(run(&[sig(1)], &body), (Ok(true), 1));
    let mut declined = vec![number(5)];
    declined.extend(push(&key(1)));
    declined.extend([CHECKSIGADD, number(5), NUMEQUAL]);
    assert_eq!(run(&[vec![]], &declined), (Ok(true), 0));

    // Too few operands.
    let mut short = push(&key(1));
    short.push(CHECKSIGADD);
    assert!(failed_with(
        &run(&[sig(1)], &short).0,
        interpreter::Error::InvalidStackOperation(Some((2, 2)))
    ));
    // n is a number of at most four bytes.
    let mut wide = push(&[1, 0, 0, 0, 0]);
    wide.extend(push(&key(1)));
    wide.push(CHECKSIGADD);
    assert!(matches!(
        run(&[vec![]], &wide).0,
        Err(Error::Script(script::Error::Interpreter(
            _,
            interpreter::Error::Num(_)
        )))
    ));
    // n is minimally encoded, so a count taken from the input has one spelling.
    let mut from_input = push(&key(1));
    from_input.extend([CHECKSIGADD, number(1), NUMEQUAL]);
    assert_eq!(run(&[sig(1), vec![]], &from_input), (Ok(true), 1));
    assert!(matches!(
        run(&[sig(1), vec![0x00]], &from_input).0,
        Err(Error::Script(script::Error::Interpreter(
            _,
            interpreter::Error::Num(_)
        )))
    ));
    // A malformed key aborts, as for CHECKSIG.
    let mut bad_key = vec![0x00];
    bad_key.extend(push(&[1; KEY - 1]));
    bad_key.push(CHECKSIGADD);
    assert!(failed_with(
        &run(&[sig(1)], &bad_key).0,
        interpreter::Error::PubKeyType
    ));
}

#[test]
fn pq_checks_count_against_the_operation_limit_even_when_skipped() {
    for opcode in [CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD] {
        let skipped = |count: usize| {
            let mut body = vec![0x00, IF];
            body.extend(vec![opcode; count]);
            body.extend([ENDIF, number(1)]);
            run(&[], &body).0
        };
        // IF and ENDIF are two operations of the 201.
        assert_eq!(skipped(199), Ok(true), "{opcode:#x}");
        assert!(
            failed_with(&skipped(200), interpreter::Error::OpCount),
            "{opcode:#x}"
        );
    }
}

#[test]
fn legacy_signature_checks_are_invalid_anywhere_in_a_pq_script() {
    for opcode in [LEGACY_CHECKSIG, LEGACY_CHECKSIGVERIFY] {
        // Executed, with a signature the PQ check would accept.
        let mut executed = push(&key(1));
        executed.push(opcode);
        // Skipped, at the end of an otherwise passing script.
        let skipped = vec![number(1), 0x00, IF, opcode, ENDIF];
        for (arguments, body) in [(vec![sig(1)], executed), (vec![], skipped)] {
            let (result, checks) = run(&arguments, &body);
            assert!(
                failed_with(&result, interpreter::Error::PqLegacyCheckSig),
                "{body:?}"
            );
            assert_eq!(checks, 0);
        }
    }
}

#[test]
fn multisig_is_invalid_anywhere_in_a_pq_script() {
    for opcode in [CHECKMULTISIG, CHECKMULTISIGVERIFY] {
        // Executed as a 1-of-1, with a signature the PQ check would accept.
        let mut executed = vec![0x00, number(1)];
        executed.extend(push(&key(1)));
        executed.extend([number(1), opcode]);
        // Skipped, at the end of an otherwise passing script.
        let skipped = vec![number(1), 0x00, IF, opcode, ENDIF];
        for (arguments, body) in [(vec![sig(1)], executed), (vec![], skipped)] {
            let (result, checks) = run(&arguments, &body);
            assert!(
                failed_with(&result, interpreter::Error::PqMultisig),
                "{body:?}"
            );
            assert_eq!(checks, 0);
        }
    }
}

/// `<hash> <digest> EQUALVERIFY <K1> CHECKSIG`: a hash lock that key 1 also signs for,
/// spent with key 1's signature and the preimage.
fn hash_lock(hash: u8, digest: &[u8]) -> Vec<u8> {
    let mut body = vec![hash];
    body.extend(push(digest));
    body.push(EQUALVERIFY);
    body.extend(push(&key(1)));
    body.push(CHECKSIG);
    body
}

#[test]
fn a_hash_lock_takes_sha256_or_hash256_but_no_160_bit_hash() {
    let preimage = [7; 32];
    let sha256 = |data: &[u8]| Sha256::digest(data).to_vec();
    let arguments = [sig(1), preimage.to_vec()];

    for (hash, digest) in [
        (SHA256, sha256(&preimage)),
        (HASH256, sha256(&sha256(&preimage))),
    ] {
        assert_eq!(
            run(&arguments, &hash_lock(hash, &digest)),
            (Ok(true), 1),
            "{hash:#x}"
        );
    }

    // The same lock with the right preimage and signature fails before any check runs.
    for (hash, digest) in [
        (RIPEMD160, Ripemd160::digest(preimage).to_vec()),
        (SHA1, Sha1::digest(preimage).to_vec()),
        (HASH160, Ripemd160::digest(sha256(&preimage)).to_vec()),
    ] {
        let (result, checks) = run(&arguments, &hash_lock(hash, &digest));
        assert!(
            failed_with(&result, interpreter::Error::Pq160BitHash),
            "{hash:#x}"
        );
        assert_eq!(checks, 0, "{hash:#x}");
    }
}

#[test]
fn the_160_bit_hashes_are_invalid_anywhere_in_a_pq_script() {
    for hash in [RIPEMD160, SHA1, HASH160] {
        // Skipped, at the end of an otherwise passing script.
        let skipped = vec![number(1), 0x00, IF, hash, ENDIF];
        assert!(
            failed_with(&run(&[], &skipped).0, interpreter::Error::Pq160BitHash),
            "{hash:#x}"
        );
        // As pushed data, in the script or in an argument, the byte is not an opcode.
        let mut pushed = push(&[hash]);
        pushed.extend([DROP, number(1)]);
        assert_eq!(run(&[], &pushed), (Ok(true), 0), "{hash:#x}");
        assert_eq!(
            run(&[vec![hash]], &[DROP, number(1)]),
            (Ok(true), 0),
            "{hash:#x}"
        );
    }
}

#[test]
fn the_copy_opcodes_other_than_dup_and_ifdup_are_invalid_anywhere_in_a_pq_script() {
    for copy in REFUSED_COPIES {
        // Executed, on enough items for any of them, before a check that would pass.
        let mut executed = vec![number(1), number(1), number(1), number(1), copy];
        executed.extend(push(&key(1)));
        executed.push(CHECKSIG);
        let (result, checks) = run(&[sig(1)], &executed);
        assert!(
            failed_with(&result, interpreter::Error::PqCopyOpcode),
            "{copy:#x}"
        );
        assert_eq!(checks, 0, "{copy:#x}");
        // Skipped, at the end of an otherwise passing script.
        let skipped = vec![number(1), 0x00, IF, copy, ENDIF];
        assert!(
            failed_with(&run(&[], &skipped).0, interpreter::Error::PqCopyOpcode),
            "{copy:#x}"
        );
        // As pushed data, in the script or in an argument, the byte is not an opcode.
        let mut pushed = push(&[copy]);
        pushed.extend([DROP, number(1)]);
        assert_eq!(run(&[], &pushed), (Ok(true), 0), "{copy:#x}");
        assert_eq!(
            run(&[vec![copy]], &[DROP, number(1)]),
            (Ok(true), 0),
            "{copy:#x}"
        );
    }
}

#[test]
fn dup_still_copies_a_key_in_a_pq_script() {
    // <sig> <key> | DUP SHA256 <digest> EQUALVERIFY CHECKSIG: the key-hash shape.
    let digest = Sha256::digest(key(1)).to_vec();
    let mut body = vec![DUP, SHA256];
    body.extend(push(&digest));
    body.extend([EQUALVERIFY, CHECKSIG]);
    assert_eq!(run(&[sig(1), key(1)], &body), (Ok(true), 1));
}

#[test]
fn ifdup_still_copies_only_a_true_item_in_a_pq_script() {
    // A true item is copied, so dropping the copy leaves the original.
    assert_eq!(run(&[], &[number(1), IFDUP, DROP]), (Ok(true), 0));
    // A false item is not copied, so the script ends on that one item.
    assert_eq!(run(&[], &[0x00, IFDUP, NOT]), (Ok(true), 0));
}

#[test]
fn legacy_scripts_keep_their_meaning_for_every_opcode() {
    let legacy = |pub_key: Vec<u8>| {
        script::Raw::from_raw_parts(vec![], pub_key)
            .eval(
                Flags::CHECKLOCKTIMEVERIFY,
                &interpreter::NullSignatureChecker(),
            )
            .map_err(|(_, error)| error)
    };
    // The PQ opcodes stay unknown opcodes: fatal when executed, harmless when skipped.
    for opcode in [CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD] {
        assert!(
            matches!(
                legacy(vec![opcode]),
                Err(script::Error::Interpreter(_, interpreter::Error::BadOpcode))
            ),
            "{opcode:#x}"
        );
        assert_eq!(
            legacy(vec![0x00, IF, opcode, ENDIF, number(1)]),
            Ok(true),
            "{opcode:#x}"
        );
    }
    // And a legacy zero-of-zero multisig and a declined legacy CHECKSIG still run.
    assert_eq!(legacy(vec![0x00, 0x00, 0x00, CHECKMULTISIG]), Ok(true));
    assert_eq!(legacy(vec![0x00, 0x00, LEGACY_CHECKSIG, NOT]), Ok(true));
    // Every copy opcode still runs in a legacy script.
    for copy in REFUSED_COPIES {
        assert_eq!(
            legacy(vec![number(1), number(1), number(1), number(1), copy]),
            Ok(true),
            "{copy:#x}"
        );
    }
    // The 160-bit hashes still run in a legacy script, as P2PKH and P2SH need.
    for hash in [RIPEMD160, SHA1, HASH160] {
        assert_eq!(
            legacy(vec![number(1), hash, DROP, number(1)]),
            Ok(true),
            "{hash:#x}"
        );
    }
}

#[test]
fn the_check_count_covers_every_branch_and_stops_where_parsing_does() {
    let mut body = push(&key(1));
    body.extend([CHECKSIG, IF, CHECKSIGVERIFY, 0x67, CHECKSIGADD, ENDIF]);
    assert_eq!(signature_check_count(&script::Code(body.clone())), 3);
    // A disabled opcode adds nothing and counting continues past it.
    body.extend([0x7e, CHECKSIG]);
    assert_eq!(signature_check_count(&script::Code(body.clone())), 4);
    // So does a push over 520 bytes, which the shared parser reads past but never executes.
    body.extend(push(&[1; 521]));
    body.push(CHECKSIG);
    assert_eq!(signature_check_count(&script::Code(body.clone())), 5);
    // A truncated push ends it.
    body.extend([0x4c, 0x05, CHECKSIG]);
    assert_eq!(signature_check_count(&script::Code(body)), 5);
}

/// Each checking opcode with `signature` for key 1, and the count operand where it takes one.
fn each_check(signature: &[u8]) -> Vec<(u8, Result<bool, Error>, usize)> {
    [CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD]
        .into_iter()
        .map(|opcode| {
            let mut body = Vec::new();
            if opcode == CHECKSIGADD {
                body.push(0x00);
            }
            body.extend(push(&key(1)));
            body.push(opcode);
            if opcode == CHECKSIGVERIFY {
                body.push(number(1));
            }
            let (result, checks) = run(&[signature.to_vec()], &body);
            (opcode, result, checks)
        })
        .collect()
}

#[test]
fn every_checking_opcode_passes_the_full_signature_to_the_checker() {
    for (opcode, result, checks) in each_check(&sig(1)) {
        assert_eq!((result, checks), (Ok(true), 1), "{opcode:#x}");
    }
    // Mutating the last byte invalidates the signature in the checker, not as a hash type.
    let mut invalid = sig(1);
    *invalid.last_mut().unwrap() = 0x81;
    for (opcode, result, checks) in each_check(&invalid) {
        assert!(
            failed_with(&result, interpreter::Error::PqNullFail),
            "{opcode:#x}: {result:?}"
        );
        assert_eq!(checks, 1, "{opcode:#x}");
    }
    // Appending the former trailing hash type byte fails the signature size check before
    // the signer runs.
    let mut suffixed = sig(1);
    suffixed.push(FORMER_HASH_TYPE);
    for (opcode, result, checks) in each_check(&suffixed) {
        assert!(
            failed_with(&result, interpreter::Error::PqSignatureSize),
            "{opcode:#x}: {result:?}"
        );
        assert_eq!(checks, 0, "{opcode:#x}");
    }
}

/// A check is charged to the input's byte budget before its signature is examined.
#[test]
fn an_invalid_signature_is_checked_after_the_budget_charge() {
    let mut body = push(&key(1));
    body.push(CHECKSIG);
    let mut invalid = sig(1);
    *invalid.last_mut().unwrap() = 0x81;
    let run_with = |input_bytes| {
        let signer = Signer::new();
        let budget = CheckBudget::new(input_bytes, SIZES.signature_bytes);
        let result = eval_body(
            &push(&invalid),
            &script::Code(body.clone()),
            SIZES,
            &signer,
            budget,
        );
        (result, signer.checks.get())
    };
    let (result, checks) = run_with(SIG - 1);
    assert!(failed_with(&result, interpreter::Error::PqCheckBudget));
    assert_eq!(checks, 0);
    let (result, checks) = run_with(SIG);
    assert!(failed_with(&result, interpreter::Error::PqNullFail));
    assert_eq!(checks, 1);
}

#[test]
fn a_declined_signature_still_needs_a_well_formed_key_under_every_opcode() {
    let declined = |opcode: u8, key_bytes: usize| {
        let mut body = Vec::new();
        if opcode == CHECKSIGADD {
            body.push(0x00);
        }
        body.extend(push(&vec![1; key_bytes]));
        body.push(opcode);
        // A decline leaves false or a zero count, which NOT turns into a passing result.
        body.push(if opcode == CHECKSIGVERIFY {
            number(1)
        } else {
            NOT
        });
        run(&[vec![]], &body)
    };
    for opcode in [CHECKSIG, CHECKSIGVERIFY, CHECKSIGADD] {
        for key_bytes in [KEY - 1, KEY + 1] {
            let (result, checks) = declined(opcode, key_bytes);
            assert!(
                failed_with(&result, interpreter::Error::PubKeyType),
                "{opcode:#x} with a {key_bytes}-byte key: {result:?}"
            );
            assert_eq!(checks, 0);
        }
    }
    // With a well-formed key, a decline is false: CHECKSIG and CHECKSIGADD go on, and
    // CHECKSIGVERIFY fails as a VERIFY does.
    assert_eq!(declined(CHECKSIG, KEY), (Ok(true), 0));
    assert_eq!(declined(CHECKSIGADD, KEY), (Ok(true), 0));
    let (result, checks) = declined(CHECKSIGVERIFY, KEY);
    assert!(failed_with(&result, interpreter::Error::Verify));
    assert_eq!(checks, 0);
}

#[test]
fn the_neighbours_of_the_pq_opcodes_are_not_defined() {
    // 0xb9 is the legacy NOP10, which a PQ script keeps as a no-op; 0xbd is unknown
    // everywhere.
    assert_eq!(run(&[], &[0xb9, number(1)]), (Ok(true), 0));
    for body in [vec![0xbd, number(1)], vec![number(1), 0xbd]] {
        assert!(
            failed_with(&run(&[], &body).0, interpreter::Error::BadOpcode),
            "{body:?}"
        );
    }
    // An unknown byte in a branch that never runs is harmless, as in legacy scripts.
    assert_eq!(run(&[], &[0x00, IF, 0xbd, ENDIF, number(1)]), (Ok(true), 0));
}

/// The evaluator, not the caller's checker, holds every key and signature to the scheme's
/// sizes, so even a checker that accepts everything cannot admit a wrong-sized one.
#[test]
fn the_scheme_sizes_hold_whatever_the_checker_accepts() {
    struct AcceptsEverything;
    impl SignatureChecker for AcceptsEverything {
        fn check_signature(&self, _: &[u8], _: &[u8]) -> Result<bool, interpreter::Error> {
            Ok(true)
        }

        fn check_lock_time(&self, _: i64) -> bool {
            false
        }
    }
    let run_lenient = |signature: Vec<u8>, key_bytes: usize| {
        // <key> CHECKSIG, then NOT for a decline, so that only the size rules can fail it.
        let mut body = push(&vec![1; key_bytes]);
        body.push(CHECKSIG);
        if signature.is_empty() {
            body.push(NOT);
        }
        run_with(&AcceptsEverything, &[signature], &body)
    };
    assert_eq!(run_lenient(vec![], KEY), Ok(true));
    assert_eq!(run_lenient(sig(1), KEY), Ok(true));
    for key_bytes in [0, KEY - 1, KEY + 1] {
        for signature in [vec![], sig(1)] {
            assert!(
                failed_with(
                    &run_lenient(signature.clone(), key_bytes),
                    interpreter::Error::PubKeyType
                ),
                "a {key_bytes}-byte key with a {}-byte signature",
                signature.len()
            );
        }
    }
    // One byte either side; much shorter, and the input could not pay for the check.
    for signature_bytes in [SIG - 1, SIG + 1] {
        let signature = vec![1; signature_bytes];
        assert!(
            failed_with(
                &run_lenient(signature, KEY),
                interpreter::Error::PqSignatureSize
            ),
            "a {signature_bytes}-byte signature"
        );
    }
}

/// A checker for spends that check no signatures: it answers every `CHECKLOCKTIMEVERIFY`
/// with `satisfied` and records the lock time it was asked about.
struct LockTimeChecker {
    satisfied: bool,
    asked: Cell<Option<i64>>,
}

impl LockTimeChecker {
    fn new(satisfied: bool) -> Self {
        Self {
            satisfied,
            asked: Cell::new(None),
        }
    }
}

impl SignatureChecker for LockTimeChecker {
    fn check_signature(&self, _: &[u8], _: &[u8]) -> Result<bool, interpreter::Error> {
        unreachable!("these spends check no signatures")
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.asked.set(Some(lock_time));
        self.satisfied
    }
}

const CHECKLOCKTIMEVERIFY: u8 = 0xb1;
/// `OP_NOP3`, which Bitcoin's BIP 112 made `CHECKSEQUENCEVERIFY` and Zcash did not.
const NOP3: u8 = 0xb2;

/// `<lock_time> CHECKLOCKTIMEVERIFY DROP 1`, with `lock_time` pushed as `encoded`.
fn lock_time_body(encoded: &[u8]) -> Vec<u8> {
    let mut body = push(encoded);
    body.extend([CHECKLOCKTIMEVERIFY, DROP, number(1)]);
    body
}

/// Spends `body` with no arguments, returning the result and the lock time the checker was
/// asked about.
fn run_lock_time(satisfied: bool, body: &[u8]) -> (Result<bool, Error>, Option<i64>) {
    let checker = LockTimeChecker::new(satisfied);
    let result = run_with(&checker, &[], body);
    (result, checker.asked.get())
}

/// A PQ spend takes no flags, and `CHECKLOCKTIMEVERIFY` is enforced in it regardless: the
/// argument reaches the caller's checker, whose answer decides the spend.
#[test]
fn checklocktimeverify_is_enforced_through_the_callers_checker() {
    for lock_time in [0, 16, 500, 499_999_999, 500_000_000, 0x7f_ffff_ffff] {
        let body = lock_time_body(&crate::num::serialize(lock_time));
        assert_eq!(run_lock_time(true, &body), (Ok(true), Some(lock_time)));
        let (result, asked) = run_lock_time(false, &body);
        assert!(
            failed_with(&result, interpreter::Error::UnsatisfiedLockTime),
            "lock time {lock_time}"
        );
        assert_eq!(asked, Some(lock_time));
    }
}

/// The rules on the argument itself hold before the checker is asked anything.
#[test]
fn checklocktimeverify_rejects_a_bad_argument_without_asking_the_checker() {
    let (result, asked) = run_lock_time(true, &lock_time_body(&crate::num::serialize(-1)));
    assert!(failed_with(&result, interpreter::Error::NegativeLockTime));
    assert_eq!(asked, None);

    // 500 with a superfluous zero byte: every number a PQ script reads is minimal.
    let non_minimal = vec![0xf4, 0x01, 0x00];
    let (result, asked) = run_lock_time(true, &lock_time_body(&non_minimal));
    assert!(failed_with(
        &result,
        interpreter::Error::Num(crate::num::Error::NonMinimalEncoding(Some(non_minimal)))
    ));
    assert_eq!(asked, None);

    // 2^39 takes six bytes, past the five that `CHECKLOCKTIMEVERIFY` reads.
    let (result, asked) = run_lock_time(
        true,
        &lock_time_body(&crate::num::serialize(0x80_0000_0000)),
    );
    assert!(failed_with(
        &result,
        interpreter::Error::Num(crate::num::Error::Overflow {
            max_size: 5,
            actual: 6
        })
    ));
    assert_eq!(asked, None);
}

#[test]
fn checklocktimeverify_in_a_branch_that_does_not_run_is_not_checked() {
    let mut body = vec![0x00, IF];
    body.extend(lock_time_body(&crate::num::serialize(500)));
    body.extend([DROP, ENDIF, number(1)]);
    assert_eq!(run_lock_time(false, &body), (Ok(true), None));
}

/// `0xb2` stays `OP_NOP3` in a PQ script: it checks no relative lock time, and since no flag
/// discourages upgradable NOPs, it is allowed.
#[test]
fn nop3_is_still_a_nop() {
    let mut body = push(&crate::num::serialize(500));
    body.extend([NOP3, DROP, number(1)]);
    assert_eq!(run_lock_time(false, &body), (Ok(true), None));
}

/// The limits on an input script's shape: at least one push, at most 1,000, no `OP_RESERVED`, and a
/// body of at most 10,000 bytes.
#[test]
fn scan_enforces_the_input_script_limits() {
    let run = |input: &[u8]| {
        let spend = SpendingInput::scan(input)?;
        eval_script(
            &spend,
            &script_commitment(spend.body()),
            SIZES,
            &Signer::new(),
        )
    };

    assert_eq!(run(&[]), Err(Error::MissingBody));
    assert!(SpendingInput::scan(&[0; 1_000]).is_ok());
    assert!(SpendingInput::scan(&[0; 1_001]).is_err());

    // The body `DROP 1`, after an `OP_RESERVED` and after a push of the byte 0x50.
    assert_eq!(run(&[0x50, 0x02, DROP, 0x51]), Err(Error::NotPushOnly));
    assert_eq!(run(&[0x01, 0x50, 0x02, DROP, 0x51]), Ok(true));

    // A body of `size` bytes: skipped one-byte pushes, then `1`.
    let body = |size: usize| [vec![0x00, IF], vec![0x51; size - 4], vec![ENDIF, 0x51]].concat();
    assert_eq!(run(&push(&body(10_000))), Ok(true));
    assert_eq!(
        run(&push(&body(10_001))),
        Err(script::Error::ScriptSize(Some(10_001)).into())
    );
}

/// `CHECKPQSIGADD` reads a number of at most four bytes, and can push a longer one.
#[test]
fn checksigadd_reads_at_most_four_bytes() {
    let run = |n: &[u8], rest: &[u8]| {
        let body = [push(n), push(&key(1)), vec![CHECKSIGADD], rest.to_vec()].concat();
        let input = [push(&sig(1)), push(&body)].concat();
        let spend = SpendingInput::scan(&input).expect("the input is push-only");
        eval_script(
            &spend,
            &script_commitment(spend.body()),
            SIZES,
            &Signer::new(),
        )
    };
    const EQUAL: u8 = 0x87;
    let two_to_the_31 = [0x00, 0x00, 0x00, 0x80, 0x00];
    let equals = [push(&two_to_the_31), vec![EQUAL]].concat();

    assert_eq!(run(&[0xff, 0xff, 0xff, 0x7f], &equals), Ok(true));
    assert!(run(&two_to_the_31, &[]).is_err());
}

/// The opcodes that drop an argument or move it to the alternate stack and back take one of any
/// size.
#[test]
fn dropping_and_alternate_stack_opcodes_take_long_items() {
    let long = push(&[7; super::MAX_ARGUMENT_BYTES]);
    for (arguments, body) in [
        (vec![&long], vec![DROP, 0x51]),
        (vec![&long, &long], vec![0x6d, 0x51]),
        (vec![&long, &long], vec![NIP]),
        (vec![&long], vec![0x6b, 0x6c]),
    ] {
        let mut input: Vec<u8> = arguments.into_iter().flatten().copied().collect();
        input.extend(push(&body));
        let spend = SpendingInput::scan(&input).expect("the input is push-only");
        assert_eq!(
            eval_script(
                &spend,
                &script_commitment(spend.body()),
                SIZES,
                &Signer::new()
            ),
            Ok(true),
            "{body:x?}"
        );
    }
}

const TOALTSTACK: u8 = 0x6b;
/// `OP_RETURN`, which ends a script that executes it.
const RETURN: u8 = 0x6a;

/// A literal in the body is at most 520 bytes even in a branch that does not run: only an
/// argument can be longer.
#[test]
fn a_literal_over_520_bytes_is_invalid_even_where_it_does_not_run() {
    let with_literal = |size: usize| {
        let mut body = vec![0x00, IF];
        body.extend(push(&vec![1; size]));
        body.extend([ENDIF, number(1)]);
        run(&[], &body).0
    };
    assert_eq!(with_literal(520), Ok(true));
    assert_eq!(
        with_literal(521),
        Err(Error::Script(script::Error::Opcode(
            crate::opcode::Error::PushSize(Some(521))
        )))
    );
}

/// Only a push the body executes must be minimal: one in a branch that does not run may be
/// spelled any way.
#[test]
fn a_push_must_be_minimal_only_where_it_runs() {
    // `PUSHDATA1 0x01 0x20`, where the single byte 0x20 has the shorter `0x01 0x20`.
    let non_minimal = [0x4c, 0x01, 0x20];
    let mut skipped = vec![0x00, IF];
    skipped.extend(non_minimal);
    skipped.extend([DROP, ENDIF, number(1)]);
    assert_eq!(run(&[], &skipped).0, Ok(true));

    let mut executed = non_minimal.to_vec();
    executed.extend([DROP, number(1)]);
    assert!(failed_with(
        &run(&[], &executed).0,
        interpreter::Error::MinimalData
    ));
}

/// Runs `body` on `arguments` empty items, past the 1,000 pushes an input script allows, so
/// that the item limit itself is what fails.
fn run_on_empty_items(arguments: usize, body: &[u8]) -> Result<bool, Error> {
    eval_body(
        &vec![0x00; arguments],
        &script::Code(body.to_vec()),
        SIZES,
        &Signer::new(),
        CheckBudget::new(0, SIZES.signature_bytes),
    )
}

/// The 1,000-item limit holds before the first opcode, and after each one, over the main and
/// alternate stacks together.
#[test]
fn the_item_limit_counts_both_stacks_from_the_start() {
    let stack_size = |result: &Result<bool, Error>| {
        matches!(
            result,
            Err(Error::Script(script::Error::Interpreter(
                _,
                interpreter::Error::StackSize(_)
            )))
        )
    };
    // 1,001 arguments fail before the body runs, though it would drop one of them.
    assert!(stack_size(&run_on_empty_items(1_001, &[DROP])));
    // 1,000 are allowed until the body pushes one more.
    let result = run_on_empty_items(1_000, &[number(1)]);
    assert!(stack_size(&result), "{result:?}");
    let result = run_on_empty_items(1_000, &[DROP]);
    assert!(!stack_size(&result), "{result:?}");
    // 999 items and two pushes would fit on the main stack alone, after one item moves to the
    // alternate stack, but not across both.
    let result = run_on_empty_items(999, &[TOALTSTACK, number(1), number(1)]);
    assert!(stack_size(&result), "{result:?}");
    let result = run_on_empty_items(999, &[TOALTSTACK, number(1)]);
    assert!(!stack_size(&result), "{result:?}");
}

/// The final rule reads the main stack only: the alternate stack may keep items.
#[test]
fn items_left_on_the_alternate_stack_do_not_count_as_final_items() {
    assert_eq!(run(&[], &[number(1), TOALTSTACK, number(1)]).0, Ok(true));
    assert_eq!(
        run(&[], &[number(1), number(1)]).0,
        Err(Error::Script(script::Error::CleanStack))
    );
}

/// No P2SH: the body runs once, and a final item that spells a script is only an item. Run
/// as a script, `RETURN` would fail the spend.
#[test]
fn the_final_item_is_never_run_as_a_script() {
    assert_eq!(run(&[], &push(&[RETURN])).0, Ok(true));
    let mut returning = push(&[RETURN]);
    returning.push(RETURN);
    assert!(run(&[], &returning).0.is_err());
}

const VERIF: u8 = 0x65;
const VERNOTIF: u8 = 0x66;
const ELSE: u8 = 0x67;
const NOP: u8 = 0x61;

/// The error `check_body` gives `body`, if it refuses it, at the level a spend reports it.
fn body_error(body: &[u8]) -> Option<interpreter::Error> {
    match check_body(&script::Code(body.to_vec())) {
        Ok(()) => None,
        Err(Error::Script(script::Error::Interpreter(_, error))) => Some(error),
        Err(Error::Script(script::Error::UnclosedConditional(_))) => {
            Some(interpreter::Error::UnbalancedConditional)
        }
        Err(other) => panic!("unexpected {other:?}"),
    }
}

/// A body that no argument can rescue fails `check_body` with the error each spend gives it.
#[test]
fn check_body_refuses_what_fails_every_spend() {
    let mut too_many_operations = vec![NOP; 202];
    too_many_operations.push(number(1));
    let mut enough_operations = vec![NOP; 201];
    enough_operations.push(number(1));
    for (body, expected) in [
        (
            vec![0x00, IF, VERIF, ENDIF, number(1)],
            Some(interpreter::Error::BadOpcode),
        ),
        (
            vec![0x00, IF, VERNOTIF, ENDIF, number(1)],
            Some(interpreter::Error::BadOpcode),
        ),
        (too_many_operations, Some(interpreter::Error::OpCount)),
        (enough_operations, None),
        (
            vec![number(1), ENDIF],
            Some(interpreter::Error::UnbalancedConditional),
        ),
        (
            vec![number(1), ELSE],
            Some(interpreter::Error::UnbalancedConditional),
        ),
        (
            vec![number(1), IF, number(1)],
            Some(interpreter::Error::UnbalancedConditional),
        ),
        (vec![0x00, IF, ELSE, ENDIF, number(1)], None),
        (vec![0x00, IF, CHECKSIG, ENDIF, number(1)], None),
        // `VER` and `RESERVED` fail only where they run.
        (vec![0x00, IF, 0x62, 0x50, ENDIF, number(1)], None),
    ] {
        assert_eq!(body_error(&body), expected, "{body:x?}");
        if expected.is_some() {
            for arguments in [vec![], vec![vec![]], vec![vec![1]]] {
                assert!(run(&arguments, &body).0.is_err(), "{body:x?}");
            }
        }
    }
}

/// Over every body of up to two bytes, and every three-byte body from opcodes of each kind,
/// a body `check_body` refuses fails each spend tried with it.
#[test]
fn every_body_check_body_refuses_fails_a_spend() {
    let argument_sets: [Vec<Vec<u8>>; 4] =
        [vec![], vec![vec![]], vec![vec![1]], vec![vec![1], vec![1]]];
    let check = |body: &[u8]| {
        if check_body(&script::Code(body.to_vec())).is_err() {
            for arguments in &argument_sets {
                assert!(
                    run(arguments, body).0.is_err(),
                    "{body:x?} on {arguments:x?}"
                );
            }
        }
    };
    for first in 0..=u8::MAX {
        check(&[first]);
        for second in 0..=u8::MAX {
            check(&[first, second]);
        }
    }
    let kinds = [
        0x00,
        0x01,
        0x4c,
        0x4f,
        0x50,
        0x51,
        0x52,
        NOP,
        0x62,
        IF,
        0x64,
        VERIF,
        VERNOTIF,
        ELSE,
        ENDIF,
        0x69,
        RETURN,
        TOALTSTACK,
        0x6c,
        IFDUP,
        DROP,
        DUP,
        0x7a,
        SWAP,
        0x7e,
        0x82,
        0x87,
        EQUALVERIFY,
        NUMEQUAL,
        RIPEMD160,
        SHA256,
        LEGACY_CHECKSIG,
        CHECKMULTISIG,
        0xb1,
        0xb2,
        CHECKSIG,
        CHECKSIGVERIFY,
        CHECKSIGADD,
        0xbd,
        0xff,
    ];
    for a in kinds {
        for b in kinds {
            for c in kinds {
                check(&[a, b, c]);
            }
        }
    }
}

/// A spend must reveal the body its coin commits to: one that brings a body of its own, even
/// `1`, which any arguments satisfy, fails before anything runs.
#[test]
fn a_body_other_than_the_committed_one_fails_before_it_runs() {
    let committed = threshold(&[key(1)], 1);
    let commitment = script_commitment(&committed);
    let spend = |arguments: &[Vec<u8>], body: &[u8]| {
        let input = input_script(arguments, body);
        let signer = Signer::new();
        let spend = SpendingInput::scan(&input).expect("the input scans");
        (
            eval_script(&spend, &commitment, SIZES, &signer),
            signer.checks.get(),
        )
    };
    assert_eq!(spend(&[sig(1)], &committed), (Ok(true), 1));
    assert_eq!(spend(&[], &[number(1)]), (Err(Error::Commitment), 0));
    // The committed body's own spend, with one byte of the body changed.
    let mut altered = committed.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(spend(&[sig(1)], &altered), (Err(Error::Commitment), 0));
}
