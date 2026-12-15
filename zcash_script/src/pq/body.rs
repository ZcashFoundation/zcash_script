//! The standard PQ bodies: the single-key body of ZIP 273, and the threshold body whose shape
//! ZIP 48 Revision 1 uses.
//!
//! These cover what consensus sees. A body is an ordinary script, so they build it from opcodes
//! and read it with the script parser. They take keys as byte strings and the scheme's
//! [`SchemeSizes`], so they work for any signature scheme, and they refuse a key of any other size
//! than the scheme's: a spend checks every key's size, so a body holding one could never be spent,
//! and ZIP 273 says that "a wallet MUST NOT commit to a body that it cannot spend". The rules that
//! ZIP 48 adds for wallets (2 to 20 keys, pairwise distinct and sorted) are left to them.

use alloc::vec::Vec;

use super::{
    check_body, CheckOpcode, Error, SchemeSizes, MAX_ARGUMENT_BYTES, MAX_BODY_BYTES,
    MAX_INPUT_CHECKS, MAX_INPUT_SCRIPT_BYTES,
};
use crate::{
    interpreter, num, op,
    opcode::{push_value::LargeValue, PossiblyBad},
    pattern, pv,
    script::{self, Evaluable as _},
    Opcode,
};

/// The longest key, the most a script may push in one item.
const MAX_KEY_BYTES: usize = LargeValue::MAX_SIZE;

/// The most keys a threshold body may check: one operation each, and `OP_NUMEQUAL`, make the
/// 201 a script may run.
const MAX_KEYS: usize = interpreter::MAX_OP_COUNT as usize - 1;

/// The largest threshold a spend of a body with `keys` keys can meet: no more than the keys,
/// and no more than the checks with a signature that one input may run.
fn max_threshold(keys: usize) -> usize {
    keys.min(MAX_INPUT_CHECKS)
}

// Once the keys have the scheme's size and a signature fits an argument, a body these build can
// be spent: an input holding `MAX_INPUT_CHECKS` signatures, an empty push for every other key, and
// the largest body fits the input script limit. So the builders need check nothing more. A push
// of 256 bytes or more takes 3 bytes of opcode and length; an empty push takes 1.
const _: () = assert!(
    MAX_INPUT_CHECKS * (MAX_ARGUMENT_BYTES + 3) + MAX_KEYS + (MAX_BODY_BYTES + 3)
        <= MAX_INPUT_SCRIPT_BYTES
);

/// An error building a standard PQ body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BodyError {
    /// A key is not the scheme's size, so no spend could check it, or a body cannot push it:
    /// it is empty or longer than 520 bytes.
    #[error(
        "key {index} is {len} bytes; the scheme's keys are {expected}, and a body pushes 1 to \
         {MAX_KEY_BYTES}"
    )]
    KeySize {
        /// The key's position among the keys.
        index: usize,
        /// The key's length.
        len: usize,
        /// The scheme's key size, [`SchemeSizes::public_key_bytes`].
        expected: usize,
    },
    /// The scheme's signatures are longer than [`MAX_ARGUMENT_BYTES`], so no input script can
    /// supply one, and no spend could satisfy a body.
    #[error("the scheme's signatures are {len} bytes, more than {MAX_ARGUMENT_BYTES}")]
    SignatureSize {
        /// The scheme's signature size, [`SchemeSizes::signature_bytes`].
        len: usize,
    },
    /// A threshold body has fewer than two keys. A single key uses the single-key body.
    #[error("a threshold body needs at least 2 keys, not {count}")]
    TooFewKeys {
        /// The number of keys.
        count: usize,
    },
    /// A threshold body has more than 200 keys, so it runs more than the 201 operations a
    /// script may run.
    #[error("a threshold body takes at most {MAX_KEYS} keys, not {count}")]
    TooManyKeys {
        /// The number of keys.
        count: usize,
    },
    /// The threshold is 0, which any spend meets, or more than the number of keys or than
    /// [`MAX_INPUT_CHECKS`], which no spend meets.
    #[error("threshold {threshold} is outside 1 to {}", max_threshold(*keys))]
    Threshold {
        /// The threshold.
        threshold: u8,
        /// The number of keys.
        keys: usize,
    },
    /// [`check_body`] refuses the body, as too long or with too many operations.
    #[error("no spend can run the body: {0}")]
    Body(Error),
}

/// What [`parse_threshold_body`] reads from a threshold body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdBody {
    threshold: u8,
    public_keys: Vec<Vec<u8>>,
    sizes: SchemeSizes,
}

impl ThresholdBody {
    /// How many of the keys must sign.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The keys, in the order the body checks them.
    pub fn public_keys(&self) -> &[Vec<u8>] {
        &self.public_keys
    }

    /// The body that [`parse_threshold_body`] read this from: [`threshold_body`] of the same
    /// threshold and keys, in the same order, for the same scheme.
    pub fn to_body(&self) -> script::Code {
        threshold_body(self.threshold, &self.public_keys, self.sizes)
            .expect("only `parse_threshold_body` makes one, from a body the builder accepts")
    }
}

/// Refuses a scheme whose signatures no input script can supply.
fn check_signature_size(sizes: SchemeSizes) -> Result<(), BodyError> {
    let len = sizes.signature_bytes.get();
    if len > MAX_ARGUMENT_BYTES {
        Err(BodyError::SignatureSize { len })
    } else {
        Ok(())
    }
}

/// Whether a spend can check `key` and a body can push it: it has the scheme's size, and it is 1
/// to 520 bytes.
fn is_usable_key(key: &[u8], sizes: SchemeSizes) -> bool {
    key.len() == sizes.public_key_bytes && (1..=MAX_KEY_BYTES).contains(&key.len())
}

/// The shortest push of the key at `index`, which must be usable under `sizes`.
fn push_key(index: usize, key: &[u8], sizes: SchemeSizes) -> Result<PossiblyBad, BodyError> {
    pv::push_value(key)
        .filter(|_| is_usable_key(key, sizes))
        .map(|push| Opcode::PushValue(push).into())
        .ok_or(BodyError::KeySize {
            index,
            len: key.len(),
            expected: sizes.public_key_bytes,
        })
}

/// The encoding of `body`, if [`check_body`] accepts it.
fn checked(body: script::Component<PossiblyBad>) -> Result<script::Code, BodyError> {
    let body = script::Code(body.to_bytes());
    check_body(&body).map_err(BodyError::Body).map(|()| body)
}

/// The single-key body of ZIP 273, `<public_key> OP_CHECKPQSIG`, which a spend satisfies with
/// one signature by `public_key` under the scheme with `sizes`.
///
/// # Errors
///
/// - [`BodyError::SignatureSize`] if the scheme's signatures are longer than
///   [`MAX_ARGUMENT_BYTES`].
/// - [`BodyError::KeySize`] if `public_key` is not the scheme's key size, or is empty or longer
///   than 520 bytes.
pub fn single_key_body(public_key: &[u8], sizes: SchemeSizes) -> Result<script::Code, BodyError> {
    check_signature_size(sizes)?;
    checked(script::Component(alloc::vec![
        push_key(0, public_key, sizes)?,
        CheckOpcode::Sig.into()
    ]))
}

/// A threshold body, which a spend satisfies with signatures by `threshold` of `public_keys`,
/// under the scheme with `sizes`:
///
/// ```text
/// <K1> OP_CHECKPQSIG <K2> OP_CHECKPQSIGADD … <Kn> OP_CHECKPQSIGADD <threshold> OP_NUMEQUAL
/// ```
///
/// The body checks the keys in the order given, and it may repeat a key; consensus accepts
/// either. It is the threshold body of ZIP 48 Revision 1 only when the keys are pairwise
/// distinct and sorted in ascending order of their encodings, which ZIP 48 requires so that
/// every cosigner builds the same body. A wallet sorts and checks its keys before calling this.
///
/// # Errors
///
/// The counts are checked before any key is encoded, so the body built is never much larger
/// than [`MAX_BODY_BYTES`].
///
/// - [`BodyError::TooFewKeys`] for fewer than two keys.
/// - [`BodyError::TooManyKeys`] for more than 200 keys, which would run more than 201
///   operations.
/// - [`BodyError::Threshold`] for a threshold of 0, or above the number of keys or
///   [`MAX_INPUT_CHECKS`].
/// - [`BodyError::SignatureSize`] if the scheme's signatures are longer than
///   [`MAX_ARGUMENT_BYTES`].
/// - [`BodyError::KeySize`] for the first key that is not the scheme's key size, or is empty or
///   longer than 520 bytes.
/// - [`BodyError::Body`] if [`check_body`] refuses the body, which long keys can make longer
///   than [`MAX_BODY_BYTES`].
pub fn threshold_body<K: AsRef<[u8]>>(
    threshold: u8,
    public_keys: &[K],
    sizes: SchemeSizes,
) -> Result<script::Code, BodyError> {
    let count = public_keys.len();
    if count < 2 {
        Err(BodyError::TooFewKeys { count })
    } else if count > MAX_KEYS {
        Err(BodyError::TooManyKeys { count })
    } else if threshold == 0 || usize::from(threshold) > max_threshold(count) {
        Err(BodyError::Threshold {
            threshold,
            keys: count,
        })
    } else {
        check_signature_size(sizes)?;
        let checks = public_keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let check = if index == 0 {
                    CheckOpcode::Sig
                } else {
                    CheckOpcode::SigAdd
                };
                push_key(index, key.as_ref(), sizes).map(|push| [push, check.into()])
            })
            .collect::<Result<Vec<_>, _>>()?;
        checked(script::Component(
            checks
                .into_iter()
                .flatten()
                .chain([
                    Opcode::PushValue(pattern::push_num(threshold.into())).into(),
                    op::NUMEQUAL.into(),
                ])
                .collect(),
        ))
    }
}

/// The item that `opcode` pushes, if it is a push in its shortest encoding.
fn minimal_push(opcode: &PossiblyBad) -> Option<Vec<u8>> {
    match opcode {
        PossiblyBad::Good(Opcode::PushValue(push)) if push.is_minimal_push() => Some(push.value()),
        _ => None,
    }
}

/// The key that `opcode` pushes, if it pushes one the way the builders do for `sizes`.
fn key(opcode: &PossiblyBad, sizes: SchemeSizes) -> Option<Vec<u8>> {
    minimal_push(opcode).filter(|key| is_usable_key(key, sizes))
}

/// Whether `opcode` is `check`.
fn is_check(opcode: &PossiblyBad, check: CheckOpcode) -> bool {
    CheckOpcode::from_opcode(opcode) == Some(check)
}

/// The opcodes of `body`, if the scheme's signatures fit an argument, [`check_body`] accepts the
/// body, and the script parser reads all of it.
fn parse(body: &[u8], sizes: SchemeSizes) -> Option<script::Component<PossiblyBad>> {
    // Checking the length first keeps an oversized body from being copied.
    (check_signature_size(sizes).is_ok() && body.len() <= MAX_BODY_BYTES)
        .then(|| script::Code(body.to_vec()))
        .filter(|body| check_body(body).is_ok())
        .and_then(|body| script::Component::parse(&body).ok())
}

/// The key that a single-key body checks, if `body` is exactly what [`single_key_body`]
/// builds for it under the scheme with `sizes`.
pub fn parse_single_key_body(body: &[u8], sizes: SchemeSizes) -> Option<Vec<u8>> {
    parse(body, sizes).and_then(|body| match &body.0[..] {
        [push, check] if is_check(check, CheckOpcode::Sig) => key(push, sizes),
        _ => None,
    })
}

/// The threshold and keys of a threshold body, if `body` is exactly what [`threshold_body`]
/// builds for them under the scheme with `sizes`.
///
/// The keys come back in the order the body checks them, and may be unsorted or repeated, as
/// consensus allows. A caller that needs a ZIP 48 Revision 1 threshold body checks that they
/// are pairwise distinct and sorted.
pub fn parse_threshold_body(body: &[u8], sizes: SchemeSizes) -> Option<ThresholdBody> {
    parse(body, sizes).and_then(|body| match &body.0[..] {
        [first, sig, rest @ .., threshold, numequal]
            if is_check(sig, CheckOpcode::Sig)
                && *numequal == PossiblyBad::from(op::NUMEQUAL)
                && !rest.is_empty()
                && rest.len() % 2 == 0 =>
        {
            let public_keys = core::iter::once(key(first, sizes))
                .chain(rest.chunks(2).map(|pair| match pair {
                    [push, add] if is_check(add, CheckOpcode::SigAdd) => key(push, sizes),
                    _ => None,
                }))
                .collect::<Option<Vec<_>>>()?;
            minimal_push(threshold)
                .and_then(|threshold| num::parse(&threshold, true, None).ok())
                .and_then(|threshold| u8::try_from(threshold).ok())
                .filter(|&threshold| {
                    (1..=max_threshold(public_keys.len())).contains(&usize::from(threshold))
                })
                .map(|threshold| ThresholdBody {
                    threshold,
                    public_keys,
                    sizes,
                })
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::num::NonZeroUsize;

    use proptest::{bool, collection::vec as vec_of, option, prelude::*, sample::select};

    use super::*;
    use crate::{
        interpreter::NullSignatureChecker,
        pq::{
            eval_script, script_commitment, InputScript, SignatureChecker, SpendingInput,
            MAX_BODY_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY,
        },
        test_gen::{arb_item, arb_push_encoding, arb_pushed},
    };

    const OP_NUMEQUAL: u8 = 0x9c;

    /// The length of a Bonsai key, which the ZIP 48 layout assumes.
    const BONSAI_KEY_BYTES: usize = 40;

    fn keys(count: usize, len: usize) -> Vec<Vec<u8>> {
        (0..count).map(|i| vec![i as u8 + 1; len]).collect()
    }

    fn refs(keys: &[Vec<u8>]) -> Vec<&[u8]> {
        keys.iter().map(Vec::as_slice).collect()
    }

    /// A scheme whose keys are `key_len` bytes, with signatures of the largest argument.
    fn sizes(key_len: usize) -> SchemeSizes {
        SchemeSizes {
            public_key_bytes: key_len,
            signature_bytes: NonZeroUsize::new(MAX_ARGUMENT_BYTES).unwrap(),
        }
    }

    /// The sizes of Bonsai, ZIP 273's scheme 1: 40-byte keys and 7,812-byte signatures.
    fn bonsai() -> SchemeSizes {
        sizes(BONSAI_KEY_BYTES)
    }

    #[test]
    fn single_key_bodies_round_trip() {
        let key = [0xab; BONSAI_KEY_BYTES];
        let body = single_key_body(&key, bonsai()).unwrap();
        let mut expected = vec![0x28];
        expected.extend_from_slice(&key);
        expected.push(OP_CHECKPQSIG);
        assert_eq!(body.0, expected);
        assert_eq!(parse_single_key_body(&body.0, bonsai()), Some(key.to_vec()));
        assert_eq!(parse_threshold_body(&body.0, bonsai()), None);
        for len in [1, 0x4c, MAX_KEY_BYTES] {
            let key = vec![7; len];
            let body = single_key_body(&key, sizes(len)).unwrap();
            assert_eq!(
                parse_single_key_body(&body.0, sizes(len)),
                Some(key.to_vec())
            );
        }
        // Keys that a small-number opcode or a one-byte push carries.
        for key in [vec![5], vec![0x81], vec![0]] {
            let body = single_key_body(&key, sizes(1)).unwrap();
            assert_eq!(body.0.len(), if key == [0] { 3 } else { 2 });
            assert_eq!(parse_single_key_body(&body.0, sizes(1)), Some(key));
        }
        // A body cannot push an empty key or one of more than 520 bytes, whatever the scheme.
        for len in [0, MAX_KEY_BYTES + 1] {
            assert_eq!(
                single_key_body(&vec![7; len], sizes(len)).err(),
                Some(BodyError::KeySize {
                    index: 0,
                    len,
                    expected: len
                })
            );
        }
    }

    #[test]
    fn single_key_parsing_takes_only_the_template() {
        let key = [0xab; BONSAI_KEY_BYTES];
        let body = single_key_body(&key, bonsai()).unwrap().0;
        let mut verify = body.clone();
        *verify.last_mut().unwrap() = OP_CHECKPQSIGVERIFY;
        let mut trailing = body.clone();
        trailing.push(0x51);
        let mut long_push = vec![0x4c, 0x28];
        long_push.extend_from_slice(&key);
        long_push.push(OP_CHECKPQSIG);
        for body in [
            verify,
            trailing,
            long_push,
            vec![OP_CHECKPQSIG],
            vec![0x00, OP_CHECKPQSIG],
            vec![0x01, 0x07, OP_CHECKPQSIG],
        ] {
            assert_eq!(parse_single_key_body(&body, bonsai()), None, "{body:x?}");
        }
    }

    /// The bytes ZIP 48 gives for a threshold body of 40-byte keys, `42n + 2` long for a
    /// threshold up to 16 and `42n + 3` above it.
    #[test]
    fn threshold_bodies_have_the_zip_48_layout() {
        for (threshold, count, threshold_push) in [
            (1, 2, vec![0x51]),
            (2, 3, vec![0x52]),
            (16, 20, vec![0x60]),
            (17, 20, vec![0x01, 17]),
            (20, 20, vec![0x01, 20]),
        ] {
            let keys = keys(count, BONSAI_KEY_BYTES);
            let body = threshold_body(threshold, &refs(&keys), bonsai()).unwrap();
            let mut expected = Vec::new();
            for (index, key) in keys.iter().enumerate() {
                expected.push(0x28);
                expected.extend_from_slice(key);
                expected.push(if index == 0 { 0xba } else { 0xbc });
            }
            expected.extend_from_slice(&threshold_push);
            expected.push(0x9c);
            assert_eq!(body.0, expected);
            let extra = if threshold <= 16 { 2 } else { 3 };
            assert_eq!(body.0.len(), 42 * count + extra);
            let parsed = parse_threshold_body(&body.0, bonsai()).unwrap();
            assert_eq!(parsed.threshold(), threshold);
            assert_eq!(parsed.public_keys(), &keys[..]);
            assert_eq!(parsed.to_body().0, body.0);
            assert_eq!(
                threshold_body(threshold, &keys, bonsai()).map(|b| b.0),
                Ok(body.0.clone())
            );
            assert_eq!(parse_single_key_body(&body.0, bonsai()), None);
        }
    }

    #[test]
    fn threshold_bodies_take_keys_unsorted_or_repeated() {
        let keys = keys(3, BONSAI_KEY_BYTES);
        let unsorted = [&keys[2][..], &keys[0], &keys[1]];
        let body = threshold_body(2, &unsorted, bonsai()).unwrap();
        assert_eq!(
            parse_threshold_body(&body.0, bonsai())
                .unwrap()
                .public_keys(),
            unsorted.map(<[u8]>::to_vec)
        );
        let repeated = [&keys[0][..], &keys[0]];
        let body = threshold_body(2, &repeated, bonsai()).unwrap();
        assert_eq!(
            parse_threshold_body(&body.0, bonsai())
                .unwrap()
                .public_keys(),
            repeated.map(<[u8]>::to_vec)
        );
    }

    #[test]
    fn threshold_builder_refuses_unusable_bodies() {
        let two = keys(2, BONSAI_KEY_BYTES);
        assert_eq!(
            threshold_body(1, &refs(&two[..1]), bonsai()).err(),
            Some(BodyError::TooFewKeys { count: 1 })
        );
        for threshold in [0, 3] {
            assert_eq!(
                threshold_body(threshold, &refs(&two), bonsai()).err(),
                Some(BodyError::Threshold { threshold, keys: 2 })
            );
        }
        assert_eq!(
            threshold_body(1, &[&two[0][..], &[]], bonsai()).err(),
            Some(BodyError::KeySize {
                index: 1,
                len: 0,
                expected: BONSAI_KEY_BYTES
            })
        );
        // No input runs more than twenty checks with a signature, however many keys there are.
        let many = keys(21, 1);
        assert!(threshold_body(20, &refs(&many), sizes(1)).is_ok());
        assert_eq!(
            threshold_body(21, &refs(&many), sizes(1)).err(),
            Some(BodyError::Threshold {
                threshold: 21,
                keys: 21
            })
        );
        // Two hundred checks and `NUMEQUAL` are the 201 operations a body may run.
        assert!(threshold_body(1, &refs(&keys(200, 1)), sizes(1)).is_ok());
        assert_eq!(
            threshold_body(1, &refs(&keys(201, 1)), sizes(1)).err(),
            Some(BodyError::TooManyKeys { count: 201 })
        );
        // The count is refused before any key is encoded.
        let key = [7; MAX_KEY_BYTES];
        assert_eq!(
            threshold_body(1, &vec![&key[..]; 100_000], sizes(MAX_KEY_BYTES)).err(),
            Some(BodyError::TooManyKeys { count: 100_000 })
        );
        let long = keys(MAX_BODY_BYTES / (MAX_KEY_BYTES + 4) + 1, MAX_KEY_BYTES);
        assert!(matches!(
            threshold_body(1, &refs(&long), sizes(MAX_KEY_BYTES)).err(),
            Some(BodyError::Body(Error::Script(script::Error::ScriptSize(_))))
        ));
    }

    #[test]
    fn threshold_parsing_takes_only_the_template() {
        let keys = keys(3, BONSAI_KEY_BYTES);
        let body = threshold_body(2, &refs(&keys), bonsai()).unwrap().0;
        let numequal = body.len() - 1;
        let threshold = numequal - 1;
        let with = |at: usize, bytes: &[u8]| {
            let mut edited = body.clone();
            edited.splice(at..=at, bytes.iter().copied());
            edited
        };
        let one_key = {
            let mut b = single_key_body(&keys[0], bonsai()).unwrap().0;
            b.extend_from_slice(&[0x51, OP_NUMEQUAL]);
            b
        };
        let mut trailing = body.clone();
        trailing.push(0x51);
        for edited in [
            one_key,
            with(threshold, &[0x00]),
            with(threshold, &[0x54]),
            with(threshold, &[0x01, 0x02]),
            with(threshold, &[0x02, 0x02, 0x00]),
            with(numequal, &[0x9d]),
            with(BONSAI_KEY_BYTES + 1, &[OP_CHECKPQSIGVERIFY]),
            with(BONSAI_KEY_BYTES + 1, &[OP_CHECKPQSIGADD]),
            with(0, &[0x4c, 0x28]),
            trailing,
        ] {
            assert_eq!(parse_threshold_body(&edited, bonsai()), None, "{edited:x?}");
        }
    }

    /// A threshold body over `keys`, written out byte by byte, with its threshold pushed as
    /// `threshold_push`.
    fn raw_threshold_body(keys: &[Vec<u8>], threshold_push: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            body.push(key.len() as u8);
            body.extend_from_slice(key);
            body.push(if index == 0 {
                OP_CHECKPQSIG
            } else {
                OP_CHECKPQSIGADD
            });
        }
        body.extend_from_slice(threshold_push);
        body.push(OP_NUMEQUAL);
        body
    }

    /// The parser refuses what the builder refuses, however the body was made.
    #[test]
    fn threshold_parsing_applies_the_builder_limits() {
        let many = keys(21, 2);
        let parse = |body: &[u8], key_len| parse_threshold_body(body, sizes(key_len));
        assert!(parse(&raw_threshold_body(&many, &[0x01, 20]), 2).is_some());
        assert_eq!(parse(&raw_threshold_body(&many, &[0x01, 21]), 2), None);
        let ops = raw_threshold_body(&keys(200, 2), &[0x51]);
        assert!(parse(&ops, 2).is_some());
        assert_eq!(parse(&raw_threshold_body(&keys(201, 2), &[0x51]), 2), None);
        // Twenty keys of 75 bytes come to 1,542 bytes, and 135 of them to 10,397.
        let long = raw_threshold_body(&keys(135, 75), &[0x51]);
        assert!(long.len() > MAX_BODY_BYTES);
        assert_eq!(parse(&long, 75), None);
        assert!(parse(&raw_threshold_body(&keys(20, 75), &[0x51]), 75).is_some());
        // A key of another size than the scheme's, which no spend could check.
        assert_eq!(parse(&raw_threshold_body(&keys(3, 75), &[0x51]), 74), None);
    }

    /// A key of any other size than the scheme's is refused, by the builders and the parsers:
    /// every check is given a key of the scheme's size, so a spend of such a body always fails.
    #[test]
    fn keys_of_another_size_than_the_schemes_are_refused() {
        for len in [
            BONSAI_KEY_BYTES - 1,
            BONSAI_KEY_BYTES + 1,
            33,
            1,
            MAX_KEY_BYTES,
        ] {
            let key = vec![7; len];
            let expected = Some(BodyError::KeySize {
                index: 0,
                len,
                expected: BONSAI_KEY_BYTES,
            });
            assert_eq!(single_key_body(&key, bonsai()).err(), expected);
            let built = single_key_body(&key, sizes(len)).unwrap().0;
            assert_eq!(parse_single_key_body(&built, bonsai()), None);

            let pair = [&key[..], &[1; BONSAI_KEY_BYTES]];
            assert_eq!(threshold_body(1, &pair, bonsai()).err(), expected);
            let built = threshold_body(1, &pair, sizes(len))
                .map(|body| body.0)
                .unwrap_or_default();
            assert_eq!(parse_threshold_body(&built, bonsai()), None);
        }
    }

    /// A scheme whose signatures no argument can hold makes every body unspendable, so the
    /// builders and the parsers refuse it.
    #[test]
    fn signatures_longer_than_an_argument_are_refused() {
        let key = [7; BONSAI_KEY_BYTES];
        let body = single_key_body(&key, bonsai()).unwrap().0;
        let threshold = threshold_body(1, &[key, key], bonsai()).unwrap().0;
        let too_long = SchemeSizes {
            public_key_bytes: BONSAI_KEY_BYTES,
            signature_bytes: NonZeroUsize::new(MAX_ARGUMENT_BYTES + 1).unwrap(),
        };
        let expected = Some(BodyError::SignatureSize {
            len: MAX_ARGUMENT_BYTES + 1,
        });
        assert_eq!(single_key_body(&key, too_long).err(), expected);
        assert_eq!(threshold_body(1, &[key, key], too_long).err(), expected);
        assert_eq!(parse_single_key_body(&body, too_long), None);
        assert_eq!(parse_threshold_body(&threshold, too_long), None);
    }

    /// A checker that accepts every signature of the scheme's size.
    struct AcceptAll;

    impl SignatureChecker for AcceptAll {
        fn check_signature(&self, _: &[u8], _: &[u8]) -> Result<bool, crate::interpreter::Error> {
            Ok(true)
        }

        fn check_lock_time(&self, lock_time: i64) -> bool {
            crate::interpreter::SignatureChecker::check_lock_time(
                &NullSignatureChecker(),
                lock_time,
            )
        }
    }

    /// The interpreter error a spend of `body` with `arguments` fails with, under Bonsai's sizes.
    fn bonsai_spend_error(
        arguments: Vec<Vec<u8>>,
        body: &script::Code,
    ) -> Option<interpreter::Error> {
        let commitment = script_commitment(&body.0);
        let input = InputScript::new(arguments, body.clone())
            .unwrap()
            .to_bytes();
        match eval_script(
            &SpendingInput::scan(&input).unwrap(),
            &commitment,
            bonsai(),
            &AcceptAll,
        ) {
            Err(Error::Script(script::Error::Interpreter(_, error))) => Some(error),
            _ => None,
        }
    }

    /// Why the builders refuse a key of another size than the scheme's: a body holding one
    /// can never be spent. Every check is given a key of exactly `PublicKeyBytes`, so a spend
    /// fails with `PubKeyType` whether its signature is empty or of full size. Before the
    /// builders took the scheme's sizes, they built such bodies (found by the audit of
    /// ZcashFoundation/zcash_script#331).
    #[test]
    fn bodies_with_keys_of_another_size_cannot_be_spent() {
        let signature = vec![9; MAX_ARGUMENT_BYTES];
        for len in [BONSAI_KEY_BYTES - 1, BONSAI_KEY_BYTES + 1, 33] {
            // Built for a scheme with `len`-byte keys, then spent under Bonsai's.
            let body = single_key_body(&vec![7; len], sizes(len)).unwrap();
            for argument in [vec![], signature.clone()] {
                assert_eq!(
                    bonsai_spend_error(vec![argument], &body),
                    Some(interpreter::Error::PubKeyType),
                    "{len}-byte key"
                );
            }
            let keys = keys(2, len);
            let body = threshold_body(1, &keys, sizes(len)).unwrap();
            assert_eq!(
                bonsai_spend_error(vec![vec![], signature.clone()], &body),
                Some(interpreter::Error::PubKeyType),
                "{len}-byte keys"
            );
            // And the builders refuse them under Bonsai's sizes.
            assert!(single_key_body(&vec![7; len], bonsai()).is_err());
            assert!(threshold_body(1, &keys, bonsai()).is_err());
        }
    }

    /// What ZIP 273 asks of a wallet: every body the builders accept can be spent. A spend of
    /// the largest threshold, with every signature at its full size, fits every input limit.
    #[test]
    fn built_bodies_can_be_spent() {
        let signature = vec![9; MAX_ARGUMENT_BYTES];
        let spend = |arguments: Vec<Vec<u8>>, body: script::Code| {
            let commitment = script_commitment(&body.0);
            let input = InputScript::new(arguments, body).unwrap().to_bytes();
            eval_script(
                &SpendingInput::scan(&input).unwrap(),
                &commitment,
                bonsai(),
                &AcceptAll,
            )
        };
        let key = [7; BONSAI_KEY_BYTES];
        assert_eq!(
            spend(
                vec![signature.clone()],
                single_key_body(&key, bonsai()).unwrap()
            ),
            Ok(true)
        );
        // Two hundred keys, twenty of which sign: the most a body may check and an input may
        // charge. The arguments are pushed in reverse, so the first key's argument is on top.
        let keys = keys(200, BONSAI_KEY_BYTES);
        let body = threshold_body(20, &keys, bonsai()).unwrap();
        let arguments = (0..200)
            .rev()
            .map(|index| {
                if index < 20 {
                    signature.clone()
                } else {
                    vec![]
                }
            })
            .collect();
        assert_eq!(spend(arguments, body), Ok(true));
    }

    /// A key of `len` bytes, the scheme's size, or now and then an item of up to 40 bytes, which
    /// is mostly of another size; its one-byte values are weighted towards those that a
    /// small-number opcode pushes.
    fn arb_key(len: usize) -> BoxedStrategy<Vec<u8>> {
        prop_oneof![
            63 => vec_of(any::<u8>(), len),
            1 => arb_item(BONSAI_KEY_BYTES),
        ]
        .boxed()
    }

    /// The key size of a drawn scheme: Bonsai's, or any size up to it.
    fn arb_key_len() -> impl Strategy<Value = usize> {
        prop_oneof![Just(BONSAI_KEY_BYTES), 1..=BONSAI_KEY_BYTES]
    }

    /// What may follow a body: nothing, mostly, or one more opcode.
    fn arb_trailing(one_in: u32) -> impl Strategy<Value = Option<u8>> {
        option::weighted(
            1.0 / f64::from(one_in),
            select(vec![0x00, 0x51, 0x75, OP_CHECKPQSIG]),
        )
    }

    /// One key of a drawn threshold body, how it is pushed, and how it is checked.
    #[derive(Debug, Clone)]
    struct KeyCheck {
        key: Vec<u8>,
        key_push: Vec<u8>,
        /// A checking opcode in place of the one the template uses at this position.
        wrong_check: Option<u8>,
    }

    /// The keys of a drawn threshold body, mostly of `key_len` bytes. Each key is mostly pushed
    /// the shortest way and checked with the opcode the template uses at its position.
    fn arb_checks(key_len: usize) -> impl Strategy<Value = Vec<KeyCheck>> {
        prop_oneof![
            15 => 2..=22usize,
            1 => select(vec![0, 1, MAX_KEYS, MAX_KEYS + 1]),
        ]
        .prop_flat_map(move |count| {
            vec_of(
                (
                    arb_pushed(arb_key(key_len), 31, 1),
                    option::weighted(
                        1.0 / 64.0,
                        select(vec![
                            OP_CHECKPQSIG,
                            OP_CHECKPQSIGVERIFY,
                            OP_CHECKPQSIGADD,
                            0xac,
                        ]),
                    ),
                ),
                count,
            )
            .prop_map(|checks| {
                checks
                    .into_iter()
                    .map(|((key, key_push), wrong_check)| KeyCheck {
                        key,
                        key_push,
                        wrong_check,
                    })
                    .collect()
            })
        })
    }

    /// The threshold of a drawn threshold body, and its push. The threshold is mostly in
    /// 0 to 22, and its number is mostly encoded minimally and pushed the shortest way.
    fn arb_threshold() -> impl Strategy<Value = (i64, Vec<u8>)> {
        (
            prop_oneof![15 => 0..=22i64, 1 => select(vec![-1, 255, 256])],
            bool::weighted(1.0 / 16.0),
        )
            .prop_flat_map(|(threshold, redundant_sign_byte)| {
                let mut number = num::serialize(threshold);
                if redundant_sign_byte {
                    // The same number with a redundant sign byte, which is not minimal.
                    number.push(0x00);
                }
                (Just(threshold), arb_push_encoding(&number, 7, 1))
            })
    }

    proptest! {
        /// `parse_single_key_body` accepts exactly the bodies that `single_key_body` builds for
        /// a scheme, and rebuilding from what it reads gives back its input:
        /// `parse_single_key_body(b, s) == Some(k)` implies `single_key_body(&k, s) == Ok(b)`.
        /// Drawn bodies vary the key, its push encoding, the checking opcode, what follows,
        /// and whether the scheme's key size is the key's.
        #[test]
        fn single_key_parsing_accepts_only_what_the_builder_builds(
            (key, key_push) in arb_pushed(arb_item(MAX_KEY_BYTES + 1), 1, 1),
            wrong_key_size in bool::weighted(1.0 / 8.0),
            check_opcode in prop_oneof![
                3 => Just(OP_CHECKPQSIG),
                1 => select(vec![OP_CHECKPQSIGVERIFY, OP_CHECKPQSIGADD, 0xac, 0x51]),
            ],
            trailing in arb_trailing(8),
        ) {
            let mut exp_body = key_push;
            exp_body.push(check_opcode);
            exp_body.extend(trailing);
            let scheme = sizes(key.len() + usize::from(wrong_key_size));
            let parsed = parse_single_key_body(&exp_body, scheme);
            if let Some(parsed) = &parsed {
                let rebuilt = single_key_body(parsed, scheme).map(|built| built.0);
                prop_assert_eq!(rebuilt, Ok(exp_body.clone()));
            }
            let exp_parsed = single_key_body(&key, scheme)
                .ok()
                .filter(|built| built.0 == exp_body)
                .map(|_| key);
            prop_assert_eq!(parsed, exp_parsed);
        }

        /// `parse_threshold_body` accepts exactly the bodies that `threshold_body` builds for a
        /// scheme, and rebuilding from what it reads gives back its input:
        /// `parse_threshold_body(b, s) == Some(t)` implies `t.to_body() == b`. Drawn bodies
        /// follow the template, so that many are valid, and vary the number of keys, each key
        /// and its push encoding, each checking opcode, the threshold, its number encoding and
        /// its push encoding, the final opcode, what follows, and now and then a key of another
        /// size than the scheme's.
        #[test]
        fn threshold_parsing_accepts_only_what_the_builder_builds(
            (key_len, checks) in arb_key_len().prop_flat_map(|len| (Just(len), arb_checks(len))),
            (threshold, threshold_push) in arb_threshold(),
            final_opcode in prop_oneof![
                15 => Just(OP_NUMEQUAL),
                1 => select(vec![0x9d, 0x87, OP_CHECKPQSIG]),
            ],
            trailing in arb_trailing(32),
        ) {
            let mut exp_body = Vec::new();
            for (index, KeyCheck { key_push, wrong_check, .. }) in checks.iter().enumerate() {
                exp_body.extend_from_slice(key_push);
                exp_body.push(wrong_check.unwrap_or(if index == 0 {
                    OP_CHECKPQSIG
                } else {
                    OP_CHECKPQSIGADD
                }));
            }
            exp_body.extend(threshold_push);
            exp_body.push(final_opcode);
            exp_body.extend(trailing);
            let keys = checks
                .into_iter()
                .map(|check| check.key)
                .collect::<Vec<_>>();

            let scheme = sizes(key_len);
            let parsed = parse_threshold_body(&exp_body, scheme);
            if let Some(parsed) = &parsed {
                prop_assert_eq!(&parsed.to_body().0, &exp_body);
            }
            let exp_parsed = u8::try_from(threshold).ok().and_then(|threshold| {
                threshold_body(threshold, &refs(&keys), scheme)
                    .ok()
                    .filter(|built| built.0 == exp_body)
                    .map(|_| ThresholdBody {
                        threshold,
                        public_keys: keys.clone(),
                        sizes: scheme,
                    })
            });
            prop_assert_eq!(parsed, exp_parsed);
        }
    }

    /// The round trip above, on every single-key body of up to two bytes: exactly the keys
    /// that `OP_1NEGATE` and `OP_1` to `OP_16` push.
    #[test]
    fn short_single_key_bodies_parse_only_as_built() {
        let mut parsed = 0;
        for first in 0..=u8::MAX {
            for second in 0..=u8::MAX {
                let body = [first, second];
                if let Some(key) = parse_single_key_body(&body, sizes(1)) {
                    parsed += 1;
                    assert_eq!(
                        single_key_body(&key, sizes(1)).map(|built| built.0),
                        Ok(body.to_vec())
                    );
                }
            }
            assert_eq!(parse_single_key_body(&[first], sizes(1)), None);
        }
        assert_eq!(parsed, 17);
    }
}
