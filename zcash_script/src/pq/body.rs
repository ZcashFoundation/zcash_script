//! The standard PQ bodies: the single-key body of ZIP 273, and the threshold body whose shape
//! ZIP 48 Revision 1 uses.
//!
//! These cover what consensus sees. A body is an ordinary script, so they build it from opcodes
//! and read it with the script parser. They take keys as byte strings, so they work for any
//! signature scheme; the scheme's key size is checked when a spend runs. The rules that ZIP 48
//! adds for wallets – 40-byte Bonsai keys, 2 to 20 of them, pairwise distinct and sorted – are
//! left to them.

use alloc::vec::Vec;

use super::{check_body, CheckOpcode, Error, MAX_BODY_BYTES, MAX_INPUT_CHECKS};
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

/// An error building a standard PQ body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BodyError {
    /// A key is empty or longer than 520 bytes.
    #[error("key {index} is {len} bytes, outside 1 to {MAX_KEY_BYTES}")]
    KeySize {
        /// The key's position among the keys.
        index: usize,
        /// The key's length.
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
    /// threshold and keys, in the same order.
    pub fn to_body(&self) -> script::Code {
        threshold_body(self.threshold, &self.public_keys)
            .expect("only `parse_threshold_body` makes one, from a body the builder accepts")
    }
}

/// The shortest push of the key at `index`, which must be 1 to 520 bytes.
fn push_key(index: usize, key: &[u8]) -> Result<PossiblyBad, BodyError> {
    pv::push_value(key)
        .filter(|_| !key.is_empty())
        .map(|push| Opcode::PushValue(push).into())
        .ok_or(BodyError::KeySize {
            index,
            len: key.len(),
        })
}

/// The encoding of `body`, if [`check_body`] accepts it.
fn checked(body: script::Component<PossiblyBad>) -> Result<script::Code, BodyError> {
    let body = script::Code(body.to_bytes());
    check_body(&body).map_err(BodyError::Body).map(|()| body)
}

/// The single-key body of ZIP 273, `<public_key> OP_CHECKPQSIG`, which a spend satisfies with
/// one signature by `public_key`.
///
/// # Errors
///
/// [`BodyError::KeySize`] if `public_key` is empty or longer than 520 bytes.
pub fn single_key_body(public_key: &[u8]) -> Result<script::Code, BodyError> {
    checked(script::Component(alloc::vec![
        push_key(0, public_key)?,
        CheckOpcode::Sig.into()
    ]))
}

/// A threshold body, which a spend satisfies with signatures by `threshold` of `public_keys`:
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
/// - [`BodyError::KeySize`] for the first key that is empty or longer than 520 bytes.
/// - [`BodyError::Body`] if [`check_body`] refuses the body, which long keys can make longer
///   than [`MAX_BODY_BYTES`].
pub fn threshold_body<K: AsRef<[u8]>>(
    threshold: u8,
    public_keys: &[K],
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
        let checks = public_keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let check = if index == 0 {
                    CheckOpcode::Sig
                } else {
                    CheckOpcode::SigAdd
                };
                push_key(index, key.as_ref()).map(|push| [push, check.into()])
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

/// The key that `opcode` pushes, if it pushes one the way the builders do.
fn key(opcode: &PossiblyBad) -> Option<Vec<u8>> {
    minimal_push(opcode).filter(|key| !key.is_empty())
}

/// Whether `opcode` is `check`.
fn is_check(opcode: &PossiblyBad, check: CheckOpcode) -> bool {
    CheckOpcode::from_opcode(opcode) == Some(check)
}

/// The opcodes of `body`, if [`check_body`] accepts it and the script parser reads all of it.
fn parse(body: &[u8]) -> Option<script::Component<PossiblyBad>> {
    // Checking the length first keeps an oversized body from being copied.
    (body.len() <= MAX_BODY_BYTES)
        .then(|| script::Code(body.to_vec()))
        .filter(|body| check_body(body).is_ok())
        .and_then(|body| script::Component::parse(&body).ok())
}

/// The key that a single-key body checks, if `body` is exactly what [`single_key_body`]
/// builds for it.
pub fn parse_single_key_body(body: &[u8]) -> Option<Vec<u8>> {
    parse(body).and_then(|body| match &body.0[..] {
        [push, check] if is_check(check, CheckOpcode::Sig) => key(push),
        _ => None,
    })
}

/// The threshold and keys of a threshold body, if `body` is exactly what [`threshold_body`]
/// builds for them.
///
/// The keys come back in the order the body checks them, and may be unsorted or repeated, as
/// consensus allows. A caller that needs a ZIP 48 Revision 1 threshold body checks that they
/// are pairwise distinct and sorted.
pub fn parse_threshold_body(body: &[u8]) -> Option<ThresholdBody> {
    parse(body).and_then(|body| match &body.0[..] {
        [first, sig, rest @ .., threshold, numequal]
            if is_check(sig, CheckOpcode::Sig)
                && *numequal == PossiblyBad::from(op::NUMEQUAL)
                && !rest.is_empty()
                && rest.len() % 2 == 0 =>
        {
            let public_keys = core::iter::once(key(first))
                .chain(rest.chunks(2).map(|pair| match pair {
                    [push, add] if is_check(add, CheckOpcode::SigAdd) => key(push),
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
                })
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;
    use crate::pq::{MAX_BODY_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY};

    const OP_NUMEQUAL: u8 = 0x9c;

    /// The length of a Bonsai key, which the ZIP 48 layout assumes.
    const BONSAI_KEY_BYTES: usize = 40;

    fn keys(count: usize, len: usize) -> Vec<Vec<u8>> {
        (0..count).map(|i| vec![i as u8 + 1; len]).collect()
    }

    fn refs(keys: &[Vec<u8>]) -> Vec<&[u8]> {
        keys.iter().map(Vec::as_slice).collect()
    }

    #[test]
    fn single_key_bodies_round_trip() {
        let key = [0xab; BONSAI_KEY_BYTES];
        let body = single_key_body(&key).unwrap();
        let mut expected = vec![0x28];
        expected.extend_from_slice(&key);
        expected.push(OP_CHECKPQSIG);
        assert_eq!(body.0, expected);
        assert_eq!(parse_single_key_body(&body.0), Some(key.to_vec()));
        assert_eq!(parse_threshold_body(&body.0), None);
        for len in [1, 0x4c, MAX_KEY_BYTES] {
            let key = vec![7; len];
            let body = single_key_body(&key).unwrap();
            assert_eq!(parse_single_key_body(&body.0), Some(key.to_vec()));
        }
        // Keys that a small-number opcode or a one-byte push carries.
        for key in [vec![5], vec![0x81], vec![0]] {
            let body = single_key_body(&key).unwrap();
            assert_eq!(body.0.len(), if key == [0] { 3 } else { 2 });
            assert_eq!(parse_single_key_body(&body.0), Some(key));
        }
        for len in [0, MAX_KEY_BYTES + 1] {
            assert_eq!(
                single_key_body(&vec![7; len]).err(),
                Some(BodyError::KeySize { index: 0, len })
            );
        }
    }

    #[test]
    fn single_key_parsing_takes_only_the_template() {
        let key = [0xab; BONSAI_KEY_BYTES];
        let body = single_key_body(&key).unwrap().0;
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
            assert_eq!(parse_single_key_body(&body), None, "{body:x?}");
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
            let body = threshold_body(threshold, &refs(&keys)).unwrap();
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
            let parsed = parse_threshold_body(&body.0).unwrap();
            assert_eq!(parsed.threshold(), threshold);
            assert_eq!(parsed.public_keys(), &keys[..]);
            assert_eq!(parsed.to_body().0, body.0);
            assert_eq!(
                threshold_body(threshold, &keys).map(|b| b.0),
                Ok(body.0.clone())
            );
            assert_eq!(parse_single_key_body(&body.0), None);
        }
    }

    #[test]
    fn threshold_bodies_take_keys_unsorted_or_repeated() {
        let keys = keys(3, BONSAI_KEY_BYTES);
        let unsorted = [&keys[2][..], &keys[0], &keys[1]];
        let body = threshold_body(2, &unsorted).unwrap();
        assert_eq!(
            parse_threshold_body(&body.0).unwrap().public_keys(),
            unsorted.map(<[u8]>::to_vec)
        );
        let repeated = [&keys[0][..], &keys[0]];
        let body = threshold_body(2, &repeated).unwrap();
        assert_eq!(
            parse_threshold_body(&body.0).unwrap().public_keys(),
            repeated.map(<[u8]>::to_vec)
        );
    }

    #[test]
    fn threshold_builder_refuses_unusable_bodies() {
        let two = keys(2, BONSAI_KEY_BYTES);
        assert_eq!(
            threshold_body(1, &refs(&two[..1])).err(),
            Some(BodyError::TooFewKeys { count: 1 })
        );
        for threshold in [0, 3] {
            assert_eq!(
                threshold_body(threshold, &refs(&two)).err(),
                Some(BodyError::Threshold { threshold, keys: 2 })
            );
        }
        assert_eq!(
            threshold_body(1, &[&two[0][..], &[]]).err(),
            Some(BodyError::KeySize { index: 1, len: 0 })
        );
        // No input runs more than twenty checks with a signature, however many keys there are.
        let many = keys(21, 1);
        assert!(threshold_body(20, &refs(&many)).is_ok());
        assert_eq!(
            threshold_body(21, &refs(&many)).err(),
            Some(BodyError::Threshold {
                threshold: 21,
                keys: 21
            })
        );
        // Two hundred checks and `NUMEQUAL` are the 201 operations a body may run.
        assert!(threshold_body(1, &refs(&keys(200, 1))).is_ok());
        assert_eq!(
            threshold_body(1, &refs(&keys(201, 1))).err(),
            Some(BodyError::TooManyKeys { count: 201 })
        );
        // The count is refused before any key is encoded.
        let key = [7; MAX_KEY_BYTES];
        assert_eq!(
            threshold_body(1, &vec![&key[..]; 100_000]).err(),
            Some(BodyError::TooManyKeys { count: 100_000 })
        );
        let long = keys(MAX_BODY_BYTES / (MAX_KEY_BYTES + 4) + 1, MAX_KEY_BYTES);
        assert!(matches!(
            threshold_body(1, &refs(&long)).err(),
            Some(BodyError::Body(Error::Script(script::Error::ScriptSize(_))))
        ));
    }

    #[test]
    fn threshold_parsing_takes_only_the_template() {
        let keys = keys(3, BONSAI_KEY_BYTES);
        let body = threshold_body(2, &refs(&keys)).unwrap().0;
        let numequal = body.len() - 1;
        let threshold = numequal - 1;
        let with = |at: usize, bytes: &[u8]| {
            let mut edited = body.clone();
            edited.splice(at..=at, bytes.iter().copied());
            edited
        };
        let one_key = {
            let mut b = single_key_body(&keys[0]).unwrap().0;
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
            assert_eq!(parse_threshold_body(&edited), None, "{edited:x?}");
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
        assert!(parse_threshold_body(&raw_threshold_body(&many, &[0x01, 20])).is_some());
        assert_eq!(
            parse_threshold_body(&raw_threshold_body(&many, &[0x01, 21])),
            None
        );
        let ops = raw_threshold_body(&keys(200, 2), &[0x51]);
        assert!(parse_threshold_body(&ops).is_some());
        assert_eq!(
            parse_threshold_body(&raw_threshold_body(&keys(201, 2), &[0x51])),
            None
        );
        // Twenty keys of 75 bytes come to 1,542 bytes, and 135 of them to 10,397.
        let long = raw_threshold_body(&keys(135, 75), &[0x51]);
        assert!(long.len() > MAX_BODY_BYTES);
        assert_eq!(parse_threshold_body(&long), None);
        assert!(parse_threshold_body(&raw_threshold_body(&keys(20, 75), &[0x51])).is_some());
    }
}
