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
    check_body, read_push, CheckOpcode, Error, PushedValue, SchemeSizes, MAX_ARGUMENT_BYTES,
    MAX_BODY_BYTES, MAX_INPUT_CHECKS, MAX_INPUT_SCRIPT_BYTES,
};
use crate::{
    interpreter, num, op,
    opcode::{push_value::LargeValue, Operation, PossiblyBad},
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

/// What [`parse_threshold_body`] reads from a threshold body, with the keys borrowed from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdBody<'a> {
    threshold: u8,
    public_keys: Vec<&'a [u8]>,
    sizes: SchemeSizes,
}

impl<'a> ThresholdBody<'a> {
    /// How many of the keys must sign.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The keys, in the order the body checks them.
    pub fn public_keys(&self) -> &[&'a [u8]] {
        &self.public_keys
    }

    /// The body that [`parse_threshold_body`] read this from: [`threshold_body`] of the same
    /// threshold and keys, in the same order, for the same scheme.
    pub fn to_body(&self) -> script::Code {
        threshold_body(self.threshold, &self.public_keys, self.sizes)
            .expect("only `parse_threshold_body` makes one, from a body the builder built")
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

/// Refuses the counts of a threshold body that no spend could satisfy or run.
fn check_counts(threshold: u8, count: usize) -> Result<(), BodyError> {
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
        Ok(())
    }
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
/// The keys may be given as any iterator that knows its length, such as a slice or a `map` over
/// one, of anything that is `AsRef<[u8]>`. The body checks the keys in the order given, and it
/// may repeat a key; consensus accepts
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
pub fn threshold_body<I>(
    threshold: u8,
    public_keys: I,
    sizes: SchemeSizes,
) -> Result<script::Code, BodyError>
where
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
    I::IntoIter: ExactSizeIterator,
{
    let public_keys = public_keys.into_iter();
    check_counts(threshold, public_keys.len())?;
    check_signature_size(sizes)?;
    let checks = public_keys
        .take(MAX_KEYS + 1)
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
    // An iterator can misreport its length, so the counts are checked again on the keys it gave.
    check_counts(threshold, checks.len())?;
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

/// An error reading a standard PQ body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BodyParseError {
    /// The body is longer than [`MAX_BODY_BYTES`], which [`check_body`] refuses whatever it
    /// holds, so it is not read.
    #[error("PQ body is {len} bytes, more than {MAX_BODY_BYTES}")]
    TooLong {
        /// The body's length.
        len: usize,
    },
    /// The body does not have the template's shape, with every push in its shortest
    /// encoding, so no input to the builder could produce it.
    #[error("PQ body does not have the template's shape")]
    NotTemplate,
    /// The body has the template's shape, but the builder refuses the threshold and keys it
    /// encodes, for this error.
    #[error("the builder refuses the PQ body's contents: {0}")]
    Refused(BodyError),
}

/// An instruction of a body: the item a push pushes, or an opcode that is not a push.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Push(&'a [u8]),
    Op(u8),
}

/// The items that `OP_1NEGATE` and `OP_1` through `OP_16` push, which a body does not hold as
/// bytes: `0x81` at index 0, and `n` at index `n`.
static SMALL_ITEMS: [u8; 17] = [0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

/// The item of `value`, borrowed from the body or from [`SMALL_ITEMS`].
fn item<'a>(value: &PushedValue<'a>) -> &'a [u8] {
    match *value {
        PushedValue::Bytes(bytes) => bytes,
        PushedValue::Small(byte) => {
            let index = if byte == SMALL_ITEMS[0] {
                0
            } else {
                usize::from(byte)
            };
            &SMALL_ITEMS[index..=index]
        }
    }
}

/// The instructions of `body`, if every push in it is complete and in its shortest encoding.
///
/// It reads the bytes without copying them, and without the script parser's 520-byte limit
/// on a push, so a key of any length is read, and refused by the builder.
fn tokens(body: &[u8]) -> Option<Vec<Token<'_>>> {
    let mut tokens = Vec::new();
    let mut rest = body;
    while let [opcode, after_opcode @ ..] = rest {
        match read_push(rest, MAX_BODY_BYTES) {
            Ok((value, after)) => {
                tokens.push(Token::Push(item(&value)));
                rest = after;
            }
            Err(Error::NotPushOnly) => {
                tokens.push(Token::Op(*opcode));
                rest = after_opcode;
            }
            Err(_) => return None,
        }
    }
    Some(tokens)
}

/// The tokens of `body`, or why they cannot be read.
fn checked_tokens(body: &[u8]) -> Result<Vec<Token<'_>>, BodyParseError> {
    if body.len() > MAX_BODY_BYTES {
        Err(BodyParseError::TooLong { len: body.len() })
    } else {
        tokens(body).ok_or(BodyParseError::NotTemplate)
    }
}

/// `parsed`, if the builder's verdict `built` on what `body` encodes is `body` itself.
///
/// Every push of a body with the template's shape is in its shortest encoding, as the
/// builders write it, so the builder gives back `body` whenever it accepts what `body`
/// encodes. Comparing the bytes keeps that true by construction.
fn confirmed<T>(
    body: &[u8],
    built: Result<script::Code, BodyError>,
    parsed: T,
) -> Result<T, BodyParseError> {
    match built {
        Ok(built) if built.0 == body => Ok(parsed),
        Ok(_) => Err(BodyParseError::NotTemplate),
        Err(error) => Err(BodyParseError::Refused(error)),
    }
}

/// The key that a single-key body checks, borrowed from it, if `body` is exactly what
/// [`single_key_body`] builds for it under the scheme with `sizes`.
///
/// A key of one byte that `OP_1NEGATE` or `OP_1` through `OP_16` pushes is not in `body`, and
/// is borrowed from a static table instead.
///
/// # Errors
///
/// - [`BodyParseError::TooLong`] if `body` is longer than [`MAX_BODY_BYTES`].
/// - [`BodyParseError::NotTemplate`] if `body` is not a push in its shortest encoding followed
///   by `OP_CHECKPQSIG`.
/// - [`BodyParseError::Refused`] with the error of [`single_key_body`] for the key `body`
///   pushes, if it refuses it.
pub fn parse_single_key_body(body: &[u8], sizes: SchemeSizes) -> Result<&[u8], BodyParseError> {
    match checked_tokens(body)?[..] {
        [Token::Push(key), Token::Op(check)] if check == CheckOpcode::Sig.byte() => {
            confirmed(body, single_key_body(key, sizes), key)
        }
        _ => Err(BodyParseError::NotTemplate),
    }
}

/// The threshold and keys of a threshold body, if `body` is exactly what [`threshold_body`]
/// builds for them under the scheme with `sizes`.
///
/// The keys are borrowed as [`parse_single_key_body`] borrows its key. They come back in the
/// order the body checks them, and may be unsorted or repeated, as
/// consensus allows. A caller that needs a ZIP 48 Revision 1 threshold body checks that they
/// are pairwise distinct and sorted.
///
/// # Errors
///
/// - [`BodyParseError::TooLong`] if `body` is longer than [`MAX_BODY_BYTES`].
/// - [`BodyParseError::NotTemplate`] if `body` is not a key push and `OP_CHECKPQSIG`, any
///   number of key pushes each followed by `OP_CHECKPQSIGADD`, then a threshold of 0 to 255
///   and `OP_NUMEQUAL`, with every push and the threshold in their shortest encodings.
/// - [`BodyParseError::Refused`] with the error of [`threshold_body`] for the threshold and
///   keys `body` encodes, if it refuses them: for example [`BodyError::TooFewKeys`] for a
///   template of one key.
pub fn parse_threshold_body(
    body: &[u8],
    sizes: SchemeSizes,
) -> Result<ThresholdBody<'_>, BodyParseError> {
    let tokens = checked_tokens(body)?;
    match &tokens[..] {
        [Token::Push(first), Token::Op(sig), rest @ .., Token::Push(threshold), Token::Op(numequal)]
            if *sig == CheckOpcode::Sig.byte()
                && *numequal == Operation::OP_NUMEQUAL as u8
                && rest.len() % 2 == 0 =>
        {
            let public_keys = core::iter::once(Some(*first))
                .chain(rest.chunks(2).map(|pair| match *pair {
                    [Token::Push(key), Token::Op(add)] if add == CheckOpcode::SigAdd.byte() => {
                        Some(key)
                    }
                    _ => None,
                }))
                .collect::<Option<Vec<_>>>()
                .ok_or(BodyParseError::NotTemplate)?;
            let threshold = num::parse(threshold, true, None)
                .ok()
                .and_then(|threshold| u8::try_from(threshold).ok())
                .ok_or(BodyParseError::NotTemplate)?;
            let built = threshold_body(threshold, &public_keys, sizes);
            confirmed(
                body,
                built,
                ThresholdBody {
                    threshold,
                    public_keys,
                    sizes,
                },
            )
        }
        _ => Err(BodyParseError::NotTemplate),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        interpreter::NullSignatureChecker,
        pq::{
            eval_script, script_commitment, InputScript, SignatureChecker, SpendingInput,
            MAX_BODY_BYTES, OP_CHECKPQSIG, OP_CHECKPQSIGADD, OP_CHECKPQSIGVERIFY,
        },
    };
    use alloc::{vec, vec::Vec};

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
        SchemeSizes::new(key_len, MAX_ARGUMENT_BYTES).unwrap()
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
        assert_eq!(parse_single_key_body(&body.0, bonsai()), Ok(&key[..]));
        assert_eq!(
            parse_threshold_body(&body.0, bonsai()),
            Err(BodyParseError::NotTemplate)
        );
        for len in [1, 0x4c, MAX_KEY_BYTES] {
            let key = vec![7; len];
            let body = single_key_body(&key, sizes(len)).unwrap();
            assert_eq!(parse_single_key_body(&body.0, sizes(len)), Ok(&key[..]));
        }
        // Keys that a small-number opcode or a one-byte push carries.
        for key in [vec![5], vec![0x81], vec![0]] {
            let body = single_key_body(&key, sizes(1)).unwrap();
            assert_eq!(body.0.len(), if key == [0] { 3 } else { 2 });
            assert_eq!(parse_single_key_body(&body.0, sizes(1)), Ok(&key[..]));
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

    /// The parsers hand back keys inside the body, not copies.
    #[test]
    fn parsed_keys_are_borrowed_from_the_body() {
        let keys = keys(2, BONSAI_KEY_BYTES);
        let single = single_key_body(&keys[0], bonsai()).unwrap().0;
        let key = parse_single_key_body(&single, bonsai()).unwrap();
        assert_eq!(key.as_ptr(), single[1..].as_ptr());
        let threshold = threshold_body(1, &keys, bonsai()).unwrap().0;
        let parsed = parse_threshold_body(&threshold, bonsai()).unwrap();
        let exp_offsets = [1, BONSAI_KEY_BYTES + 3];
        for (key, exp_offset) in parsed.public_keys().iter().zip(exp_offsets) {
            assert_eq!(key.as_ptr(), threshold[exp_offset..].as_ptr());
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
        let not_template = Err(BodyParseError::NotTemplate);
        for (body, exp_parsed) in [
            (verify, not_template.clone()),
            (trailing, not_template.clone()),
            (long_push, not_template.clone()),
            (vec![OP_CHECKPQSIG], not_template.clone()),
            // `OP_7` is the shortest push of 7.
            (vec![0x01, 0x07, OP_CHECKPQSIG], not_template),
            // The template's shape, around a key the builder refuses.
            (
                vec![0x00, OP_CHECKPQSIG],
                Err(BodyParseError::Refused(BodyError::KeySize {
                    index: 0,
                    len: 0,
                    expected: BONSAI_KEY_BYTES,
                })),
            ),
        ] {
            assert_eq!(
                parse_single_key_body(&body, bonsai()),
                exp_parsed,
                "{body:x?}"
            );
        }
        assert_eq!(
            parse_single_key_body(&[0x51; MAX_BODY_BYTES + 1], bonsai()),
            Err(BodyParseError::TooLong {
                len: MAX_BODY_BYTES + 1
            })
        );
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
            assert_eq!(
                parse_single_key_body(&body.0, bonsai()),
                Err(BodyParseError::NotTemplate)
            );
        }
    }

    /// Keys given by an iterator build the same body as the same keys in a slice.
    #[test]
    fn threshold_bodies_take_keys_from_an_iterator() {
        let keys = keys(3, BONSAI_KEY_BYTES);
        assert_eq!(
            threshold_body(2, keys.iter().map(Vec::as_slice), bonsai()).map(|body| body.0),
            threshold_body(2, &keys, bonsai()).map(|body| body.0)
        );
    }

    /// An iterator whose `len` is wrong cannot make the builder skip its count checks.
    #[test]
    fn threshold_bodies_count_the_keys_they_are_given() {
        /// Yields `keys`, but reports `len` keys.
        struct Misreported<'a> {
            keys: core::slice::Iter<'a, Vec<u8>>,
            len: usize,
        }
        impl<'a> Iterator for Misreported<'a> {
            type Item = &'a Vec<u8>;
            fn next(&mut self) -> Option<Self::Item> {
                self.keys.next()
            }
        }
        impl ExactSizeIterator for Misreported<'_> {
            fn len(&self) -> usize {
                self.len
            }
        }
        let one = keys(1, BONSAI_KEY_BYTES);
        let many = keys(MAX_KEYS + 1, 1);
        assert_eq!(
            threshold_body(
                1,
                Misreported {
                    keys: one.iter(),
                    len: 2
                },
                bonsai()
            )
            .err(),
            Some(BodyError::TooFewKeys { count: 1 })
        );
        assert_eq!(
            threshold_body(
                1,
                Misreported {
                    keys: many.iter(),
                    len: 2
                },
                sizes(1)
            )
            .err(),
            Some(BodyError::TooManyKeys {
                count: MAX_KEYS + 1
            })
        );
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
        let not_template = || Err(BodyParseError::NotTemplate);
        let refused = |error| Err(BodyParseError::Refused(error));
        for (edited, exp_parsed) in [
            (one_key, refused(BodyError::TooFewKeys { count: 1 })),
            (
                with(threshold, &[0x00]),
                refused(BodyError::Threshold {
                    threshold: 0,
                    keys: 3,
                }),
            ),
            (
                with(threshold, &[0x54]),
                refused(BodyError::Threshold {
                    threshold: 4,
                    keys: 3,
                }),
            ),
            // A longer push of 2 than `OP_2`, and a longer encoding of the number 2.
            (with(threshold, &[0x01, 0x02]), not_template()),
            (with(threshold, &[0x02, 0x02, 0x00]), not_template()),
            (with(numequal, &[0x9d]), not_template()),
            (
                with(BONSAI_KEY_BYTES + 1, &[OP_CHECKPQSIGVERIFY]),
                not_template(),
            ),
            (
                with(BONSAI_KEY_BYTES + 1, &[OP_CHECKPQSIGADD]),
                not_template(),
            ),
            (with(0, &[0x4c, 0x28]), not_template()),
            (trailing, not_template()),
        ] {
            assert_eq!(
                parse_threshold_body(&edited, bonsai()),
                exp_parsed,
                "{edited:x?}"
            );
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

    /// The parser refuses what the builder refuses, however the body was made, and names the
    /// builder's reason.
    #[test]
    fn threshold_parsing_applies_the_builder_limits() {
        let many = keys(21, 2);
        fn parse(body: &[u8], key_len: usize) -> Result<ThresholdBody<'_>, BodyParseError> {
            parse_threshold_body(body, sizes(key_len))
        }
        let refused = |error| Err(BodyParseError::Refused(error));
        assert!(parse(&raw_threshold_body(&many, &[0x01, 20]), 2).is_ok());
        assert_eq!(
            parse(&raw_threshold_body(&many, &[0x01, 21]), 2),
            refused(BodyError::Threshold {
                threshold: 21,
                keys: 21
            })
        );
        let ops = raw_threshold_body(&keys(200, 2), &[0x51]);
        assert!(parse(&ops, 2).is_ok());
        assert_eq!(
            parse(&raw_threshold_body(&keys(201, 2), &[0x51]), 2),
            refused(BodyError::TooManyKeys { count: 201 })
        );
        // Twenty keys of 75 bytes come to 1,542 bytes, and 135 of them to 10,397.
        let long = raw_threshold_body(&keys(135, 75), &[0x51]);
        assert_eq!(
            parse(&long, 75),
            Err(BodyParseError::TooLong { len: long.len() })
        );
        assert!(parse(&raw_threshold_body(&keys(20, 75), &[0x51]), 75).is_ok());
        // A key of another size than the scheme's, which no spend could check.
        assert_eq!(
            parse(&raw_threshold_body(&keys(3, 75), &[0x51]), 74),
            refused(BodyError::KeySize {
                index: 0,
                len: 75,
                expected: 74
            })
        );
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
            let exp_parsed = Err(BodyParseError::Refused(expected.clone().unwrap()));
            let built = single_key_body(&key, sizes(len)).unwrap().0;
            assert_eq!(parse_single_key_body(&built, bonsai()), exp_parsed);

            let pair = [&key[..], &[1; BONSAI_KEY_BYTES]];
            assert_eq!(threshold_body(1, &pair, bonsai()).err(), expected);
            let built = threshold_body(1, [&key, &key], sizes(len)).unwrap().0;
            assert_eq!(
                parse_threshold_body(&built, bonsai()).err(),
                exp_parsed.err()
            );
        }
    }

    /// A scheme whose signatures no argument can hold makes every body unspendable, so the
    /// builders and the parsers refuse it.
    #[test]
    fn signatures_longer_than_an_argument_are_refused() {
        let key = [7; BONSAI_KEY_BYTES];
        let body = single_key_body(&key, bonsai()).unwrap().0;
        let threshold = threshold_body(1, [key, key], bonsai()).unwrap().0;
        let too_long = SchemeSizes::new(BONSAI_KEY_BYTES, MAX_ARGUMENT_BYTES + 1).unwrap();
        let expected = BodyError::SignatureSize {
            len: MAX_ARGUMENT_BYTES + 1,
        };
        assert_eq!(
            single_key_body(&key, too_long).err(),
            Some(expected.clone())
        );
        assert_eq!(
            threshold_body(1, [key, key], too_long).err(),
            Some(expected.clone())
        );
        let exp_parsed = Err(BodyParseError::Refused(expected));
        assert_eq!(parse_single_key_body(&body, too_long), exp_parsed);
        assert_eq!(
            parse_threshold_body(&threshold, too_long).err(),
            exp_parsed.err()
        );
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
    /// Pushes of `items`, each at most [`crate::pq::Push::MAX_SIZE`] bytes.
    fn pushes(items: Vec<Vec<u8>>) -> Vec<crate::pq::Push> {
        items
            .into_iter()
            .map(|item| crate::pq::Push::new(item).unwrap())
            .collect()
    }

    fn bonsai_spend_error(
        arguments: Vec<Vec<u8>>,
        body: &script::Code,
    ) -> Option<interpreter::Error> {
        let commitment = script_commitment(&body.0);
        let input = InputScript::new(pushes(arguments), body.clone())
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
            let input = InputScript::new(pushes(arguments), body)
                .unwrap()
                .to_bytes();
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
}
