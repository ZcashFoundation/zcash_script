//! Owned pushes and input scripts of PQ spends, for the wallets and signers that build them.

use alloc::vec::Vec;

use super::{
    parse_input_stack, read_push, Error, SpendingInput, MAX_ARGUMENT_BYTES, MAX_BODY_BYTES,
    MAX_INPUT_PUSHES, MAX_INPUT_SCRIPT_BYTES,
};
use crate::{pv, script, Opcode};

/// `OP_PUSHDATA2`, followed by a two-byte little-endian length.
const OP_PUSHDATA2: u8 = 0x4d;
/// The longest item that a single opcode byte pushes directly; the opcode is its length.
const MAX_DIRECT_PUSH: usize = 0x4b;
/// The one-byte item that `OP_1NEGATE` pushes, the script encoding of -1.
const NEGATIVE_ONE: u8 = 0x81;

// Every push fits an `OP_PUSHDATA2` length.
const _: () = assert!(Push::MAX_SIZE <= u16::MAX as usize);

/// An error building a PQ input script or one of its pushes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InputScriptError {
    /// The script would hold more than [`MAX_INPUT_PUSHES`] pushes, the body's included.
    #[error("PQ input script would hold {count} pushes, more than {MAX_INPUT_PUSHES}")]
    TooManyPushes {
        /// The number of pushes, the body's included.
        count: usize,
    },
    /// An argument is longer than [`MAX_ARGUMENT_BYTES`].
    #[error("PQ argument {index} is {len} bytes, more than {MAX_ARGUMENT_BYTES}")]
    ArgumentTooLong {
        /// The argument's position among the arguments.
        index: usize,
        /// The argument's length.
        len: usize,
    },
    /// The body is longer than [`MAX_BODY_BYTES`].
    #[error("PQ body is {len} bytes, more than {MAX_BODY_BYTES}")]
    BodyTooLong {
        /// The body's length.
        len: usize,
    },
    /// The encoded script is longer than [`MAX_INPUT_SCRIPT_BYTES`].
    #[error("PQ input script is {len} bytes, more than {MAX_INPUT_SCRIPT_BYTES}")]
    TooLong {
        /// The encoded script's length.
        len: usize,
    },
    /// An item is longer than [`Push::MAX_SIZE`].
    #[error("PQ push is {len} bytes, more than {}", Push::MAX_SIZE)]
    PushTooLong {
        /// The item's length.
        len: usize,
    },
}

/// One item that a PQ input script pushes, an argument or the body.
///
/// Unlike [`crate::opcode::PushValue`], which holds at most the legacy limit of 520 bytes, a
/// push may hold a Bonsai signature or a whole body. It always encodes its item the shortest
/// way, as ZIP 273 requires of every push in an input script.
///
/// It exists because this crate applies the 520-byte limit when parsing and in the types of
/// [`crate::opcode::PushValue`], where zcashd applies it only when evaluating a script. [#332]
/// proposes moving the limit to evaluation, which would let a `PushValue` hold these items and
/// replace this type.
///
/// [#332]: https://github.com/ZcashFoundation/zcash_script/issues/332
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Push(Vec<u8>);

impl Push {
    /// The longest item a push holds: [`MAX_BODY_BYTES`], the larger of the limits on a
    /// body and on an argument.
    pub const MAX_SIZE: usize = MAX_BODY_BYTES;

    /// A push of `item`.
    ///
    /// # Errors
    ///
    /// [`InputScriptError::PushTooLong`] if `item` is longer than [`Push::MAX_SIZE`].
    pub fn new(item: Vec<u8>) -> Result<Self, InputScriptError> {
        if item.len() > Self::MAX_SIZE {
            Err(InputScriptError::PushTooLong { len: item.len() })
        } else {
            Ok(Self(item))
        }
    }

    /// Reads one push from the start of `bytes`, returning it and the bytes after it.
    ///
    /// It applies the rules [`SpendingInput::scan`] applies to each push: the bytes start with
    /// a push opcode, its item is encoded the shortest way, and it is at most `limit` bytes,
    /// and never more than [`Push::MAX_SIZE`].
    pub fn decode(bytes: &[u8], limit: usize) -> Result<(Self, &[u8]), Error> {
        let limit = limit.min(Self::MAX_SIZE);
        // The reader bounds only the pushes that give a length. `OP_1NEGATE` and `OP_1`
        // through `OP_16` push one byte, which is over a limit of 0.
        read_push(bytes, limit).and_then(|(item, rest)| {
            if item.as_bytes().len() <= limit {
                Ok((Self(item.as_bytes().to_vec()), rest))
            } else {
                Err(Error::PushSize)
            }
        })
    }

    /// The pushed item.
    pub fn value(&self) -> &[u8] {
        &self.0
    }

    /// The length of the push's encoding, its opcode, any length and its item.
    pub fn encoded_len(&self) -> usize {
        match self.0[..] {
            // `OP_0`, `OP_1NEGATE`, and `OP_1` through `OP_16` push these themselves.
            [] | [NEGATIVE_ONE] | [1..=16] => 1,
            _ => match self.0.len() {
                len @ ..=MAX_DIRECT_PUSH => 1 + len,
                len @ ..=0xff => 2 + len,
                len => 3 + len,
            },
        }
    }

    /// Appends the push's encoding to `script`.
    pub fn write_to(&self, script: &mut Vec<u8>) {
        // The crate's encoder handles every item a legacy script can push. Only a longer one
        // is written here, and it takes `OP_PUSHDATA2`.
        match pv::push_value(&self.0) {
            Some(push) => script.extend(Vec::<u8>::from(&Opcode::PushValue(push))),
            None => {
                let len = u16::try_from(self.0.len()).expect("`Push::MAX_SIZE` fits a `u16`");
                script.push(OP_PUSHDATA2);
                script.extend_from_slice(&len.to_le_bytes());
                script.extend_from_slice(&self.0);
            }
        }
    }
}

/// The input script of a PQ spend: the pushes of its arguments, then the push of its body,
/// within every limit that ZIP 273 places on an input script's encoding.
///
/// It is the PQ counterpart of [`script::Sig`]. [`SpendingInput::scan`] reads the same
/// encoding without copying it, to evaluate it.
///
/// It isn't a [`script::Sig`] because a [`crate::opcode::PushValue`] holds at most 520 bytes.
/// With [#332], it could be one.
///
/// [#332]: https://github.com/ZcashFoundation/zcash_script/issues/332
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputScript {
    arguments: Vec<Push>,
    body: Push,
}

impl InputScript {
    /// The input script that supplies `arguments`, in order, and reveals `body`.
    ///
    /// It spends a PQ output only if the output commits to `body` and `body` accepts
    /// `arguments`.
    ///
    /// # Errors
    ///
    /// - [`InputScriptError::TooManyPushes`] if there are more than [`MAX_INPUT_PUSHES`] − 1
    ///   arguments.
    /// - [`InputScriptError::ArgumentTooLong`] for the first argument longer than
    ///   [`MAX_ARGUMENT_BYTES`].
    /// - [`InputScriptError::BodyTooLong`] if `body` is longer than [`MAX_BODY_BYTES`].
    /// - [`InputScriptError::TooLong`] if the script would be longer than
    ///   [`MAX_INPUT_SCRIPT_BYTES`].
    pub fn new(arguments: Vec<Vec<u8>>, body: script::Code) -> Result<Self, InputScriptError> {
        let count = arguments.len() + 1;
        if count > MAX_INPUT_PUSHES {
            Err(InputScriptError::TooManyPushes { count })
        } else if let Some((index, argument)) = arguments
            .iter()
            .enumerate()
            .find(|(_, argument)| argument.len() > MAX_ARGUMENT_BYTES)
        {
            Err(InputScriptError::ArgumentTooLong {
                index,
                len: argument.len(),
            })
        } else if body.0.len() > MAX_BODY_BYTES {
            Err(InputScriptError::BodyTooLong { len: body.0.len() })
        } else {
            // The checks above keep every item within `Push::MAX_SIZE`.
            let script = Self {
                arguments: arguments.into_iter().map(Push).collect(),
                body: Push(body.0),
            };
            match script.encoded_len() {
                len if len > MAX_INPUT_SCRIPT_BYTES => Err(InputScriptError::TooLong { len }),
                _ => Ok(script),
            }
        }
    }

    /// Reads an input script, applying the rules of [`SpendingInput::scan`] and the limit of
    /// [`MAX_ARGUMENT_BYTES`] on each argument, which a spend otherwise applies only when it
    /// runs. Of the rules on an input script's encoding, it leaves only the body's commitment
    /// and execution to [`super::eval_script`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let spend = SpendingInput::scan(bytes)?;
        let arguments = parse_input_stack(spend.arguments())?;
        Ok(Self {
            arguments: arguments.into_items().into_iter().map(Push).collect(),
            body: Push(spend.body().to_vec()),
        })
    }

    /// The pushes of the arguments, in order.
    pub fn arguments(&self) -> &[Push] {
        &self.arguments
    }

    /// The body the script reveals, the script that the output commits to.
    pub fn body(&self) -> &[u8] {
        self.body.value()
    }

    /// The length of the script's encoding, without a length prefix.
    pub fn encoded_len(&self) -> usize {
        self.arguments
            .iter()
            .chain([&self.body])
            .map(Push::encoded_len)
            .sum()
    }

    /// The script's encoding, without a length prefix.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut script = Vec::with_capacity(self.encoded_len());
        for push in self.arguments.iter().chain([&self.body]) {
            push.write_to(&mut script);
        }
        script
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::num::NonZeroUsize;

    use super::*;
    use crate::{
        interpreter::NullSignatureChecker,
        pq::{check_tests, eval_script, script_commitment, SchemeSizes},
        test_gen::Rng,
    };

    /// The number of inputs each generated test draws.
    const CASES: usize = 20_000;

    /// An item to push, now and then one long enough that only `OP_PUSHDATA2` or
    /// `OP_PUSHDATA4` can carry it, or too long for a push.
    fn any_item(rng: &mut Rng) -> Vec<u8> {
        if rng.chance(1, 64) {
            let len = *rng.pick(&[
                MAX_ARGUMENT_BYTES,
                Push::MAX_SIZE,
                Push::MAX_SIZE + 1,
                0x10000,
            ]);
            rng.bytes(len)
        } else {
            rng.item(usize::MAX)
        }
    }

    /// Items at each boundary of the encodings, with the prefix each is pushed with.
    fn boundary_items() -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut items = vec![
            (vec![], vec![0x00]),
            (vec![0], vec![0x01]),
            (vec![NEGATIVE_ONE], vec![0x4f]),
            (vec![1], vec![0x51]),
            (vec![16], vec![0x60]),
            (vec![17], vec![0x01]),
            (vec![0x80], vec![0x01]),
            (vec![1; 2], vec![0x02]),
        ];
        for (len, prefix) in [
            (0x4b, vec![0x4b]),
            (0x4c, vec![0x4c, 0x4c]),
            (0xff, vec![0x4c, 0xff]),
            (0x100, vec![0x4d, 0x00, 0x01]),
            (MAX_ARGUMENT_BYTES, {
                let mut p = vec![0x4d];
                p.extend_from_slice(&(MAX_ARGUMENT_BYTES as u16).to_le_bytes());
                p
            }),
            (Push::MAX_SIZE, {
                let mut p = vec![0x4d];
                p.extend_from_slice(&(Push::MAX_SIZE as u16).to_le_bytes());
                p
            }),
        ] {
            items.push((vec![0x2a; len], prefix));
        }
        items
    }

    /// Each push encodes the shortest way and decodes back to itself.
    #[test]
    fn pushes_encode_the_shortest_way() {
        for (item, prefix) in boundary_items() {
            let push = Push::new(item.clone()).unwrap();
            let mut encoded = Vec::new();
            push.write_to(&mut encoded);
            let mut expected = prefix.clone();
            if !matches!(prefix[..], [0x00] | [0x4f] | [0x51..=0x60]) {
                expected.extend_from_slice(&item);
            }
            assert_eq!(encoded, expected, "item of {} bytes", item.len());
            assert_eq!(push.encoded_len(), encoded.len());
            assert_eq!(encoded, check_tests::push(&item));
            encoded.push(0x75);
            let (decoded, rest) = Push::decode(&encoded, Push::MAX_SIZE).unwrap();
            assert_eq!((decoded, rest), (push, &[0x75][..]));
        }
    }

    #[test]
    fn pushes_are_bounded() {
        assert_eq!(
            Push::new(vec![0; Push::MAX_SIZE + 1]),
            Err(InputScriptError::PushTooLong {
                len: Push::MAX_SIZE + 1
            })
        );
        let mut long = Vec::new();
        Push(vec![0; Push::MAX_SIZE + 1]).write_to(&mut long);
        assert_eq!(Push::decode(&long, usize::MAX), Err(Error::PushSize));
        let mut argument = Vec::new();
        Push(vec![0; MAX_ARGUMENT_BYTES + 1]).write_to(&mut argument);
        assert_eq!(
            Push::decode(&argument, MAX_ARGUMENT_BYTES),
            Err(Error::PushSize)
        );
        assert_eq!(
            Push::decode(&[0x4c, 0x01, 0x20], 1),
            Err(Error::PushEncoding)
        );
        for small in [0x4f, 0x51, 0x60] {
            assert_eq!(Push::decode(&[small], 0), Err(Error::PushSize));
            assert!(Push::decode(&[small], 1).is_ok());
        }
        assert_eq!(Push::decode(&[0x00], 0), Ok((Push(vec![]), &[][..])));
        assert_eq!(Push::decode(&[0x75], 1), Err(Error::NotPushOnly));
        assert_eq!(Push::decode(&[0x02, 0x00], 2), Err(Error::TruncatedPush));
    }

    /// `DROP 1`, which accepts one argument of any value.
    fn drop_then_true() -> script::Code {
        script::Code(vec![0x75, 0x51])
    }

    /// An input script reads back from its encoding, as both [`InputScript::parse`] and
    /// [`SpendingInput::scan`], and spends a coin committing to its body.
    #[test]
    fn input_scripts_read_back_and_spend() {
        let script = InputScript::new(vec![vec![7; MAX_ARGUMENT_BYTES]], drop_then_true()).unwrap();
        let bytes = script.to_bytes();
        assert_eq!(bytes.len(), script.encoded_len());
        assert_eq!(InputScript::parse(&bytes), Ok(script.clone()));
        let spend = SpendingInput::scan(&bytes).unwrap();
        assert_eq!(spend.body(), script.body());
        let mut arguments = Vec::new();
        script.arguments()[0].write_to(&mut arguments);
        assert_eq!(spend.arguments(), &arguments[..]);
        let sizes = SchemeSizes {
            public_key_bytes: 0,
            signature_bytes: NonZeroUsize::MIN,
        };
        assert_eq!(
            eval_script(
                &spend,
                &script_commitment(script.body()),
                sizes,
                &NullSignatureChecker()
            ),
            Ok(true)
        );
    }

    #[test]
    fn input_scripts_are_bounded() {
        let new = |arguments: Vec<Vec<u8>>, body_len: usize| {
            InputScript::new(arguments, script::Code(vec![0x51; body_len]))
        };
        assert!(new(vec![vec![]; MAX_INPUT_PUSHES - 1], 1).is_ok());
        assert_eq!(
            new(vec![vec![]; MAX_INPUT_PUSHES], 1),
            Err(InputScriptError::TooManyPushes {
                count: MAX_INPUT_PUSHES + 1
            })
        );
        assert_eq!(
            new(vec![vec![], vec![0; MAX_ARGUMENT_BYTES + 1]], 1),
            Err(InputScriptError::ArgumentTooLong {
                index: 1,
                len: MAX_ARGUMENT_BYTES + 1
            })
        );
        assert!(new(vec![], MAX_BODY_BYTES).is_ok());
        assert_eq!(
            new(vec![], MAX_BODY_BYTES + 1),
            Err(InputScriptError::BodyTooLong {
                len: MAX_BODY_BYTES + 1
            })
        );
        // Twenty-two signature-size arguments of 7,815 encoded bytes leave 2,150 for the
        // body's push, which an item of 2,147 bytes fills exactly.
        let signatures = || vec![vec![0; MAX_ARGUMENT_BYTES]; 22];
        let body_len = MAX_INPUT_SCRIPT_BYTES - 22 * (MAX_ARGUMENT_BYTES + 3) - 3;
        let full = new(signatures(), body_len).unwrap();
        assert_eq!(full.encoded_len(), MAX_INPUT_SCRIPT_BYTES);
        assert_eq!(InputScript::parse(&full.to_bytes()), Ok(full));
        assert_eq!(
            new(signatures(), body_len + 1),
            Err(InputScriptError::TooLong {
                len: MAX_INPUT_SCRIPT_BYTES + 1
            })
        );
    }

    /// Reading applies every rule of a scan, and the argument limit that only a spend would
    /// otherwise apply.
    #[test]
    fn input_script_parsing_applies_the_limits() {
        assert_eq!(InputScript::parse(&[]), Err(Error::MissingBody));
        assert_eq!(InputScript::parse(&[0x75]), Err(Error::NotPushOnly));
        let mut bytes = Vec::new();
        Push(vec![0; MAX_ARGUMENT_BYTES + 1]).write_to(&mut bytes);
        Push(drop_then_true().0).write_to(&mut bytes);
        assert!(SpendingInput::scan(&bytes).is_ok());
        assert_eq!(InputScript::parse(&bytes), Err(Error::PushSize));
    }

    /// `Push::decode` accepts exactly the shortest encoding of each item, and encoding what
    /// it decodes gives back the bytes it read: `decode(b) == Ok((p, rest))` implies
    /// `encode(p) ++ rest == b`. Each item is pushed with an opcode drawn from all those that
    /// can carry it, so most encodings are not minimal. Every input of up to two bytes is
    /// checked too.
    #[test]
    fn push_decoding_accepts_only_canonical_encodings() {
        fn check(bytes: &[u8]) -> bool {
            match Push::decode(bytes, Push::MAX_SIZE) {
                Ok((push, rest)) => {
                    let mut encoded = Vec::new();
                    push.write_to(&mut encoded);
                    assert_eq!(push.encoded_len(), encoded.len(), "{bytes:x?}");
                    encoded.extend_from_slice(rest);
                    assert_eq!(encoded, bytes);
                    true
                }
                Err(_) => false,
            }
        }

        let mut short = 0;
        check(&[]);
        for first in 0..=u8::MAX {
            short += usize::from(check(&[first]));
            for second in 0..=u8::MAX {
                short += usize::from(check(&[first, second]));
            }
        }

        let mut rng = Rng::new(0x5eed_0004);
        let mut accepted = 0;
        for _ in 0..CASES {
            let item = any_item(&mut rng);
            let encoding = rng.push_encoding(&item);
            let rest = match rng.below(3) {
                0 => Vec::new(),
                1 => {
                    let len = rng.below(3);
                    rng.bytes(len)
                }
                _ => check_tests::push(&rng.item(0x50)),
            };
            let bytes = [&encoding[..], &rest].concat();
            let canonical = encoding == check_tests::push(&item);
            let decoded = check(&bytes);
            assert_eq!(
                decoded,
                canonical && item.len() <= Push::MAX_SIZE,
                "{} bytes encoded as {:x?}",
                item.len(),
                &encoding[..encoding.len().min(5)]
            );
            accepted += usize::from(decoded);
        }
        // Both sides of the decoder must be reached often.
        assert!(short > 1_000, "{short} short inputs decoded");
        assert!(
            (CASES / 10..CASES * 9 / 10).contains(&accepted),
            "{accepted} drawn inputs decoded"
        );
    }

    /// `InputScript::parse` accepts an input script exactly when each push is the shortest,
    /// and serializing what it parses gives back its input: `parse(b) == Ok(s)` implies
    /// `s.to_bytes() == b`.
    #[test]
    fn input_script_parsing_accepts_only_canonical_encodings() {
        let mut rng = Rng::new(0x5eed_0005);
        let mut accepted = 0;
        for _ in 0..CASES {
            let items = (0..=rng.below(5))
                .map(|_| rng.item(usize::MAX))
                .collect::<Vec<_>>();
            let mut canonical = true;
            let mut bytes = Vec::new();
            for item in &items {
                let encoding = if rng.chance(7, 8) {
                    check_tests::push(item)
                } else {
                    rng.push_encoding(item)
                };
                canonical &= encoding == check_tests::push(item);
                bytes.extend_from_slice(&encoding);
            }
            // Now and then a byte that is not a push, or a push cut short.
            if rng.chance(1, 16) {
                canonical = false;
                if rng.chance(1, 2) {
                    bytes.push(*rng.pick(&[0x50, 0x61, 0x75, 0xba]));
                } else {
                    bytes.push(*rng.pick(&[0x01, 0x4b, 0x4c, 0x4d, 0x4e]));
                }
            }
            match InputScript::parse(&bytes) {
                Ok(script) => {
                    accepted += 1;
                    assert!(canonical, "{bytes:x?}");
                    assert_eq!(script.to_bytes(), bytes);
                    assert_eq!(script.encoded_len(), bytes.len());
                    let (body, arguments) = items.split_last().expect("at least one push");
                    assert_eq!(script.body(), &body[..]);
                    assert!(script
                        .arguments()
                        .iter()
                        .map(Push::value)
                        .eq(arguments.iter().map(Vec::as_slice)));
                }
                Err(_) => assert!(!canonical, "{bytes:x?}"),
            }
        }
        assert!(
            (CASES / 4..CASES * 9 / 10).contains(&accepted),
            "{accepted} drawn inputs parsed"
        );
    }
}
