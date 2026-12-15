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
/// The longest item that `OP_PUSHDATA1` pushes, with its one-byte length.
const MAX_PUSHDATA1: usize = u8::MAX as usize;
/// The longest item that `OP_PUSHDATA2` pushes, with its two-byte length.
const MAX_PUSHDATA2: usize = u16::MAX as usize;

// Every push fits an `OP_PUSHDATA2` length.
const _: () = assert!(Push::MAX_SIZE <= u16::MAX as usize);

/// An error building a PQ input script.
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
}

/// An error building a [`Push`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PushError {
    /// The item is longer than [`Push::MAX_SIZE`].
    #[error("PQ push is {len} bytes, more than {}", Push::MAX_SIZE)]
    TooLong {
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
    /// [`PushError::TooLong`] if `item` is longer than [`Push::MAX_SIZE`].
    pub fn new(item: Vec<u8>) -> Result<Self, PushError> {
        if item.len() > Self::MAX_SIZE {
            Err(PushError::TooLong { len: item.len() })
        } else {
            Ok(Self(item))
        }
    }

    /// Reads the push of an argument from the start of `bytes`, returning it and the bytes after
    /// it.
    ///
    /// It applies the rules [`SpendingInput::scan`] applies to each push: the bytes start with
    /// a push opcode, and its item is encoded the shortest way. It also applies the limit of
    /// [`MAX_ARGUMENT_BYTES`], which a spend otherwise applies only when it runs.
    pub fn decode_argument(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        Self::decode(bytes, MAX_ARGUMENT_BYTES)
    }

    /// Reads the push of a body from the start of `bytes`, returning it and the bytes after it.
    ///
    /// It applies the rules [`SpendingInput::scan`] applies to each push: the bytes start with
    /// a push opcode, its item is encoded the shortest way, and it is at most
    /// [`MAX_BODY_BYTES`].
    pub fn decode_body(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        Self::decode(bytes, MAX_BODY_BYTES)
    }

    /// Reads one push of at most `limit` bytes, which is at most [`Push::MAX_SIZE`], from the
    /// start of `bytes`.
    fn decode(bytes: &[u8], limit: usize) -> Result<(Self, &[u8]), Error> {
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
        Self::encoded_len_of(&self.0)
    }

    /// The length of the shortest push of `item`: its opcode, any length and the item.
    ///
    /// It is [`Push::encoded_len`] of a push of `item`, without building one. It is defined for
    /// every item, so it can size a push that [`Push::new`] would refuse: an item longer than
    /// `u16::MAX` bytes takes `OP_PUSHDATA4`.
    pub const fn encoded_len_of(item: &[u8]) -> usize {
        match item {
            // `OP_0`, `OP_1NEGATE`, and `OP_1` through `OP_16` push these themselves.
            [] | [NEGATIVE_ONE] | [1..=16] => 1,
            _ => match item.len() {
                len @ ..=MAX_DIRECT_PUSH => 1 + len,
                len @ ..=MAX_PUSHDATA1 => 2 + len,
                len @ ..=MAX_PUSHDATA2 => 3 + len,
                len => 5 + len,
            },
        }
    }

    /// Appends the push's encoding to `script`.
    pub fn write_to(&self, script: &mut Vec<u8>) {
        write_item(&self.0, script)
    }
}

impl AsRef<[u8]> for Push {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Appends the shortest push of `item`, which is at most [`Push::MAX_SIZE`] bytes, to `script`.
fn write_item(item: &[u8], script: &mut Vec<u8>) {
    // The crate's encoder handles every item a legacy script can push. Only a longer one is
    // written here, and it takes `OP_PUSHDATA2`.
    match pv::push_value(item) {
        Some(push) => script.extend(Vec::<u8>::from(&Opcode::PushValue(push))),
        None => {
            let len = u16::try_from(item.len()).expect("`Push::MAX_SIZE` fits a `u16`");
            script.push(OP_PUSHDATA2);
            script.extend_from_slice(&len.to_le_bytes());
            script.extend_from_slice(item);
        }
    }
}

/// The length of the input script that pushes `arguments`, then `body`, if it is within every
/// limit of [`InputScript::new`].
fn checked_len<A: AsRef<[u8]>>(arguments: &[A], body: &[u8]) -> Result<usize, InputScriptError> {
    let count = arguments.len() + 1;
    if count > MAX_INPUT_PUSHES {
        Err(InputScriptError::TooManyPushes { count })
    } else if let Some((index, argument)) = arguments
        .iter()
        .map(AsRef::as_ref)
        .enumerate()
        .find(|(_, argument)| argument.len() > MAX_ARGUMENT_BYTES)
    {
        Err(InputScriptError::ArgumentTooLong {
            index,
            len: argument.len(),
        })
    } else if body.len() > MAX_BODY_BYTES {
        Err(InputScriptError::BodyTooLong { len: body.len() })
    } else {
        let len = arguments
            .iter()
            .map(AsRef::as_ref)
            .chain([body])
            .map(Push::encoded_len_of)
            .sum();
        if len > MAX_INPUT_SCRIPT_BYTES {
            Err(InputScriptError::TooLong { len })
        } else {
            Ok(len)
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
    pub fn new(arguments: Vec<Push>, body: script::Code) -> Result<Self, InputScriptError> {
        // The checks keep the body within `Push::MAX_SIZE`.
        checked_len(&arguments, &body.0).map(|_| Self {
            arguments,
            body: Push(body.0),
        })
    }

    /// The encoding of the input script that supplies `arguments`, in order, and reveals
    /// `body`, without a length prefix.
    ///
    /// It is [`InputScript::to_bytes`] of [`InputScript::new`] of the same arguments and body,
    /// but it borrows them, and copies each only into the encoding.
    ///
    /// # Errors
    ///
    /// Those of [`InputScript::new`].
    pub fn encode<A: AsRef<[u8]>>(
        arguments: &[A],
        body: &script::Code,
    ) -> Result<Vec<u8>, InputScriptError> {
        // `AsRef` need not return the same slice each time, so each argument is resolved once,
        // and the slices that are checked are the ones written.
        let arguments: Vec<&[u8]> = arguments.iter().map(AsRef::as_ref).collect();
        checked_len(&arguments, &body.0).map(|len| {
            let mut script = Vec::with_capacity(len);
            for item in arguments.iter().copied().chain([&body.0[..]]) {
                write_item(item, &mut script);
            }
            script
        })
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
    };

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
            assert_eq!(Push::encoded_len_of(&item), encoded.len());
            assert_eq!(encoded, check_tests::push(&item));
            encoded.push(0x75);
            let (decoded, rest) = Push::decode_body(&encoded).unwrap();
            assert_eq!((decoded, rest), (push, &[0x75][..]));
        }
    }

    /// The length of a push is defined beyond [`Push::MAX_SIZE`], up to `OP_PUSHDATA4`.
    #[test]
    fn push_lengths_are_total() {
        for (len, exp_encoded_len) in [
            (Push::MAX_SIZE + 1, Push::MAX_SIZE + 4),
            (MAX_PUSHDATA2, MAX_PUSHDATA2 + 3),
            (MAX_PUSHDATA2 + 1, MAX_PUSHDATA2 + 6),
        ] {
            assert_eq!(Push::encoded_len_of(&vec![0x2a; len]), exp_encoded_len);
        }
        const SIGNATURE: [u8; MAX_ARGUMENT_BYTES] = [0; MAX_ARGUMENT_BYTES];
        const SIGNATURE_PUSH: usize = Push::encoded_len_of(&SIGNATURE);
        assert_eq!(SIGNATURE_PUSH, MAX_ARGUMENT_BYTES + 3);
    }

    #[test]
    fn pushes_are_bounded() {
        assert_eq!(
            Push::new(vec![0; Push::MAX_SIZE + 1]),
            Err(PushError::TooLong {
                len: Push::MAX_SIZE + 1
            })
        );
        let mut long = Vec::new();
        Push(vec![0; Push::MAX_SIZE + 1]).write_to(&mut long);
        assert_eq!(Push::decode_body(&long), Err(Error::PushSize));
        let mut argument = Vec::new();
        Push(vec![0; MAX_ARGUMENT_BYTES + 1]).write_to(&mut argument);
        assert_eq!(Push::decode_argument(&argument), Err(Error::PushSize));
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
        let script =
            InputScript::new(vec![Push(vec![7; MAX_ARGUMENT_BYTES])], drop_then_true()).unwrap();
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
        // Every case checks that `encode` agrees with `new`, then `to_bytes`.
        let new = |arguments: Vec<Vec<u8>>, body_len: usize| {
            let body = script::Code(vec![0x51; body_len]);
            let script =
                InputScript::new(arguments.iter().cloned().map(Push).collect(), body.clone());
            assert_eq!(
                InputScript::encode(&arguments, &body),
                script.as_ref().map(InputScript::to_bytes).map_err(|e| *e)
            );
            script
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

    /// An argument whose `as_ref` is empty twice, then longer than any push.
    struct Shifting {
        calls: core::cell::Cell<usize>,
        long: Vec<u8>,
    }

    impl AsRef<[u8]> for Shifting {
        fn as_ref(&self) -> &[u8] {
            let calls = self.calls.get();
            self.calls.set(calls + 1);
            if calls < 2 {
                &[]
            } else {
                &self.long
            }
        }
    }

    /// `encode` checks, sizes, and writes the same slice of each argument, however its `as_ref`
    /// behaves.
    #[test]
    fn encoding_reads_each_argument_once() {
        let shifting = Shifting {
            calls: core::cell::Cell::new(0),
            long: vec![0; usize::from(u16::MAX) + 1],
        };
        let body = drop_then_true();
        let encoded = InputScript::encode(&[shifting], &body).unwrap();
        assert_eq!(encoded, InputScript::encode(&[[0u8; 0]], &body).unwrap());
        assert!(InputScript::parse(&encoded).is_ok());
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
}
