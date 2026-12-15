//! Proptest strategies shared by the tests of laws that hold for every input: items to push, and
//! the ways a script can push them.

use alloc::{vec, vec::Vec};

use proptest::{collection::vec as vec_of, prelude::*, sample::select};

/// The item lengths at which the encoding of a push changes, and the legacy 520-byte limit and
/// the length just above it.
const BOUNDARY_LENGTHS: [usize; 8] = [0, 2, 0x4b, 0x4c, 0xff, 0x100, 0x208, 0x209];

/// One-byte items: those that `OP_1`, `OP_16` and `OP_1NEGATE` push, and their neighbours,
/// which only a direct push carries.
const ONE_BYTE_ITEMS: [u8; 7] = [0x00, 0x01, 0x07, 0x10, 0x11, 0x80, 0x81];

/// An item to push of at most `max_len` bytes, which must be at least 1, drawn so that the
/// lengths at which the encoding of a push changes, and the one-byte items that a small-number
/// opcode pushes, come up often.
pub(crate) fn arb_item(max_len: usize) -> BoxedStrategy<Vec<u8>> {
    let boundary_lengths = BOUNDARY_LENGTHS
        .into_iter()
        .filter(|len| *len <= max_len)
        .collect::<Vec<_>>();
    prop_oneof![
        1 => select(ONE_BYTE_ITEMS.to_vec()).prop_map(|byte| vec![byte]),
        1 => select(boundary_lengths).prop_flat_map(|len| vec_of(any::<u8>(), len)),
        2 => (0..=max_len.min(0x10f)).prop_flat_map(|len| vec_of(any::<u8>(), len)),
    ]
    .boxed()
}

/// One of the ways a script can push `item`: its shortest encoding with weight `shortest`, and
/// any of them, minimal or not, with weight `any`.
pub(crate) fn arb_push_encoding(item: &[u8], shortest: u32, any: u32) -> BoxedStrategy<Vec<u8>> {
    let encodings = push_encodings(item);
    prop_oneof![
        shortest => Just(encodings[0].clone()),
        any => select(encodings),
    ]
    .boxed()
}

/// An item drawn from `items`, and one of the ways to push it, weighted as for
/// [`arb_push_encoding`].
pub(crate) fn arb_pushed(
    items: BoxedStrategy<Vec<u8>>,
    shortest: u32,
    any: u32,
) -> BoxedStrategy<(Vec<u8>, Vec<u8>)> {
    items
        .prop_flat_map(move |item| {
            let encoding = arb_push_encoding(&item, shortest, any);
            (Just(item), encoding)
        })
        .boxed()
}

/// Every way a script can push `item`: the small-number opcodes `OP_0`, `OP_1NEGATE`, and
/// `OP_1` through `OP_16` for the items they push, a direct push for 1 to 75 bytes, and
/// `OP_PUSHDATA1`, `OP_PUSHDATA2`, and `OP_PUSHDATA4` for the lengths their prefix holds.
/// The shortest is first.
pub(crate) fn push_encodings(item: &[u8]) -> Vec<Vec<u8>> {
    let mut encodings = Vec::new();
    match item {
        [] => encodings.push(vec![0x00]),
        [0x81] => encodings.push(vec![0x4f]),
        [n @ 1..=16] => encodings.push(vec![0x50 + n]),
        _ => {}
    }
    let len = u32::try_from(item.len())
        .expect("test items fit in a u32")
        .to_le_bytes();
    let mut with_prefix = |prefix: &[u8]| {
        let mut encoding = prefix.to_vec();
        encoding.extend_from_slice(item);
        encodings.push(encoding);
    };
    if (1..=0x4b).contains(&item.len()) {
        with_prefix(&[len[0]]);
    }
    if item.len() <= 0xff {
        with_prefix(&[0x4c, len[0]]);
    }
    if item.len() <= 0xffff {
        with_prefix(&[0x4d, len[0], len[1]]);
    }
    with_prefix(&[0x4e, len[0], len[1], len[2], len[3]]);
    encodings
}
