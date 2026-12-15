//! Deterministic input generation for the tests of laws that hold for every input.
//!
//! The crate has no property-testing dependency, so these tests draw their inputs from a fixed
//! seed: a failure reproduces exactly, and the inputs are the same on every run.

use alloc::{vec, vec::Vec};

/// Marsaglia's xorshift64 generator. Statistically weak, which is fine here: it only has to
/// reach the cases, not to be unpredictable.
pub(crate) struct Rng(u64);

impl Rng {
    /// A generator that starts from `seed`, which must not be 0.
    pub(crate) fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift never leaves 0");
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n`, which must not be 0.
    pub(crate) fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(n).expect("fits in a u64"))
            .expect("less than a usize")
    }

    /// True with probability `numerator / denominator`.
    pub(crate) fn chance(&mut self, numerator: usize, denominator: usize) -> bool {
        self.below(denominator) < numerator
    }

    pub(crate) fn byte(&mut self) -> u8 {
        self.next_u64().to_le_bytes()[0]
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    /// One of `items`.
    pub(crate) fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    /// An item to push of at most `max_len` bytes, drawn so that the lengths at which the
    /// encoding of a push changes, and the one-byte items that a small-number opcode pushes,
    /// come up often.
    pub(crate) fn item(&mut self, max_len: usize) -> Vec<u8> {
        let len = match self.below(4) {
            0 => 1,
            1 => *self.pick(&[0, 2, 0x4b, 0x4c, 0xff, 0x100, 0x208, 0x209]),
            _ => self.below(0x110),
        }
        .min(max_len);
        if len == 1 && self.chance(3, 4) {
            vec![*self.pick(&[0x00, 0x01, 0x07, 0x10, 0x11, 0x80, 0x81])]
        } else {
            self.bytes(len)
        }
    }

    /// One of the ways a script can push `item`, chosen uniformly, and so minimal or not.
    pub(crate) fn push_encoding(&mut self, item: &[u8]) -> Vec<u8> {
        let encodings = push_encodings(item);
        self.pick(&encodings).clone()
    }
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
