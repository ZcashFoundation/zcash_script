//! Managing sequences of opcodes.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use thiserror::Error;

use crate::{
    interpreter,
    op::{self},
    opcode::{self, push_value::LargeValue::*, Operation::*, PossiblyBad, PushValue},
    signature, Opcode,
};

pub(crate) mod iter;

/// Errors that can occur during script verification.
#[allow(missing_docs)]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum Error {
    // Max sizes
    #[error(
        "Script size{} exceeded maxmimum ({} bytes)",
        .0.map_or("", |size| " ({size} bytes)"),
        Code::MAX_SIZE
    )]
    ScriptSize(Option<usize>),

    #[error("during parsing: {0}")]
    Opcode(opcode::Error),

    #[error("non-push opcode encountered in script sig when push-only required")]
    SigPushOnly,

    /// __TODO__: Remove the [`Option`] around [`opcode::PossiblyBad`] when C++ support is removed.
    #[error("during interpretation: {1}")]
    Interpreter(Option<opcode::PossiblyBad>, interpreter::Error),

    /// A error external to the script validation code. This can come from the stepper.
    ///
    /// __TODO__: Replace the `str` with a type parameter, which will be `Void` in validation code,
    /// but can be different in the steppers.
    #[error("external error: {0}")]
    ExternalError(&'static str),

    #[error("{} closed before the end of the script", match .0 { 1 => "1 conditional opcode wasn’t", n => "{n} conditional opcodes weren’t"})]
    UnclosedConditional(usize),

    #[error("the script is P2SH, but there was no redeem script left on the stack")]
    MissingRedeemScript,

    #[error("clean stack requirement not met")]
    CleanStack,
}

impl Error {
    /// This case is only generated in comparisons. It merges the `interpreter::Error::OpCount` case
    /// with the `opcode::Error::DisabledOpcode` case. This is because there is an edge case when
    /// there is a disabled opcode as the `MAX_OP_COUNT + 1` operation (not opcode) in a script. In
    /// this case, the C++ implementation checks the op_count first, while the Rust implementation
    /// fails on disabled opcodes as soon as they’re read (since the script is guaranteed to fail if
    /// they occur, even in an inactive branch). To allow comparison tests to pass (especially
    /// property & fuzz tests), we need these two failure cases to be seen as identical.
    pub const AMBIGUOUS_COUNT_DISABLED: Self =
        Self::ExternalError("ambiguous OpCount or DisabledOpcode error");

    /// This case is only generated in comparisons. It merges `Self::ScriptNumError` and
    /// `Self::SigHighS`, which can only come from the Rust implementation, with
    /// `ScriptError_t_SCRIPT_ERR_UNKNOWN_ERROR`, which can only come from the C++ implementation,
    /// but in at least all of the cases that either of the Rust error cases would happen.
    pub const AMBIGUOUS_UNKNOWN_NUM_HIGHS: Self =
        Self::ExternalError("ambiguous Unknown, or ScriptNum, or HighS error");

    /// Convert errors that don’t exist in the C++ code into the cases that do.
    pub fn normalize(&self) -> Self {
        match self {
            Self::ScriptSize(Some(_)) => Self::ScriptSize(None),
            Self::Opcode(oerr) => match oerr {
                opcode::Error::Read { .. } => {
                    Self::Interpreter(None, interpreter::Error::BadOpcode)
                }
                opcode::Error::Disabled(_) => Self::AMBIGUOUS_COUNT_DISABLED,
                opcode::Error::PushSize(Some(_)) => Self::from(opcode::Error::PushSize(None)),
                _ => self.clone(),
            },
            Self::Interpreter(
                Some(opcode::PossiblyBad::Good(op::IF | op::NOTIF)),
                interpreter::Error::InvalidStackOperation(_),
            ) => Self::Interpreter(None, interpreter::Error::UnbalancedConditional),
            Self::Interpreter(
                Some(opcode::PossiblyBad::Good(op::FROMALTSTACK)),
                interpreter::Error::InvalidStackOperation(_),
            ) => Self::Interpreter(
                Some(opcode::PossiblyBad::Good(op::FROMALTSTACK)),
                interpreter::Error::InvalidStackOperation(None),
            ),
            Self::Interpreter(_, ierr) => match ierr {
                interpreter::Error::OpCount => Self::AMBIGUOUS_COUNT_DISABLED,
                interpreter::Error::SignatureEncoding(signature::Error::SigHighS) => {
                    Self::AMBIGUOUS_UNKNOWN_NUM_HIGHS
                }
                interpreter::Error::Num(_) => Self::AMBIGUOUS_UNKNOWN_NUM_HIGHS,
                interpreter::Error::Verify => self.clone(),
                _ => Self::Interpreter(None, ierr.normalize()),
            },
            Self::UnclosedConditional(_) => {
                Self::Interpreter(None, interpreter::Error::UnbalancedConditional)
            }
            Self::MissingRedeemScript => {
                Self::Interpreter(None, interpreter::Error::InvalidStackOperation(None))
            }
            _ => self.clone(),
        }
    }
}

impl From<opcode::Error> for Error {
    fn from(value: opcode::Error) -> Self {
        Error::Opcode(value)
    }
}

type AnnOpcode = Result<Opcode, Vec<Error>>;

/// Evaluation functions for script components.
pub trait Evaluable {
    /// Get the byte length of this script sig.
    fn byte_len(&self) -> usize;

    /// Convert a sequence of `Opcode`s to the bytes that would be included in a transaction.
    fn to_bytes(&self) -> Vec<u8>;

    /// Evaluate this script component.
    fn eval(
        &self,
        flags: interpreter::Flags,
        checker: &dyn interpreter::SignatureChecker,
        stack: interpreter::Stack<Vec<u8>>,
    ) -> Result<interpreter::Stack<Vec<u8>>, Error>;

    /// Returns true iff this script is P2SH.
    fn is_pay_to_script_hash(&self) -> bool;

    /// Called by `IsStandardTx` and P2SH/BIP62 VerifyScript (which makes it consensus-critical).
    fn is_push_only(&self) -> bool;
}

/// Type that has a "asm" representation.
pub trait Asm {
    /// Return the "asm" representation of this type.
    ///
    /// The `attempt_sighash_decode` flag indicates whether to attempt to parse
    /// [`signature::Decoded`] objects from data within the script that matches the format
    /// of a signature. Only set this to `true` for scripts you believe could contain
    /// signatures (e.g. [`Sig`]). This flag does nothing if the `signature-validation`
    /// feature flag is disabled.
    fn to_asm(&self, attempt_sighash_decode: bool) -> String;
}

/// A script component is used as either the script sig or script pubkey in a script. Depending on
/// `T` (which generally needs an `opcode::Evaluable` instance), it has different properties:
///
/// - `PossiblyBad` – used for scripts that need to go through consensus-compatible verification
///   (that is, read from the chain)
/// - `Opcode` – used for script pubkey and non-push-only script sigs that are authored to be placed
///   on the chain
/// - `PushValue` – used for push-only script sigs that are authored to be placed on the chain
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component<T>(pub Vec<T>);

/// A script sig has only `PushValue` elements.
pub type Sig = Component<PushValue>;

/// A script pubkey has any `Opcode`.
pub type PubKey = Component<Opcode>;

/// A redeem script has any `Opcode`.
pub type Redeem = Component<Opcode>;

/// A script component (sig or pubkey) that came from the chain.
///
/// This is used to preserve particular bits that authored scripts don’t allow.
///
/// **NB**: `Code(script_bytes).to_component().map_err(Error::Opcode).and_then(Component::eval))`
///         has the same _semantics_ as `Code(script_bytes).eval(_)`, but it won’t have the same
///         error message because `to_component` will return a parse error anywhere in the script
///         before `Component::eval` is called, while `Code::eval` interleaves the parsing and
///         evaluation, like the C++ implementation.
///
/// Unlike `Raw`, this allows the chain data to be combined with authored data in, for example,
/// `Script<opcode::PushValue, opcode::PossiblyBad>`, which can then be evaluated holistically.
pub type FromChain = Component<opcode::PossiblyBad>;

impl<T: Clone> Component<T> {
    /// Convert a `Component` to a less restricted opcode type, infallibly.
    pub fn weaken<U: From<T>>(&self) -> Component<U> {
        Component(self.0.iter().cloned().map(|op| U::from(op)).collect())
    }
}

impl<T: opcode::Evaluable> Component<T> {
    /// This parses an entire script.
    ///
    /// **NB**: If `T` is not `opcode::PossiblyBad`, this is stricter than the incremental parsing
    ///         that is done during `verify_script`, because it fails on unknown opcodes no matter
    ///         where they occur (when normally they only fail if they would be evaluated).
    pub fn parse(raw_script: &Code) -> Result<Self, Error> {
        raw_script
            .parse()
            .map(|mpb| mpb.map_err(Error::Opcode).and_then(T::restrict))
            .collect::<Result<_, _>>()
            .map(Component)
    }
}

impl<T: Into<opcode::PossiblyBad> + Clone> Component<T> {
    /// Convert a `Component` to a more restricted opcode type, erroring if it’s not
    /// possible.
    pub fn refine<U: opcode::Evaluable>(&self) -> Result<Component<U>, Error> {
        self.0
            .iter()
            .cloned()
            .map(|op| U::restrict(op.into()))
            .collect::<Result<_, _>>()
            .map(Component)
    }
}

impl<T: Into<opcode::PossiblyBad> + opcode::Evaluable + Clone> Evaluable for Component<T> {
    fn byte_len(&self) -> usize {
        self.0.iter().map(T::byte_len).sum()
    }

    /// Convert a sequence of `Opcode`s to the bytes that would be included in a transaction.
    fn to_bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|elem| elem.to_bytes()).collect()
    }

    fn eval(
        &self,
        flags: interpreter::Flags,
        checker: &dyn interpreter::SignatureChecker,
        stack: interpreter::Stack<Vec<u8>>,
    ) -> Result<interpreter::Stack<Vec<u8>>, Error> {
        // There's a limit on how large scripts can be.
        match self.byte_len() {
            ..=Code::MAX_SIZE => iter::eval(
                self.0.iter().cloned().map(Ok),
                flags,
                &Code(self.to_bytes()),
                stack,
                checker,
                None,
            ),
            n => Err(Error::ScriptSize(Some(n))),
        }
    }

    /// Returns true iff this script is P2SH.
    fn is_pay_to_script_hash(&self) -> bool {
        match &self
            .0
            .iter()
            .map(|op| op.clone().into())
            .collect::<Vec<_>>()[..]
        {
            [opcode::PossiblyBad::Good(Opcode::Operation(OP_HASH160)), opcode::PossiblyBad::Good(Opcode::PushValue(PushValue::LargeValue(
                PushdataBytelength(v),
            ))), opcode::PossiblyBad::Good(Opcode::Operation(OP_EQUAL))] => v.len() == 0x14,
            _ => false,
        }
    }

    /// Called by `IsStandardTx` and P2SH/BIP62 VerifyScript (which makes it consensus-critical).
    fn is_push_only(&self) -> bool {
        self.0.iter().all(|op| {
            matches!(
                op.extract_push_value(),
                Ok(_)
                    | Err(
                        // NB: The C++ impl only checks the push size during interpretation, so
                        // we need to pass this check for too-big `PushValue`s.
                        Error::Opcode(opcode::Error::PushSize(_))
                            | Error::Interpreter(
                                Some(opcode::PossiblyBad::Bad(opcode::Bad::OP_RESERVED)),
                                interpreter::Error::BadOpcode
                            )
                    )
            )
        })
    }
}

impl<T: Asm> Asm for Component<T> {
    fn to_asm(&self, attempt_sighash_decode: bool) -> String {
        self.0
            .iter()
            .map(|op| op.to_asm(attempt_sighash_decode))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// An iterator that provides `Opcode`s from a byte stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Parser<'a>(&'a [u8]);

impl Iterator for Parser<'_> {
    type Item = Result<opcode::PossiblyBad, opcode::Error>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            None
        } else {
            let (res, rem) = opcode::PossiblyBad::parse(self.0);
            self.0 = rem;
            Some(res)
        }
    }
}

/// When an entire [`crate::Script`] is validated, this is used to tag errors with which component
/// they came from.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComponentType {
    /// The script sig.
    Sig,
    /// The script pubkey.
    PubKey,
    /// The redeem script from a P2SH script.
    Redeem,
}

/// Serialized script, used inside transaction inputs and outputs
#[derive(Clone, Debug)]
pub struct Code(pub Vec<u8>);

impl Code {
    /// Maximum script length in bytes
    pub(crate) const MAX_SIZE: usize = 10_000;

    /// Produce an [`Opcode`] iterator from [`Code`].
    pub fn parse(&self) -> Parser<'_> {
        Parser(&self.0)
    }

    /// Returns a script annotated with errors that could occur during evaluation.
    pub fn annotate(&self, flags: &interpreter::Flags) -> Vec<AnnOpcode> {
        self.parse()
            .map(|mpb| {
                mpb.map_err(|e| vec![Error::Opcode(e)]).and_then(|pb| {
                    pb.analyze(flags)
                        .map_err(|ierrs| {
                            ierrs
                                .into_iter()
                                .map(|ie| Error::Interpreter(Some(pb.clone()), ie))
                                .collect()
                        })
                        .cloned()
                })
            })
            .collect::<Vec<_>>()
    }

    /// Convert this into a `Component`, which can then be combined in authored scripts in `Script`.
    pub fn to_component(&self) -> Result<Component<opcode::PossiblyBad>, opcode::Error> {
        self.parse().collect::<Result<_, _>>().map(Component)
    }

    /// Convert a sequence of `Opcode`s to the bytes that would be included in a transaction.
    pub fn serialize(script: &[Opcode]) -> Vec<u8> {
        script.iter().flat_map(Vec::from).collect()
    }

    /// Pre-version-0.6, Bitcoin always counted CHECKMULTISIGs
    /// as 20 sigops. With pay-to-script-hash, that changed:
    /// CHECKMULTISIGs serialized in script_sigs are
    /// counted more accurately, assuming they are of the form
    ///  ... OP_N CHECKMULTISIG ...
    pub fn sig_op_count(&self, accurate: bool) -> u32 {
        iter::sig_op_count(self.parse(), accurate)
    }

    /// Returns whether the script is guaranteed to fail at execution,
    /// regardless of the initial stack.
    ///
    /// The only purpose of this function is to reproduce the behavior of the
    /// zcashd function `IsUnspendable()`, which is used for "asm" encoding
    /// and dust transaction filtering.
    /// <https://github.com/zcash/zcash/blob/2352fbc1ed650ac4369006bea11f7f20ee046b84/src/script/script.h#L617-L620>
    pub fn is_unspendable(&self) -> bool {
        self.parse().next() == Some(Ok(opcode::PossiblyBad::Good(op::RETURN)))
            || self.0.len() > Self::MAX_SIZE
    }
}

impl Evaluable for Code {
    /// Get the byte length of this script sig.
    fn byte_len(&self) -> usize {
        self.0.len()
    }

    /// Convert a sequence of `Opcode`s to the bytes that would be included in a transaction.
    fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn eval(
        &self,
        flags: interpreter::Flags,
        checker: &dyn interpreter::SignatureChecker,
        stack: interpreter::Stack<Vec<u8>>,
    ) -> Result<interpreter::Stack<Vec<u8>>, Error> {
        match self.byte_len() {
            ..=Code::MAX_SIZE => iter::eval(
                self.parse().map(|res| res.map_err(Error::Opcode)),
                flags,
                self,
                stack,
                checker,
                None,
            ),
            n => Err(Error::ScriptSize(Some(n))),
        }
    }

    /// Returns true iff this script is P2SH.
    fn is_pay_to_script_hash(&self) -> bool {
        self.parse()
            .collect::<Result<Vec<_>, _>>()
            .is_ok_and(|ops| Component(ops).is_pay_to_script_hash())
    }

    /// Called by `IsStandardTx` and P2SH/BIP62 VerifyScript (which makes it consensus-critical).
    fn is_push_only(&self) -> bool {
        self.parse().all(|op| {
            matches!(
                op,
                // NB: The C++ impl only checks the push size during interpretation, so we need to
                //     pass this check for too-big `PushValue`s.
                Err(opcode::Error::PushSize(_))
                    | Ok(opcode::PossiblyBad::Good(Opcode::PushValue(_))
                        | opcode::PossiblyBad::Bad(opcode::Bad::OP_RESERVED))
            )
        })
    }
}

impl Asm for Code {
    fn to_asm(&self, attempt_sighash_decode: bool) -> String {
        let mut v = Vec::new();
        let is_unspendable = self.is_unspendable();
        for r in self.parse() {
            match r {
                Ok(PossiblyBad::Good(op)) => {
                    v.push(op.to_asm(attempt_sighash_decode && !is_unspendable))
                }
                Ok(PossiblyBad::Bad(_)) | Err(_) => {
                    v.push("[error]".to_string());
                    break;
                }
            }
        }
        v.join(" ")
    }
}

impl core::fmt::Display for Code {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.to_asm(false))
    }
}

/// A script represented by two byte sequences – one is the sig, the other is the pubkey.
pub struct Raw {
    /// The script signature from the spending transaction.
    pub sig: Code,
    /// The script pubkey from the funding transaction.
    pub pub_key: Code,
}

impl Raw {
    /// Create a [`Raw`] script from the slices extracted from transactions.
    pub fn from_raw_parts(sig: Vec<u8>, pub_key: Vec<u8>) -> Self {
        Raw {
            sig: Code(sig),
            pub_key: Code(pub_key),
        }
    }

    /// Apply a function to both components of a script, returning the tuple of results.
    pub(crate) fn map<T>(&self, f: impl Fn(&Code) -> T) -> (T, T) {
        (f(&self.sig), f(&self.pub_key))
    }

    /// Returns a script annotated with errors that could occur during evaluation.
    pub fn annotate(&self, flags: &interpreter::Flags) -> (Vec<AnnOpcode>, Vec<AnnOpcode>) {
        self.map(|c| c.annotate(flags))
    }

    /// Validate a [`Raw`] script.
    pub fn eval(
        &self,
        flags: interpreter::Flags,
        checker: &dyn interpreter::SignatureChecker,
    ) -> Result<bool, (ComponentType, Error)> {
        iter::eval_script(&self.sig, &self.pub_key, flags, checker)
    }
}

impl Asm for Raw {
    fn to_asm(&self, attempt_sighash_decode: bool) -> String {
        self.sig.to_asm(attempt_sighash_decode) + " " + &self.pub_key.to_asm(false)
    }
}

impl core::fmt::Display for Raw {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.to_asm(true))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::{collection::vec as vec_of, prelude::*};

    use super::{Code, Component, Evaluable as _};
    use crate::{
        opcode::{PossiblyBad, PushValue},
        test_gen::arb_item,
        Opcode,
    };

    /// The longest script the tests draw, in opcodes.
    const MAX_OPCODES: usize = 8;

    /// An encoding of one opcode whose leading byte is drawn from `leading_bytes`. A push opcode
    /// that gives a length carries an item of a drawn length, so its encoding is minimal or not
    /// by chance; a length of up to 520 bytes keeps the push valid. A disabled opcode is drawn
    /// too, and does not parse.
    fn arb_opcode_encoding(leading_bytes: BoxedStrategy<u8>) -> impl Strategy<Value = Vec<u8>> {
        leading_bytes.prop_flat_map(|byte| {
            let item = match byte {
                0x01..=0x4b => vec_of(any::<u8>(), usize::from(byte)).boxed(),
                0x4c => arb_item(0xff),
                0x4d | 0x4e => arb_item(0x208),
                _ => Just(Vec::new()).boxed(),
            };
            item.prop_map(move |item| {
                let len = u32::try_from(item.len())
                    .expect("at most 520 bytes")
                    .to_le_bytes();
                let prefix: &[u8] = match byte {
                    0x4c => &len[..1],
                    0x4d => &len[..2],
                    0x4e => &len[..],
                    _ => &[],
                };
                [&[byte][..], prefix, &item].concat()
            })
        })
    }

    /// The encoding of an opcode that parses, and the opcode it parses to.
    fn arb_parsed_opcode(
        leading_bytes: BoxedStrategy<u8>,
    ) -> impl Strategy<Value = (Vec<u8>, PossiblyBad)> {
        arb_opcode_encoding(leading_bytes).prop_filter_map(
            "disabled opcodes do not parse",
            |bytes| match PossiblyBad::parse(&bytes) {
                (Ok(op), []) => Some((bytes.clone(), op)),
                _ => None,
            },
        )
    }

    /// Any opcode that parses, bad opcodes included.
    fn arb_opcode() -> impl Strategy<Value = PossiblyBad> {
        arb_parsed_opcode(any::<u8>().boxed()).prop_map(|(_, op)| op)
    }

    /// An opcode that is not bad.
    fn arb_good_opcode() -> impl Strategy<Value = Opcode> {
        arb_opcode().prop_filter_map("bad opcode", |op| match op {
            PossiblyBad::Good(op) => Some(op),
            PossiblyBad::Bad(_) => None,
        })
    }

    /// A push: `OP_0`, a push that gives a length, `OP_1NEGATE`, or `OP_1` to `OP_16`.
    fn arb_push_value() -> impl Strategy<Value = PushValue> {
        arb_parsed_opcode(prop_oneof![0x00..=0x4fu8, 0x51..=0x60u8].boxed()).prop_filter_map(
            "only pushes are drawn",
            |(_, op)| match op {
                PossiblyBad::Good(Opcode::PushValue(push)) => Some(push),
                _ => None,
            },
        )
    }

    fn arb_pushes() -> impl Strategy<Value = Component<PushValue>> {
        vec_of(arb_push_value(), 0..=MAX_OPCODES).prop_map(Component)
    }

    fn arb_opcodes() -> impl Strategy<Value = Component<Opcode>> {
        vec_of(arb_good_opcode(), 0..=MAX_OPCODES).prop_map(Component)
    }

    fn arb_chain_script() -> impl Strategy<Value = Component<PossiblyBad>> {
        vec_of(arb_opcode(), 0..=MAX_OPCODES).prop_map(Component)
    }

    /// A chain script that is, in equal shares, any script, one of `Opcode`s only, and one of
    /// pushes only, so that each refinement both succeeds and fails often.
    fn arb_mixed_script() -> impl Strategy<Value = Component<PossiblyBad>> {
        prop_oneof![
            arb_chain_script(),
            arb_opcodes().prop_map(|script| script.weaken()),
            arb_pushes().prop_map(|script| script.weaken()),
        ]
    }

    proptest! {
        /// `weaken` is a section of `refine`: weakening a script to a looser opcode type and
        /// refining it back gives the original, for every step and composite of steps along
        /// `PushValue` -> `Opcode` -> `PossiblyBad`.
        #[test]
        fn refine_after_weaken_is_the_identity(
            exp_pushes in arb_pushes(),
            exp_opcodes in arb_opcodes(),
            exp_script in arb_chain_script(),
        ) {
            prop_assert_eq!(
                exp_pushes.weaken::<Opcode>().refine::<PushValue>(),
                Ok(exp_pushes.clone())
            );
            prop_assert_eq!(
                exp_pushes.weaken::<PossiblyBad>().refine::<PushValue>(),
                Ok(exp_pushes.clone())
            );
            prop_assert_eq!(
                exp_pushes
                    .weaken::<Opcode>()
                    .weaken::<PossiblyBad>()
                    .refine::<PushValue>(),
                Ok(exp_pushes.clone())
            );
            prop_assert_eq!(
                exp_opcodes.weaken::<PossiblyBad>().refine::<Opcode>(),
                Ok(exp_opcodes.clone())
            );
            prop_assert_eq!(exp_script.refine::<PossiblyBad>(), Ok(exp_script.clone()));
        }

        /// The converse: `refine` succeeds exactly when every opcode is of the stricter type,
        /// and then weakening its result gives back its input. With the law above, the stricter
        /// type is exactly the image of `weaken`.
        #[test]
        fn weaken_after_refine_is_the_identity(exp_script in arb_mixed_script()) {
            let all_good = exp_script.0.iter().all(|op| matches!(op, PossiblyBad::Good(_)));
            let all_pushes = exp_script
                .0
                .iter()
                .all(|op| matches!(op, PossiblyBad::Good(Opcode::PushValue(_))));

            match exp_script.refine::<Opcode>() {
                Ok(opcodes) => {
                    prop_assert!(all_good);
                    prop_assert_eq!(&opcodes.weaken::<PossiblyBad>(), &exp_script);
                    match opcodes.refine::<PushValue>() {
                        Ok(pushes) => {
                            prop_assert!(all_pushes);
                            prop_assert_eq!(pushes.weaken::<Opcode>(), opcodes);
                        }
                        Err(_) => prop_assert!(!all_pushes),
                    }
                }
                Err(_) => prop_assert!(!all_good),
            }
            match exp_script.refine::<PushValue>() {
                Ok(pushes) => {
                    prop_assert!(all_pushes);
                    prop_assert_eq!(&pushes.weaken::<PossiblyBad>(), &exp_script);
                }
                Err(_) => prop_assert!(!all_pushes),
            }
        }

        /// A script read from the chain serializes back to the bytes it was parsed from,
        /// non-minimal pushes and bad opcodes included, as `Component<PossiblyBad>` and as each
        /// stricter type that accepts it. `push_value::tests::every_push_encoding_round_trips`
        /// pins this for one push; this pins it for sequences of opcodes.
        #[test]
        fn chain_scripts_serialize_to_the_bytes_they_were_parsed_from(
            encodings in vec_of(arb_parsed_opcode(any::<u8>().boxed()), 0..=MAX_OPCODES),
        ) {
            let exp_bytes = encodings
                .iter()
                .flat_map(|(encoding, _)| encoding.iter().copied())
                .collect::<Vec<_>>();
            let code = Code(exp_bytes.clone());
            let script = Component::<PossiblyBad>::parse(&code);
            prop_assert!(script.is_ok(), "{:?}", script);
            let script = script.expect("checked above");
            prop_assert_eq!(script.to_bytes(), exp_bytes.clone());
            prop_assert_eq!(script.byte_len(), exp_bytes.len());
            if let Ok(script) = Component::<Opcode>::parse(&code) {
                prop_assert_eq!(script.to_bytes(), exp_bytes.clone());
            }
            if let Ok(script) = Component::<PushValue>::parse(&code) {
                prop_assert_eq!(script.to_bytes(), exp_bytes);
            }
        }
    }

    /// The round trip above, on every script of up to two bytes that parses, so on every
    /// one-byte opcode and every short push, whatever comes after it.
    #[test]
    fn short_chain_scripts_serialize_to_the_bytes_they_were_parsed_from() {
        let check = |bytes: &[u8]| {
            if let Ok(script) = Component::<PossiblyBad>::parse(&Code(bytes.to_vec())) {
                assert_eq!(script.to_bytes(), bytes, "{script:?}");
            }
        };
        check(&[]);
        for first in 0..=u8::MAX {
            check(&[first]);
            for second in 0..=u8::MAX {
                check(&[first, second]);
            }
        }
    }
}
