#![no_main]

use libfuzzer_sys::fuzz_target;

use zcash_script::{
    interpreter::{self, CallbackTransactionSignatureChecker},
    script,
    signature::HashType,
    testing,
};

fn missing_sighash(_script_code: &script::Code, _hash_type: &HashType) -> Option<[u8; 32]> {
    None
}

// Evaluates arbitrary scripts under arbitrary flags. A panic is a failure.
fuzz_target!(|tup: (u32, bool, &[u8], &[u8], u32)| {
    // `fuzz_target!` doesn’t support pattern matching in the parameter list.
    let (lock_time, is_final, pub_key, sig, flag_bits) = tup;
    let flags = testing::repair_flags(interpreter::Flags::from_bits_truncate(flag_bits));
    let script = script::Raw::from_raw_parts(sig.to_vec(), pub_key.to_vec());
    let _ = script.eval(
        flags,
        &CallbackTransactionSignatureChecker {
            sighash: &missing_sighash,
            lock_time: lock_time.into(),
            is_final,
        },
    );
});
