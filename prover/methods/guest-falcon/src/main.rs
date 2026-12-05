// FN-DSA / Falcon (FIPS-206) signature verification: RISC Zero guest.
// Lattice (NTRU) PQ signature. We verify ONLY in-zkVM (signing needs floating-point
// Gaussian sampling; verification is integer NTT + a norm check, fully portable).
// A verifying receipt == "this Falcon signature is valid". Completes NIST 204/205/206.

#![no_main]
risc0_zkvm::guest::entry!(main);

use risc0_zkvm::guest::env;
use fn_dsa_vrfy::{VerifyingKey, VerifyingKeyStandard, DOMAIN_NONE, HASH_ID_RAW};

fn main() {
    let pk_bytes:  Vec<u8> = env::read();
    let msg:       Vec<u8> = env::read();
    let sig_bytes: Vec<u8> = env::read();

    let vk = VerifyingKeyStandard::decode(&pk_bytes).expect("invalid FN-DSA public key");
    assert!(
        vk.verify(&sig_bytes, &DOMAIN_NONE, &HASH_ID_RAW, &msg),
        "FN-DSA (FIPS-206 / Falcon) verification FAILED"
    );

    env::commit(&(pk_bytes, msg, true));
}
