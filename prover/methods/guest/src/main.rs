// ML-DSA-44 (Dilithium, NIST FIPS-204) signature verification: RISC Zero guest.
//
// Proves: "a valid ML-DSA-44 signature exists over message M under public key PK,"
// executed inside the zkVM. A verifying receipt == "this signature is valid."
// The journal commits PK + M + the verdict (all public).
//
// CRATE: RustCrypto `ml-dsa` 0.1.x (pure Rust FIPS-204; pure-Rust SHAKE via `shake`).
// API confirmed against ml-dsa 0.1.1: VerifyingKey has no TryFrom<&[u8]>, so we
// decode via EncodedVerifyingKey::try_from(..) -> VerifyingKey::decode(..).

#![no_main]
risc0_zkvm::guest::entry!(main);

use risc0_zkvm::guest::env;
use ml_dsa::{MlDsa44, VerifyingKey, Signature, EncodedVerifyingKey, Verifier};

fn main() {
    // Three public inputs, written by the host in this order.
    let pk_bytes:  Vec<u8> = env::read();
    let msg:       Vec<u8> = env::read();
    let sig_bytes: Vec<u8> = env::read();

    // Decode the 1312-byte public key: bytes -> fixed Array -> VerifyingKey.
    let pk_arr = EncodedVerifyingKey::<MlDsa44>::try_from(pk_bytes.as_slice())
        .expect("invalid ML-DSA-44 public key length");
    let vk = VerifyingKey::<MlDsa44>::decode(&pk_arr);

    // Decode the 2420-byte signature.
    let sig = Signature::<MlDsa44>::try_from(sig_bytes.as_slice())
        .expect("invalid ML-DSA-44 signature");

    // The post-quantum verification, executed inside the zkVM. The proof exists
    // iff this succeeds, so a verifying receipt == "this signature is valid."
    vk.verify(&msg, &sig).expect("ML-DSA-44 verification FAILED");

    // Public outputs committed to the journal.
    env::commit(&(pk_bytes, msg, true));
}
