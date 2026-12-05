// SLH-DSA (SPHINCS+, NIST FIPS-205) signature verification: RISC Zero guest.
// Hash-based, stateless PQ signature. Param set SHA2-128s (pk=32B, sig=7856B):
// smallest signature => fewest hashes to verify => cheapest to prove (and SHA-256
// is what RISC Zero accelerates). A verifying receipt == "this signature is valid".

#![no_main]
risc0_zkvm::guest::entry!(main);

use risc0_zkvm::guest::env;
use slh_dsa::{Sha2_128s, VerifyingKey, Signature};
use slh_dsa::signature::Verifier;

fn main() {
    let pk_bytes:  Vec<u8> = env::read();
    let msg:       Vec<u8> = env::read();
    let sig_bytes: Vec<u8> = env::read();

    let vk = VerifyingKey::<Sha2_128s>::try_from(pk_bytes.as_slice())
        .expect("invalid SLH-DSA public key");
    let sig = Signature::<Sha2_128s>::try_from(sig_bytes.as_slice())
        .expect("invalid SLH-DSA signature");

    // The post-quantum verification, executed in-zkVM. Proof exists iff this passes.
    vk.verify(&msg, &sig).expect("SLH-DSA (FIPS-205) verification FAILED");

    env::commit(&(pk_bytes, msg, true));
}
