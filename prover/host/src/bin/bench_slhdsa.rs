// SLH-DSA (SPHINCS+, NIST FIPS-205, param set SHA2-128s): RISC Zero proving
// benchmark. Hash-based, stateless PQ signature; SHA2-128s is the smallest
// signature and cheapest to verify, and SHA-256 is what RISC Zero accelerates,
// so this proves comparatively fast. Reports composite + succinct proving time.
//
//   cargo run --release --bin bench_slhdsa                  (CPU / Metal on Apple Silicon)
//   cargo run --release --features cuda --bin bench_slhdsa  (NVIDIA CUDA)
//   RISC0_DEV_MODE=1 cargo run --release --bin bench_slhdsa (instant logic check; NOT a real proof)

use methods::{SLHDSA_GUEST_ELF, SLHDSA_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use slh_dsa::{Sha2_128s, SigningKey};
use slh_dsa::signature::{Signer, Keypair};
use getrandom::{SysRng, rand_core::UnwrapErr};
use std::time::Instant;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // 1. Native SLH-DSA (SHA2-128s) keypair + signature (off-chain).
    let mut rng = UnwrapErr(SysRng);
    let sk = SigningKey::<Sha2_128s>::new(&mut rng);
    let msg = b"NIST PQ + ZK proving benchmark".to_vec();
    let sig = sk.sign(&msg);
    let pk: Vec<u8> = sk.verifying_key().to_bytes().to_vec();
    let sg: Vec<u8> = sig.to_bytes().to_vec();
    println!("SLH-DSA-128s (FIPS-205): pk = {} bytes, sig = {} bytes", pk.len(), sg.len());

    // 2. zkVM inputs, in the order the guest reads them (pk, msg, sig).
    let env = ExecutorEnv::builder()
        .write(&pk).unwrap()
        .write(&msg).unwrap()
        .write(&sg).unwrap()
        .build().unwrap();

    // 3. Composite STARK (SHA-256 hardware-accelerated).
    println!("Proving SLH-DSA verification in zkVM (composite STARK, SHA-256 accelerated)...");
    let t = Instant::now();
    let receipt = default_prover().prove(env, SLHDSA_GUEST_ELF).unwrap().receipt;
    let composite_s = t.elapsed().as_secs_f64();
    receipt.verify(SLHDSA_GUEST_ID).unwrap();
    println!("  composite STARK:   {composite_s:.2}s");

    // 4. Succinct compression (the on-chain-anchorable form).
    println!("Compressing to a succinct STARK...");
    let t = Instant::now();
    let succinct = default_prover().compress(&ProverOpts::succinct(), &receipt).unwrap();
    let succinct_s = t.elapsed().as_secs_f64();
    succinct.verify(SLHDSA_GUEST_ID).unwrap();
    println!("  succinct compress: {succinct_s:.2}s");

    // Real mode only: leave the eight KIP-16 tag-0x21 fields for on-chain anchoring.
    if succinct.inner.succinct().is_ok() {
        host::export_tag021_fields("proof-export/slhdsa", &succinct, SLHDSA_GUEST_ID).unwrap();
        println!("  tag-0x21 fields -> proof-export/slhdsa/  (next: anchor_tn10)");
    }

    println!("\n=== SLH-DSA-128s (FIPS-205) ===");
    println!("  composite STARK  : {composite_s:.2}s");
    println!("  succinct compress: {succinct_s:.2}s");
    println!("  total proving    : {:.2}s", composite_s + succinct_s);
}
