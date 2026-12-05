// ML-DSA-44 (Dilithium, NIST FIPS-204): RISC Zero proving benchmark.
//
// Generates an ML-DSA-44 keypair, signs a message, and proves in-zkVM
// verification of that signature: first a composite STARK, then compressed to a
// succinct STARK (the on-chain-anchorable form). Reports wall-clock time for
// each proving stage. No network, no funds; the key is ephemeral per run.
//
//   cargo run --release --bin bench_mldsa                  (CPU / Metal on Apple Silicon)
//   cargo run --release --features cuda --bin bench_mldsa  (NVIDIA CUDA)
//   RISC0_DEV_MODE=1 cargo run --release --bin bench_mldsa (instant logic check; NOT a real proof)

use methods::{MLDSA_GUEST_ELF, MLDSA_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use ml_dsa::{MlDsa44, Generate, Keypair, Signer, SigningKey};
use std::time::Instant;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // 1. Native ML-DSA-44 keypair + signature (off-chain, ~microseconds).
    let sk = SigningKey::<MlDsa44>::generate();
    let msg = b"NIST PQ + ZK proving benchmark".to_vec();
    let sig = sk.sign(&msg);
    let pk: Vec<u8> = sk.verifying_key().encode().to_vec();
    let sg: Vec<u8> = sig.encode().to_vec();
    println!("ML-DSA-44 (FIPS-204): pk = {} bytes, sig = {} bytes", pk.len(), sg.len());

    // 2. zkVM inputs, in the order the guest reads them (pk, msg, sig).
    let env = ExecutorEnv::builder()
        .write(&pk).unwrap()
        .write(&msg).unwrap()
        .write(&sg).unwrap()
        .build().unwrap();

    // 3. Composite STARK: prove the guest verified the signature.
    println!("Proving ML-DSA-44 verification in zkVM (composite STARK)...");
    let t = Instant::now();
    let receipt = default_prover().prove(env, MLDSA_GUEST_ELF).unwrap().receipt;
    let composite_s = t.elapsed().as_secs_f64();
    receipt.verify(MLDSA_GUEST_ID).unwrap();
    println!("  composite STARK:   {composite_s:.2}s");

    // 4. Succinct compression (the on-chain-anchorable form).
    println!("Compressing to a succinct STARK...");
    let t = Instant::now();
    let succinct = default_prover().compress(&ProverOpts::succinct(), &receipt).unwrap();
    let succinct_s = t.elapsed().as_secs_f64();
    succinct.verify(MLDSA_GUEST_ID).unwrap();
    println!("  succinct compress: {succinct_s:.2}s");

    // Real mode only: leave the eight KIP-16 tag-0x21 fields for on-chain anchoring.
    if succinct.inner.succinct().is_ok() {
        host::export_tag021_fields("proof-export/mldsa", &succinct, MLDSA_GUEST_ID).unwrap();
        println!("  tag-0x21 fields -> proof-export/mldsa/  (next: anchor_tn10)");
    }

    println!("\n=== ML-DSA-44 (FIPS-204) ===");
    println!("  composite STARK  : {composite_s:.2}s");
    println!("  succinct compress: {succinct_s:.2}s");
    println!("  total proving    : {:.2}s", composite_s + succinct_s);
}
