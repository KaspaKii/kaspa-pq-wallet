// FN-DSA / Falcon-512 (NIST FIPS-206, DRAFT): RISC Zero proving benchmark.
// Lattice (NTRU) PQ signature. Keygen + sign happen off-chain (signing uses
// floating-point Gaussian sampling); VERIFICATION runs in the zkVM (integer NTT
// + norm check, no floating point). Reports composite + succinct proving time.
//
//   cargo run --release --bin bench_falcon                  (CPU / Metal on Apple Silicon)
//   cargo run --release --features cuda --bin bench_falcon  (NVIDIA CUDA)
//   RISC0_DEV_MODE=1 cargo run --release --bin bench_falcon (instant logic check; NOT a real proof)

use methods::{FALCON_GUEST_ELF, FALCON_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use fn_dsa::{
    sign_key_size, vrfy_key_size, signature_size, FN_DSA_LOGN_512,
    KeyPairGenerator, KeyPairGeneratorStandard,
    SigningKey, SigningKeyStandard,
    DOMAIN_NONE, HASH_ID_RAW,
};
use rc6::OsRng; // rand_core 0.6 OsRng, matches fn-dsa's RngCore/CryptoRng traits
use std::time::Instant;

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // 1. Falcon-512 keypair + signature (off-chain).
    let mut rng = OsRng;
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sign_key = [0u8; sign_key_size(FN_DSA_LOGN_512)];
    let mut vrfy_key = [0u8; vrfy_key_size(FN_DSA_LOGN_512)];
    kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut sign_key, &mut vrfy_key);
    let mut sk = SigningKeyStandard::decode(&sign_key).expect("decode signing key");
    let msg = b"NIST PQ + ZK proving benchmark".to_vec();
    let mut sig = vec![0u8; signature_size(sk.get_logn())];
    sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &msg, &mut sig);
    let pk: Vec<u8> = vrfy_key.to_vec();
    println!("FN-DSA Falcon-512 (FIPS-206 draft): pk = {} bytes, sig = {} bytes", pk.len(), sig.len());

    // 2. zkVM inputs, in the order the guest reads them (pk, msg, sig).
    let env = ExecutorEnv::builder()
        .write(&pk).unwrap()
        .write(&msg).unwrap()
        .write(&sig).unwrap()
        .build().unwrap();

    // 3. Composite STARK (NTT-heavy).
    println!("Proving FN-DSA / Falcon verification in zkVM (composite STARK, NTT-heavy)...");
    let t = Instant::now();
    let receipt = default_prover().prove(env, FALCON_GUEST_ELF).unwrap().receipt;
    let composite_s = t.elapsed().as_secs_f64();
    receipt.verify(FALCON_GUEST_ID).unwrap();
    println!("  composite STARK:   {composite_s:.2}s");

    // 4. Succinct compression (the on-chain-anchorable form).
    println!("Compressing to a succinct STARK...");
    let t = Instant::now();
    let succinct = default_prover().compress(&ProverOpts::succinct(), &receipt).unwrap();
    let succinct_s = t.elapsed().as_secs_f64();
    succinct.verify(FALCON_GUEST_ID).unwrap();
    println!("  succinct compress: {succinct_s:.2}s");

    // Real mode only: leave the eight KIP-16 tag-0x21 fields for on-chain anchoring.
    if succinct.inner.succinct().is_ok() {
        host::export_tag021_fields("proof-export/falcon", &succinct, FALCON_GUEST_ID).unwrap();
        println!("  tag-0x21 fields -> proof-export/falcon/  (next: anchor_tn10)");
    }

    println!("\n=== FN-DSA / Falcon-512 (FIPS-206 draft) ===");
    println!("  composite STARK  : {composite_s:.2}s");
    println!("  succinct compress: {succinct_s:.2}s");
    println!("  total proving    : {:.2}s", composite_s + succinct_s);
}
