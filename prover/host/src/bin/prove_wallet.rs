// Real threshold wallet-guest proof: EPHEMERAL TEST KEYS ONLY.
//
// Generates N throwaway ML-DSA-44 keypairs (never any custody key, never any
// funds, never any network), signs the vault binding preimage with K of them,
// proves the K-of-N quorum inside the wallet guest, and exports the eight
// KIP-16 tag-0x21 fields (+ e2e_context.json) for the Path A conformance test
// and the TN10 anchor. The committed journal is asserted equal to the
// host-built 161-byte preimage, so host, guest and pqvault.py agree byte-exact.
//
//   RISC0_DEV_MODE=1 cargo run --release --bin prove_wallet   (instant logic check)
//   cargo run --release --bin prove_wallet                    (real proof, Metal)

use methods::{PQ_WALLET_GUEST_ELF, PQ_WALLET_GUEST_ID};
use ml_dsa::{Generate, Keypair, MlDsa44, Signer, SigningKey};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use sha2::{Digest, Sha256};
use std::time::Instant;

const SCHEME_MLDSA44: u8 = 0x01;

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

fn scriptnum(mut v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![];
    }
    let mut out = Vec::new();
    while v > 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(0);
    }
    out
}

fn spk_bytes(ver: u16, script: &[u8]) -> Vec<u8> {
    let mut o = ver.to_be_bytes().to_vec();
    o.extend_from_slice(script);
    o
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // ---- policy: K-of-N ephemeral test keys, sorted by pk hash ----
    let k: u8 = 2;
    let n: u8 = 3;
    let mut keys: Vec<(SigningKey<MlDsa44>, Vec<u8>, [u8; 32])> = (0..n)
        .map(|_| {
            let sk = SigningKey::<MlDsa44>::generate();
            let pk = sk.verifying_key().encode().to_vec();
            let h = sha256(&pk);
            (sk, pk, h)
        })
        .collect();
    keys.sort_by(|a, b| a.2.cmp(&b.2));
    for w in keys.windows(2) {
        assert!(w[0].2 < w[1].2, "pk hash collision (astronomically unlikely)");
    }
    let pk_hashes: Vec<[u8; 32]> = keys.iter().map(|x| x.2).collect();

    let mut policy_buf = vec![0x02u8, k, n];
    for h in &pk_hashes {
        policy_buf.extend_from_slice(h);
    }
    let policy_hash = sha256(&policy_buf);

    // ---- spend context bound into the journal ----
    let mut txid = [0u8; 32];
    for i in 0..32 {
        txid[i] = i as u8;
    }
    let outpoint_index: u64 = 17;
    let input_amount: u64 = 12_345_678_901;
    let (out0_ver, out0_script, out0_amt): (u16, Vec<u8>, u64) = (1, vec![0xaa; 35], 5_000_000_000);
    let (out1_ver, out1_script, out1_amt): (u16, Vec<u8>, u64) = (0, vec![0xbb; 35], 7_345_678_701);

    let out0_spk = spk_bytes(out0_ver, &out0_script);
    let out1_spk = spk_bytes(out1_ver, &out1_script);
    let outpoint_index_sn = scriptnum(outpoint_index);
    let input_amount_sn = scriptnum(input_amount);
    let amt0_sn = scriptnum(out0_amt);
    let amt1_sn = scriptnum(out1_amt);

    // ---- 161-byte binding preimage (must match guest & pqvault.py) ----
    let mut outputs_buf = Vec::new();
    outputs_buf.extend_from_slice(&sha256(&out0_spk));
    outputs_buf.extend_from_slice(&sha256(&amt0_sn));
    outputs_buf.extend_from_slice(&sha256(&out1_spk));
    outputs_buf.extend_from_slice(&sha256(&amt1_sn));
    let mut preimage = Vec::new();
    preimage.push(SCHEME_MLDSA44);
    preimage.extend_from_slice(&policy_hash);
    preimage.extend_from_slice(&txid);
    preimage.extend_from_slice(&sha256(&outpoint_index_sn));
    preimage.extend_from_slice(&sha256(&input_amount_sn));
    preimage.extend_from_slice(&sha256(&outputs_buf));
    assert_eq!(preimage.len(), 161);
    let journal_digest = sha256(&preimage);

    // ---- K signers sign the preimage ----
    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..k as usize)
        .map(|i| {
            let sig = keys[i].0.sign(&preimage).encode().to_vec();
            (i as u8, keys[i].1.clone(), sig)
        })
        .collect();

    // ---- zkVM inputs, in guest read order ----
    let env = ExecutorEnv::builder()
        .write(&k).unwrap()
        .write(&n).unwrap()
        .write(&pk_hashes).unwrap()
        .write(&signers).unwrap()
        .write(&1u8).unwrap()  // journal layout 1 = KAS 161-byte preimage
        .write(&txid.to_vec()).unwrap()
        .write(&outpoint_index_sn).unwrap()
        .write(&input_amount_sn).unwrap()
        .write(&out0_spk).unwrap()
        .write(&amt0_sn).unwrap()
        .write(&out1_spk).unwrap()
        .write(&amt1_sn).unwrap()
        .build()
        .unwrap();

    println!("Proving {k}-of-{n} ML-DSA-44 threshold (composite STARK)...");
    let t = Instant::now();
    let receipt = default_prover().prove(env, PQ_WALLET_GUEST_ELF).unwrap().receipt;
    println!("  composite: {:.1}s", t.elapsed().as_secs_f64());
    receipt.verify(PQ_WALLET_GUEST_ID).unwrap();
    assert_eq!(receipt.journal.bytes, preimage, "guest journal != host preimage");
    println!("  committed journal == host preimage");

    println!("Compressing to succinct...");
    let t = Instant::now();
    let succinct = default_prover().compress(&ProverOpts::succinct(), &receipt).unwrap();
    println!("  succinct: {:.1}s", t.elapsed().as_secs_f64());
    succinct.verify(PQ_WALLET_GUEST_ID).unwrap();

    if succinct.inner.succinct().is_ok() {
        host::export_tag021_fields("proof-export/wallet", &succinct, PQ_WALLET_GUEST_ID).unwrap();
        let ctx = format!(
            concat!(
                "{{\n  \"txid_hex\": \"{}\",\n  \"outpoint_index\": {},\n",
                "  \"input_amount\": {},\n  \"out0_ver\": {},\n  \"out0_script_hex\": \"{}\",\n",
                "  \"out0_amt\": {},\n  \"out1_ver\": {},\n  \"out1_script_hex\": \"{}\",\n",
                "  \"out1_amt\": {},\n  \"policy_hash_hex\": \"{}\",\n",
                "  \"journal_digest_hex\": \"{}\",\n  \"k\": {},\n  \"n\": {}\n}}\n"
            ),
            hex::encode(txid), outpoint_index, input_amount, out0_ver,
            hex::encode(&out0_script), out0_amt, out1_ver, hex::encode(&out1_script),
            out1_amt, hex::encode(policy_hash), hex::encode(journal_digest), k, n
        );
        std::fs::write("proof-export/wallet/e2e_context.json", ctx).unwrap();
        println!("  tag-0x21 fields + e2e_context.json -> proof-export/wallet/");
    } else {
        println!("  DEV MODE: logic check only, no succinct fields exported");
    }
    println!("policy_hash    = {}", hex::encode(policy_hash));
    println!("journal_digest = {}", hex::encode(journal_digest));
}
