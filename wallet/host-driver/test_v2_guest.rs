// v2 guest exerciser: tiered K-of-N authorization over the 226-byte journal.
//
// Validates, with REAL ML-DSA-44 keys and signatures:
//   1. a correctly-quorumed spend proves, and the guest's committed journal
//      equals the host-computed 226-byte preimage
//   2. TIER ENFORCEMENT: the same key set, signing a LARGER amount that falls
//      into a higher tier, is REJECTED by the guest when the quorum is too
//      small: the coordinator cannot buy a cheap tier for a big spend
//   3. batch payments (many outputs) and multi-input consolidation bind
//
//   RISC0_DEV_MODE=1 cargo run --release --bin test_v2_guest

use ml_dsa::{Generate, Keypair, MlDsa44, Signer, SigningKey};
use methods::{PQ_WALLET_GUEST_V2_ELF, PQ_WALLET_GUEST_V2_ID};
use risc0_zkvm::{default_prover, ExecutorEnv};
use sha2::{Digest, Sha256};

const JOURNAL_VERSION_V2: u8 = 0x02;
const SCHEME_MLDSA44: u8 = 0x01;
const POLICY_TYPE_TIERED: u8 = 0x03;
const UNBOUNDED: u64 = (1u64 << 63) - 1;

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

fn scriptnum(mut v: u64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    while v > 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    if out[out.len() - 1] & 0x80 != 0 {
        out.push(0);
    }
    out
}

fn policy_hash(tiers: &[(u64, u8, u64)], pk_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut buf = vec![POLICY_TYPE_TIERED, pk_hashes.len() as u8];
    buf.extend_from_slice(&scriptnum(tiers.len() as u64));
    for &(m, k, d) in tiers {
        buf.extend_from_slice(&scriptnum(m));
        buf.push(k);
        buf.extend_from_slice(&scriptnum(d));
    }
    for h in pk_hashes {
        buf.extend_from_slice(h);
    }
    sha256(&buf)
}

#[allow(clippy::too_many_arguments)]
fn preimage(
    ph: &[u8; 32],
    inputs: &[([u8; 32], u64, u64)],
    outputs: &[(Vec<u8>, u64)],
    valid_from: u64,
    valid_until: u64,
    ctx: &[u8; 32],
) -> Vec<u8> {
    let total_in: u64 = inputs.iter().map(|&(_, _, a)| a).sum();
    let mut ib = scriptnum(inputs.len() as u64);
    for &(txid, idx, amt) in inputs {
        ib.extend_from_slice(&txid);
        ib.extend_from_slice(&sha256(&scriptnum(idx)));
        ib.extend_from_slice(&sha256(&scriptnum(amt)));
    }
    let mut ob = scriptnum(outputs.len() as u64);
    for (spk, amt) in outputs {
        ob.extend_from_slice(&sha256(spk));
        ob.extend_from_slice(&sha256(&scriptnum(*amt)));
    }
    let mut p = Vec::with_capacity(226);
    p.push(JOURNAL_VERSION_V2);
    p.push(SCHEME_MLDSA44);
    p.extend_from_slice(ph);
    p.extend_from_slice(&sha256(&ib));
    p.extend_from_slice(&sha256(&scriptnum(total_in)));
    p.extend_from_slice(&sha256(&ob));
    p.extend_from_slice(&sha256(&scriptnum(valid_from)));
    p.extend_from_slice(&sha256(&scriptnum(valid_until)));
    p.extend_from_slice(ctx);
    assert_eq!(p.len(), 226);
    p
}

struct Key {
    sk: SigningKey<MlDsa44>,
    pk: Vec<u8>,
    h: [u8; 32],
}

fn gen_keys(n: usize) -> Vec<Key> {
    let mut ks: Vec<Key> = (0..n)
        .map(|_| {
            let sk = SigningKey::<MlDsa44>::generate();
            let pk: Vec<u8> = sk.verifying_key().encode().to_vec();
            let h = sha256(&pk);
            Key { sk, pk, h }
        })
        .collect();
    ks.sort_by(|a, b| a.h.cmp(&b.h));
    ks
}

/// Run the guest. Returns Ok(committed journal) or Err(guest panic message).
#[allow(clippy::too_many_arguments)]
fn run_guest(
    tiers: &[(u64, u8, u64)],
    pk_hashes: &[[u8; 32]],
    inputs: &[([u8; 32], u64, u64)],
    outputs: &[(Vec<u8>, u64)],
    valid_from: u64,
    valid_until: u64,
    ctx: [u8; 32],
    signers: &[(u8, Vec<u8>, Vec<u8>)],
) -> Result<Vec<u8>, String> {
    let env = ExecutorEnv::builder()
        .write(&tiers.to_vec()).unwrap()
        .write(&pk_hashes.to_vec()).unwrap()
        .write(&inputs.to_vec()).unwrap()
        .write(&outputs.to_vec()).unwrap()
        .write(&valid_from).unwrap()
        .write(&valid_until).unwrap()
        .write(&ctx).unwrap()
        .write(&signers.to_vec()).unwrap()
        .build()
        .unwrap();
    match default_prover().prove(env, PQ_WALLET_GUEST_V2_ELF) {
        Ok(info) => {
            info.receipt.verify(PQ_WALLET_GUEST_V2_ID).map_err(|e| e.to_string())?;
            Ok(info.receipt.journal.bytes)
        }
        Err(e) => Err(format!("{e}")),
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    // Tier ladder: <=10k KAS needs 2 sigs; <=100k needs 3; above that needs 5.
    let kas = 100_000_000u64;
    let tiers: Vec<(u64, u8, u64)> =
        vec![(10_000 * kas, 2, 360), (100_000 * kas, 3, 4320), (UNBOUNDED, 5, 17280)];
    let keys = gen_keys(5);
    let pk_hashes: Vec<[u8; 32]> = keys.iter().map(|k| k.h).collect();
    let ph = policy_hash(&tiers, &pk_hashes);

    println!("policy_hash = {}", hex::encode(ph));
    for (i,k) in keys.iter().enumerate() { println!("pk_hash[{i}] = {}", hex::encode(k.h)); }

    let mut txid = [0u8; 32];
    for (i, b) in txid.iter_mut().enumerate() {
        *b = i as u8;
    }
    let ctx = sha256(b"PROP-2026-0042|Q3 supplier batch");

    // ---------- case 1: small spend (tier 0, needs 2), batch of 5 outputs ----------
    let small_in = 5_000 * kas;
    let inputs = vec![(txid, 3u64, small_in)];
    let outputs: Vec<(Vec<u8>, u64)> =
        (0..5).map(|i| (vec![0u8, 0u8, 0xaa + i as u8], 400 * kas + i as u64)).collect();
    let pre = preimage(&ph, &inputs, &outputs, 100, 200, &ctx);
    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..2)
        .map(|i| (i as u8, keys[i].pk.clone(), keys[i].sk.sign(&pre).encode().to_vec()))
        .collect();
    match run_guest(&tiers, &pk_hashes, &inputs, &outputs, 100, 200, ctx, &signers) {
        Ok(j) => {
            assert_eq!(j, pre, "committed journal != host preimage");
            println!("case 1 OK  : 2-of-5 for a tier-0 spend, 5 batch outputs, journal matches");
        }
        Err(e) => panic!("case 1 should have proved: {e}"),
    }

    // ---------- case 2: SAME 2 signatures, but a tier-2 amount -> must be REJECTED ----------
    let big_in = 500_000 * kas; // top tier: requires 5
    let inputs_big = vec![(txid, 3u64, big_in)];
    let outputs_big = vec![(vec![0u8, 0u8, 0xbb], 400_000 * kas)];
    let pre_big = preimage(&ph, &inputs_big, &outputs_big, 100, 200, &ctx);
    let signers_2: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..2)
        .map(|i| (i as u8, keys[i].pk.clone(), keys[i].sk.sign(&pre_big).encode().to_vec()))
        .collect();
    match run_guest(&tiers, &pk_hashes, &inputs_big, &outputs_big, 100, 200, ctx, &signers_2) {
        Ok(_) => panic!("case 2 MUST FAIL: a 2-signature quorum bought a top-tier spend"),
        Err(_) => println!("case 2 OK  : tier enforcement REJECTED 2-of-5 for a top-tier amount"),
    }

    // ---------- case 3: same big spend with the required 5 signatures ----------
    let signers_5: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..5)
        .map(|i| (i as u8, keys[i].pk.clone(), keys[i].sk.sign(&pre_big).encode().to_vec()))
        .collect();
    match run_guest(&tiers, &pk_hashes, &inputs_big, &outputs_big, 100, 200, ctx, &signers_5) {
        Ok(j) => {
            assert_eq!(j, pre_big);
            println!("case 3 OK  : 5-of-5 satisfies the top tier");
        }
        Err(e) => panic!("case 3 should have proved: {e}"),
    }

    // ---------- case 4: multi-input consolidation under one authorization ----------
    let many: Vec<([u8; 32], u64, u64)> =
        (0..6).map(|i| ([i as u8; 32], i as u64, 1_000 * kas)).collect();
    let outs4 = vec![(vec![0u8, 0u8, 0xcc], 5_900 * kas)];
    let pre4 = preimage(&ph, &many, &outs4, 100, 200, &ctx);
    let signers4: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..2)
        .map(|i| (i as u8, keys[i].pk.clone(), keys[i].sk.sign(&pre4).encode().to_vec()))
        .collect();
    match run_guest(&tiers, &pk_hashes, &many, &outs4, 100, 200, ctx, &signers4) {
        Ok(j) => {
            assert_eq!(j, pre4);
            println!("case 4 OK  : 6 inputs consolidated under one authorization");
        }
        Err(e) => panic!("case 4 should have proved: {e}"),
    }

    // ---------- case 5: a signature from outside the policy must be rejected ----------
    let outsider = gen_keys(1);
    let signers_bad: Vec<(u8, Vec<u8>, Vec<u8>)> = vec![
        (0u8, keys[0].pk.clone(), keys[0].sk.sign(&pre).encode().to_vec()),
        (1u8, outsider[0].pk.clone(), outsider[0].sk.sign(&pre).encode().to_vec()),
    ];
    match run_guest(&tiers, &pk_hashes, &inputs, &outputs, 100, 200, ctx, &signers_bad) {
        Ok(_) => panic!("case 5 MUST FAIL: a non-policy key was accepted"),
        Err(_) => println!("case 5 OK  : a key outside the policy was rejected"),
    }

    println!("\nv2 guest: tier enforcement, batch outputs, multi-input, and policy binding all verified.");
    println!("journal (case 1) = {}", hex::encode(sha256(&pre)));
    println!("preimage (case 1) = {}", hex::encode(&pre));
}
