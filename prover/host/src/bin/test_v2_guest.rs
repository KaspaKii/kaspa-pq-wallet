// v2 guest exerciser: the guest's Rust port checked against the wallet's Python.
//
// The staging script pubkeys come from wallet/v2/gen_guest_vectors.py, which
// builds them with wallet/v2/scripts.py. The guest rebuilds its own from the
// policy's veto configuration and the staging's veto row, and refuses any
// output that differs, so a case meant to pass only passes when the two
// implementations agree byte for byte. Cases meant to fail cover what the
// guest must refuse: an under-sized quorum (tier enforcement), the legacy
// staging shape, a veto row not under the policy's root, a veto set or cold
// script of the quorum's own, a fee cap the policy did not set, an unvault or
// completion fee over the policy's caps, and policy values out of range
// (WC-RT-66, WC-RT-67, red team S-2 and S-6).
//
// Keys are throwaway ML-DSA-44 keys made in memory for this run and never
// written anywhere. Dev mode executes the guest without a real proof.
//
//   python3 -m wallet.v2.gen_guest_vectors /tmp/v.json          (in the wallet)
//   RISC0_DEV_MODE=1 PQ_V2_VECTORS=/tmp/v.json \
//       cargo run --release --bin test_v2_guest                  (here)
//
// Replaces the August exerciser, which no longer compiled after WC-RT-59 added
// the staging inputs (AUD-40).
//
// Copyright (c) 2026 KiiLabs.

use methods::{PQ_WALLET_GUEST_V2_ELF, PQ_WALLET_GUEST_V2_ID};
use ml_dsa::{Generate, Keypair, MlDsa44, SigningKey};
use risc0_zkvm::{default_prover, ExecutorEnv};
use serde_json::Value;
use sha2::{Digest, Sha256};

const JOURNAL_VERSION_V2: u8 = 0x02;
const SCHEME_MLDSA44: u8 = 0x01;
const POLICY_TYPE_TIERED: u8 = 0x03;
const POLICY_VERSION_V3: u8 = 0x03;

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

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().expect("32 bytes")
}

fn hexv(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

struct VetoPolicy {
    n: u8,
    m: u8,
    table_id: [u8; 32],
    root: [u8; 32],
    cold_spk: Vec<u8>,
    unvault_fee_cap: u64,
    staging_fee_cap: u64,
}

/// wallet/v2/binding.py policy_hash_v3, a third implementation beside the
/// Python and the guest; the fixed-vector check below ties it to the Python.
fn policy_hash(tiers: &[(u64, u8, u64)], pk_hashes: &[[u8; 32]], v: &VetoPolicy) -> [u8; 32] {
    let mut buf = vec![POLICY_TYPE_TIERED, POLICY_VERSION_V3, pk_hashes.len() as u8, tiers.len() as u8];
    for &(m, k, d) in tiers {
        buf.extend_from_slice(&m.to_be_bytes());
        buf.push(k);
        buf.extend_from_slice(&d.to_be_bytes());
    }
    for h in pk_hashes {
        buf.extend_from_slice(h);
    }
    buf.push(v.n);
    buf.push(v.m);
    buf.extend_from_slice(&v.table_id);
    buf.extend_from_slice(&v.root);
    buf.extend_from_slice(&sha256(&v.cold_spk));
    buf.extend_from_slice(&v.unvault_fee_cap.to_be_bytes());
    buf.extend_from_slice(&v.staging_fee_cap.to_be_bytes());
    sha256(&buf)
}

#[allow(clippy::too_many_arguments)]
fn preimage(
    ph: &[u8; 32],
    input: ([u8; 32], u64, u64),
    output: &(Vec<u8>, u64),
    valid_from: u64,
    valid_until: u64,
    ctx: &[u8; 32],
) -> Vec<u8> {
    let (txid, idx, amt) = input;
    let mut ib = scriptnum(1);
    ib.extend_from_slice(&txid);
    ib.extend_from_slice(&sha256(&scriptnum(idx)));
    ib.extend_from_slice(&sha256(&scriptnum(amt)));
    let mut ob = scriptnum(1);
    ob.extend_from_slice(&sha256(&output.0));
    ob.extend_from_slice(&sha256(&scriptnum(output.1)));
    let mut p = Vec::with_capacity(226);
    p.push(JOURNAL_VERSION_V2);
    p.push(SCHEME_MLDSA44);
    p.extend_from_slice(ph);
    p.extend_from_slice(&sha256(&ib));
    p.extend_from_slice(&sha256(&scriptnum(amt)));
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

fn main() {
    let path = std::env::var("PQ_V2_VECTORS").expect("PQ_V2_VECTORS required");
    let vx: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let tiers: Vec<(u64, u8, u64)> = vx["tiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t[0].as_u64().unwrap(), t[1].as_u64().unwrap() as u8, t[2].as_u64().unwrap()))
        .collect();
    let veto_n = vx["veto_n"].as_u64().unwrap() as u8;
    let veto_m = vx["veto_m"].as_u64().unwrap() as u8;
    let veto_root = h32(&vx["veto_root"]);
    let table_id = h32(&vx["table_id"]);

    // ---- the policy hash: this file's Rust against the wallet's Python ----
    let fixed_pk: Vec<[u8; 32]> = vx["fixed_pk_hashes"].as_array().unwrap().iter().map(h32).collect();
    let fixed = VetoPolicy {
        n: veto_n,
        m: veto_m,
        table_id,
        root: veto_root,
        cold_spk: hexv(&vx["fixed_policy_cold_spk"]),
        unvault_fee_cap: vx["fixed_policy_unvault_fee_cap"].as_u64().unwrap(),
        staging_fee_cap: vx["fixed_policy_staging_fee_cap"].as_u64().unwrap(),
    };
    assert_eq!(
        hex::encode(policy_hash(&tiers, &fixed_pk, &fixed)),
        vx["fixed_policy_hash"].as_str().unwrap(),
        "policy hash v3 differs between this exerciser and wallet/v2/binding.py"
    );
    println!("policy v3   OK  : Rust and Python policy hashes agree on the fixed vector");

    let keys = gen_keys(5);
    let pk_hashes: Vec<[u8; 32]> = keys.iter().map(|k| k.h).collect();
    let txid = h32(&vx["txid"]);
    let index = vx["index"].as_u64().unwrap();
    let valid_from = vx["valid_from"].as_u64().unwrap();
    let valid_until = vx["valid_until"].as_u64().unwrap();
    let ctx = h32(&vx["context"]);

    let mut failures = 0;
    for c in vx["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let expect_ok = c["expect"].as_str().unwrap() == "ok";
        let amount = c["amount"].as_u64().unwrap();
        let policy = VetoPolicy {
            n: veto_n,
            m: veto_m,
            table_id,
            root: veto_root,
            cold_spk: hexv(&c["policy_cold_spk"]),
            unvault_fee_cap: c["policy_unvault_fee_cap"].as_u64().unwrap(),
            staging_fee_cap: c["policy_staging_fee_cap"].as_u64().unwrap(),
        };
        let ph = policy_hash(&tiers, &pk_hashes, &policy);
        let input = (txid, index, amount);
        let output = (hexv(&c["staging_spk"]), c["staged"].as_u64().unwrap());
        let dests: Vec<(Vec<u8>, u64)> = c["dests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (hexv(&d[0]), d[1].as_u64().unwrap()))
            .collect();
        let pre = preimage(&ph, input, &output, valid_from, valid_until, &ctx);
        let nsig = c["signers"].as_u64().unwrap() as usize;
        let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..nsig)
            .map(|i| (i as u8, keys[i].pk.clone(), host::signing::sign_hedged(&keys[i].sk, &pre).expect("ML-DSA signing failed (no OS randomness)").encode().to_vec()))
            .collect();
        let veto_index = c["veto_index"].as_u64().unwrap() as u32;
        let veto_hashes: Vec<[u8; 32]> = c["veto_hashes"].as_array().unwrap().iter().map(h32).collect();
        let veto_path: Vec<[u8; 32]> = c["veto_path"].as_array().unwrap().iter().map(h32).collect();

        let env = ExecutorEnv::builder()
            .write(&tiers).unwrap()
            .write(&pk_hashes).unwrap()
            .write(&policy.n).unwrap()
            .write(&policy.m).unwrap()
            .write(&policy.table_id).unwrap()
            .write(&policy.root).unwrap()
            .write(&policy.cold_spk).unwrap()
            .write(&policy.unvault_fee_cap).unwrap()
            .write(&policy.staging_fee_cap).unwrap()
            .write(&vec![input]).unwrap()
            .write(&vec![output.clone()]).unwrap()
            .write(&valid_from).unwrap()
            .write(&valid_until).unwrap()
            .write(&ctx).unwrap()
            .write(&dests).unwrap()
            .write(&veto_index).unwrap()
            .write(&veto_hashes).unwrap()
            .write(&veto_path).unwrap()
            .write(&signers).unwrap()
            .build()
            .unwrap();
        let got = default_prover()
            .prove(env, PQ_WALLET_GUEST_V2_ELF)
            .map_err(|e| e.to_string())
            .and_then(|info| {
                info.receipt.verify(PQ_WALLET_GUEST_V2_ID).map_err(|e| e.to_string())?;
                Ok(info.receipt.journal.bytes)
            });
        match (expect_ok, got) {
            (true, Ok(j)) if j == pre => println!("ok          OK  : {name}"),
            (true, Ok(_)) => {
                failures += 1;
                println!("ok          FAIL: {name}: committed journal != host preimage")
            }
            (true, Err(e)) => {
                failures += 1;
                println!("ok          FAIL: {name}: {e}")
            }
            (false, Err(_)) => println!("reject      OK  : {name}"),
            (false, Ok(_)) => {
                failures += 1;
                println!("reject      FAIL: {name}: the guest authorized it")
            }
        }
    }
    let image: Vec<u8> = PQ_WALLET_GUEST_V2_ID.iter().flat_map(|x| x.to_le_bytes()).collect();
    println!("guest image id = {}", hex::encode(image));
    assert_eq!(failures, 0, "{failures} case(s) failed");
    println!("v2 guest: every case behaved as the Python says it should.");
}
