//! Hedged ML-DSA-44 signatures through the real v1 wallet guest.
//!
//! Executes PQ_WALLET_GUEST_ELF (journal layout 1) on K-of-N signatures made
//! by host::signing::sign_hedged, the function the offline signer calls, and
//! checks the committed journal is the host-built 161-byte preimage. No proof
//! is made: the executor runs every check the guest makes, which is what a
//! receipt attests. Keys are throwaway ML-DSA-44 keys generated in memory for
//! one test; they are never written, logged or printed.
//!
//!   cargo test --release -p host --test hedged_guest
//!
//! Copyright (c) 2026 KiiLabs.

use host::binding::{preimage, scriptnum, sha256, spk_bytes, Proposal, LAYOUT_KAS};
use host::signing::{sign_hedged, sign_hedged_with};
use methods::PQ_WALLET_GUEST_ELF;
use ml_dsa::{Generate, Keypair, MlDsa44, SignatureEncoding, Signer, SigningKey};
use risc0_zkvm::{default_executor, ExecutorEnv};

type SignerIn = (u8, Vec<u8>, Vec<u8>);

/// N in-memory keys in policy order (sorted by pk hash) and a proposal.
struct Fixture {
    keys: Vec<SigningKey<MlDsa44>>,
    pks: Vec<Vec<u8>>,
    prop: Proposal,
}

fn proposal(k: u8, hashes: &[[u8; 32]], amount0: u64) -> Proposal {
    let hx: Vec<String> = hashes.iter().map(hex::encode).collect();
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "scheme": 1,
        "policy": {"k": k, "n": hashes.len(), "pk_hashes": hx},
        "vault": {"image_id": "00".repeat(32), "control_id": "00".repeat(32),
                  "recovery_hash": "11".repeat(32), "recovery_lock_daa": 1000},
        "spend": {
            "outpoint": {"txid": "ab".repeat(32), "index": 1},
            "input_amount": 1_000_000_000u64,
            "outputs": [
                {"spk_version": 0, "spk_hex": format!("aa20{}87", "cd".repeat(32)), "amount": amount0},
                {"spk_version": 0, "spk_hex": format!("20{}ac", "ef".repeat(32)), "amount": 99_000_000u64}
            ]
        }
    }))
    .unwrap()
}

fn fixture(k: u8, n: usize) -> Fixture {
    let mut v: Vec<([u8; 32], Vec<u8>, SigningKey<MlDsa44>)> = (0..n)
        .map(|_| {
            let sk = SigningKey::<MlDsa44>::generate();
            let pk = sk.verifying_key().encode().to_vec();
            (sha256(&pk), pk, sk)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    let hashes: Vec<[u8; 32]> = v.iter().map(|x| x.0).collect();
    let prop = proposal(k, &hashes, 900_000_000);
    let (pks, keys) = v.into_iter().map(|x| (x.1, x.2)).unzip();
    Fixture { keys, pks, prop }
}

fn hedged(fx: &Fixture, idx: usize, msg: &[u8]) -> SignerIn {
    let sig = sign_hedged(&fx.keys[idx], msg).unwrap().to_bytes().to_vec();
    (idx as u8, fx.pks[idx].clone(), sig)
}

/// Executes the v1 guest exactly as prove_proposal feeds it (layout 1).
fn run(prop: &Proposal, signers: Vec<SignerIn>) -> Result<Vec<u8>, String> {
    let mut hashes: Vec<[u8; 32]> = prop.policy.pk_hashes.iter()
        .map(|s| hex::decode(s).unwrap().try_into().unwrap()).collect();
    hashes.sort();
    let o0 = &prop.spend.outputs[0];
    let o1 = &prop.spend.outputs[1];
    let env = ExecutorEnv::builder()
        .write(&prop.policy.k).unwrap()
        .write(&prop.policy.n).unwrap()
        .write(&hashes).unwrap()
        .write(&signers).unwrap()
        .write(&LAYOUT_KAS).unwrap()
        .write(&hex::decode(&prop.spend.outpoint.txid).unwrap()).unwrap()
        .write(&scriptnum(prop.spend.outpoint.index as u64)).unwrap()
        .write(&scriptnum(prop.spend.input_amount)).unwrap()
        .write(&spk_bytes(o0.spk_version, &hex::decode(&o0.spk_hex).unwrap())).unwrap()
        .write(&scriptnum(o0.amount)).unwrap()
        .write(&spk_bytes(o1.spk_version, &hex::decode(&o1.spk_hex).unwrap())).unwrap()
        .write(&scriptnum(o1.amount)).unwrap()
        .build()
        .unwrap();
    default_executor()
        .execute(env, PQ_WALLET_GUEST_ELF)
        .map(|info| info.journal.bytes)
        .map_err(|e| e.to_string())
}

/// G1. Hedged quorums of several shapes, including non-adjacent signers,
/// pass the guest and commit the host-built preimage.
#[test]
fn guest_accepts_hedged_quorums() {
    for (k, n, picks) in [(1u8, 1usize, vec![0usize]), (2, 3, vec![0, 2]), (3, 5, vec![1, 2, 4])] {
        let fx = fixture(k, n);
        let pre = preimage(&fx.prop);
        let signers = picks.iter().map(|&i| hedged(&fx, i, &pre)).collect();
        let journal = run(&fx.prop, signers).unwrap_or_else(|e| panic!("{k}-of-{n}: {e}"));
        assert_eq!(journal, pre, "{k}-of-{n}");
    }
}

/// G2. The journal does not depend on signature randomness: two signing
/// rounds give different signatures and the same committed journal, so the
/// on-chain script sees no difference.
#[test]
fn journal_is_independent_of_signature_randomness() {
    let fx = fixture(2, 3);
    let pre = preimage(&fx.prop);
    let a: Vec<SignerIn> = vec![hedged(&fx, 0, &pre), hedged(&fx, 1, &pre)];
    let b: Vec<SignerIn> = vec![hedged(&fx, 0, &pre), hedged(&fx, 1, &pre)];
    assert_ne!(a[0].2, b[0].2, "signatures should differ between rounds");
    assert_eq!(run(&fx.prop, a).unwrap(), run(&fx.prop, b).unwrap());
}

/// G3. A quorum mixing a signer still on the old deterministic signer with
/// one on the hedged signer passes: the migration needs no flag day.
#[test]
fn guest_accepts_a_mixed_old_and_new_quorum() {
    let fx = fixture(2, 3);
    let pre = preimage(&fx.prop);
    let old = fx.keys[0].sign(&pre).to_bytes().to_vec();
    let signers = vec![(0u8, fx.pks[0].clone(), old), hedged(&fx, 2, &pre)];
    assert_eq!(run(&fx.prop, signers).unwrap(), pre);
}

/// G4. A hedged signature with one flipped byte is refused.
#[test]
fn guest_refuses_a_tampered_hedged_signature() {
    let fx = fixture(2, 3);
    let pre = preimage(&fx.prop);
    let mut bad = hedged(&fx, 1, &pre);
    bad.2[500] ^= 0x01;
    assert!(run(&fx.prop, vec![hedged(&fx, 0, &pre), bad]).is_err());
}

/// G5. A hedged signature over a different proposal (one output amount
/// changed) is refused for this one.
#[test]
fn guest_refuses_a_hedged_signature_over_another_proposal() {
    let fx = fixture(2, 3);
    let pre = preimage(&fx.prop);
    let hashes: Vec<[u8; 32]> = fx.pks.iter().map(|p| sha256(p)).collect();
    let other = preimage(&proposal(2, &hashes, 900_000_001));
    assert_ne!(pre, other);
    let signers = vec![hedged(&fx, 0, &pre), hedged(&fx, 1, &other)];
    assert!(run(&fx.prop, signers).is_err());
}

/// G6. The guest verifies with the empty context. A signature made under a
/// non-empty context is refused, which pins the signer to the convention.
#[test]
fn guest_refuses_a_signature_under_another_context() {
    let fx = fixture(2, 3);
    let pre = preimage(&fx.prop);
    let ctx_sig = fx.keys[1]
        .expanded_key()
        .sign_randomized(&pre, b"kii", &mut getrandom::SysRng)
        .unwrap()
        .to_bytes()
        .to_vec();
    let signers = vec![hedged(&fx, 0, &pre), (1u8, fx.pks[1].clone(), ctx_sig)];
    assert!(run(&fx.prop, signers).is_err());
    // Control: the same signer with the empty context passes.
    let ok = sign_hedged_with(&fx.keys[1], &pre, &mut getrandom::SysRng).unwrap().to_bytes().to_vec();
    let signers = vec![hedged(&fx, 0, &pre), (1u8, fx.pks[1].clone(), ok)];
    assert_eq!(run(&fx.prop, signers).unwrap(), pre);
}
