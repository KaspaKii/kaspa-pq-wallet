//! Journal layout 3 (the token spend) through the real v1 wallet guest.
//!
//! Executes PQ_WALLET_GUEST_ELF on a K-of-N quorum over the 257-byte token
//! preimage, with the token leg written by host::write_token_leg, the
//! function prove_vault_tn10 and prove_proposal call. No proof is made: the
//! executor runs every check the guest makes. The template is a short
//! synthetic prefix and suffix; the guest treats any template the same way
//! (prefix || legacy state || suffix, blake2b, P2SH), and the real compiled
//! KCC-20 template is exercised by the wallet's testnet-10 run. Keys are
//! throwaway ML-DSA-44 keys made in memory; never written or printed.
//!
//!   cargo test --release -p host --test token_leg_guest
//!
//! Copyright (c) 2026 KiiLabs.

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use host::binding::{preimage_ma, scriptnum, sha256, spk_bytes, Proposal, TokenLeg};
use host::signing::sign_hedged;
use methods::PQ_WALLET_GUEST_ELF;
use ml_dsa::{Generate, Keypair, MlDsa44, SignatureEncoding, SigningKey};
use risc0_zkvm::{default_executor, ExecutorEnv};

const LAYOUT_TOKEN: u8 = 3;
const PREFIX: &[u8] = &[0x51, 0x75, 0x00, 0x75];
const SUFFIX: &[u8] = &[0x6d, 0x6d, 0x51];

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    let mut h = Blake2b::<U32>::new();
    h.update(redeem);
    let mut s = vec![0xaa, 0x20];
    s.extend_from_slice(&h.finalize());
    s.push(0x87);
    s
}

/// Legacy four-field state, PushExplicit, exactly as the guest rebuilds it.
fn legacy_state(owner: &[u8; 32], id_type: u8, amount: i64) -> Vec<u8> {
    let mut s = vec![32];
    s.extend_from_slice(owner);
    s.extend_from_slice(&[1, id_type, 8]);
    s.extend_from_slice(&amount.to_le_bytes());
    s.extend_from_slice(&[1, 0]);
    s
}

fn token_spk(owner: &[u8; 32], id_type: u8, amount: i64) -> Vec<u8> {
    let mut r = PREFIX.to_vec();
    r.extend(legacy_state(owner, id_type, amount));
    r.extend_from_slice(SUFFIX);
    p2sh(&r)
}

struct Fixture {
    keys: Vec<SigningKey<MlDsa44>>,
    pks: Vec<Vec<u8>>,
    prop: Proposal,
    leg: TokenLeg,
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
    let hx: Vec<String> = v.iter().map(|x| hex::encode(x.0)).collect();
    let vault_owner = [0x33u8; 32];
    let dest = [0xaau8; 32];
    let out0 = token_spk(&dest, 0, 1000);
    let prop: Proposal = serde_json::from_value(serde_json::json!({
        "version": 1, "scheme": 1,
        "policy": {"k": k, "n": n, "pk_hashes": hx},
        "vault": {"image_id": "00".repeat(32), "control_id": "00".repeat(32),
                  "recovery_hash": "11".repeat(32), "recovery_lock_daa": 1000},
        "spend": {
            "outpoint": {"txid": "ab".repeat(32), "index": 0},
            "input_amount": 1_000_000_000u64,
            "outputs": [
                {"spk_version": 0, "spk_hex": hex::encode(&out0), "amount": 200_000_000u64},
                {"spk_version": 0, "spk_hex": format!("aa20{}87", "cd".repeat(32)), "amount": 940_000_000u64}
            ]
        }
    }))
    .unwrap();
    let leg = TokenLeg {
        token_in_spk_hex: hex::encode(spk_bytes(0, &token_spk(&vault_owner, 1, 1000))),
        token_out_spk_hex: hex::encode(spk_bytes(0, &out0)),
        token_cov_id_hex: "77".repeat(32),
        tmpl_prefix_hex: hex::encode(PREFIX),
        tmpl_suffix_hex: hex::encode(SUFFIX),
        dest_owner_hex: hex::encode(dest),
        dest_id_type: 0,
        dest_amount_le_hex: hex::encode(1000i64.to_le_bytes()),
        dest_is_minter: 0,
        state_shape: 2,
    };
    let (pks, keys) = v.into_iter().map(|x| (x.1, x.2)).unzip();
    Fixture { keys, pks, prop, leg }
}

/// Executes the guest exactly as prove_vault_tn10 feeds a token spend.
fn run(fx: &Fixture, leg: &TokenLeg, msg: &[u8]) -> Result<Vec<u8>, String> {
    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..fx.prop.policy.k as usize)
        .map(|i| (i as u8, fx.pks[i].clone(), sign_hedged(&fx.keys[i], msg).unwrap().to_bytes().to_vec()))
        .collect();
    let hashes: Vec<[u8; 32]> = fx.prop.policy.pk_hashes.iter()
        .map(|s| hex::decode(s).unwrap().try_into().unwrap()).collect();
    let o0 = &fx.prop.spend.outputs[0];
    let o1 = &fx.prop.spend.outputs[1];
    let mut envb = ExecutorEnv::builder();
    envb.write(&fx.prop.policy.k).unwrap()
        .write(&fx.prop.policy.n).unwrap()
        .write(&hashes).unwrap()
        .write(&signers).unwrap()
        .write(&LAYOUT_TOKEN).unwrap()
        .write(&hex::decode(&fx.prop.spend.outpoint.txid).unwrap()).unwrap()
        .write(&scriptnum(fx.prop.spend.outpoint.index as u64)).unwrap()
        .write(&scriptnum(fx.prop.spend.input_amount)).unwrap()
        .write(&spk_bytes(o0.spk_version, &hex::decode(&o0.spk_hex).unwrap())).unwrap()
        .write(&scriptnum(o0.amount)).unwrap()
        .write(&spk_bytes(o1.spk_version, &hex::decode(&o1.spk_hex).unwrap())).unwrap()
        .write(&scriptnum(o1.amount)).unwrap();
    host::write_token_leg(&mut envb, leg)?;
    default_executor()
        .execute(envb.build().unwrap(), PQ_WALLET_GUEST_ELF)
        .map(|info| info.journal.bytes)
        .map_err(|e| e.to_string())
}

/// T1. A 2-of-3 quorum over the token preimage, leg through write_token_leg:
/// the guest commits exactly binding::preimage_ma, 257 bytes, scheme 0x03.
#[test]
fn guest_commits_the_token_preimage() {
    let fx = fixture(2, 3);
    let pre = preimage_ma(&fx.prop, &fx.leg);
    assert_eq!(pre.len(), 257);
    assert_eq!(pre[0], 0x03);
    let journal = run(&fx, &fx.leg, &pre).expect("guest accepts the token leg");
    assert_eq!(journal, pre);
}

/// T2. A leg whose delivery amount is not the one token_out_spk encodes is
/// refused by the guest: it rebuilds the delivery script and compares.
#[test]
fn guest_refuses_a_delivery_amount_the_output_does_not_carry() {
    let fx = fixture(2, 3);
    let pre = preimage_ma(&fx.prop, &fx.leg);
    let mut bad = fx.leg.clone();
    bad.dest_amount_le_hex = hex::encode(1001i64.to_le_bytes());
    let err = run(&fx, &bad, &pre).expect_err("a wrong delivery amount must not prove");
    assert!(err.contains("token_out_spk does not encode the authorized delivery"), "{err}");
}

/// T3. Signatures over the KAS layout's preimage do not authorize the token
/// layout: the quorum signs the 257-byte preimage the guest builds.
#[test]
fn guest_refuses_signatures_over_another_preimage() {
    let fx = fixture(2, 3);
    let wrong = host::binding::preimage(&fx.prop);
    assert!(run(&fx, &fx.leg, &wrong).is_err());
}

/// T4. write_token_leg refuses, host side, what the guest would refuse.
#[test]
fn write_token_leg_refuses_minter_zero_covenant_and_bad_shape() {
    let fx = fixture(1, 1);
    for (name, f) in [
        ("minter", Box::new(|l: &mut TokenLeg| l.dest_is_minter = 1) as Box<dyn Fn(&mut TokenLeg)>),
        ("zero covenant", Box::new(|l: &mut TokenLeg| l.token_cov_id_hex = "00".repeat(32))),
        ("shape", Box::new(|l: &mut TokenLeg| l.state_shape = 9)),
        ("amount width", Box::new(|l: &mut TokenLeg| l.dest_amount_le_hex = "e803".into())),
    ] {
        let mut leg = fx.leg.clone();
        f(&mut leg);
        let mut envb = ExecutorEnv::builder();
        assert!(host::write_token_leg(&mut envb, &leg).is_err(), "{name}");
    }
}
