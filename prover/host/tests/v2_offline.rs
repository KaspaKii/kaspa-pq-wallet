//! The v2 offline signer (HS-1) against the real v2 wallet guest.
//!
//! A request is built the way the wallet builds one (the prover's
//! environment, as JSON), checked and signed by host::v2 as
//! `sign_proposal sign-v2` does, collected as the prover's PQ_SIGS mode
//! does, and then executed in PQ_WALLET_GUEST_V2_ELF. The committed journal
//! must be the preimage the signer signed, and every request the signer
//! refuses must be one the guest refuses too. No proof is made: the executor
//! runs every check the guest makes. Keys are throwaway ML-DSA-44 keys
//! generated in memory for one test; they are never written, logged or
//! printed.
//!
//!   cargo test --release -p host --test v2_offline
//!
//! Copyright (c) 2026 KiiLabs.

use host::binding::sha256;
use host::v2::{
    check, collect_signatures, context_digest, sign_unvault, signer_json, staging_spk, tier_for,
    veto_root_of, Request, Signer,
};
use methods::PQ_WALLET_GUEST_V2_ELF;
use ml_dsa::{Generate, Keypair, MlDsa44, SigningKey};
use risc0_zkvm::{default_executor, ExecutorEnv};
use std::collections::BTreeMap;

const N: usize = 5;
const LOW_TIER_MAX: u64 = 10_000_000_000;
const VETO_INDEX: u32 = 5;

struct Fixture {
    keys: Vec<SigningKey<MlDsa44>>,
    vars: BTreeMap<String, String>,
}

fn p2pk(fill: &str) -> String {
    format!("000020{}ac", fill.repeat(32))
}

fn veto_hashes() -> Vec<[u8; 32]> {
    (0u8..3).map(|i| sha256(&[i])).collect()
}

fn veto_path() -> Vec<[u8; 32]> {
    (0u8..10).map(|i| sha256(&[100 + i])).collect()
}

fn join_hex(v: &[[u8; 32]]) -> String {
    v.iter().map(hex::encode).collect::<Vec<_>>().join(",")
}

/// N in-memory keys in policy order and a well-formed request spending
/// `amount`, whose single output is the staging script the tier defines.
fn fixture(amount: u64) -> Fixture {
    let mut v: Vec<([u8; 32], SigningKey<MlDsa44>)> = (0..N)
        .map(|_| {
            let sk = SigningKey::<MlDsa44>::generate();
            (sha256(&sk.verifying_key().encode()), sk)
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    let hashes: Vec<[u8; 32]> = v.iter().map(|x| x.0).collect();
    let keys = v.into_iter().map(|x| x.1).collect();

    let staged = amount - 50_000_000;
    let second = 1_000_000_000u64;
    let first = staged - 50_000_000 - second;
    let mut vars = BTreeMap::new();
    let mut put = |k: &str, val: String| {
        vars.insert(k.to_string(), val);
    };
    put("PQ_TIERS", format!("{LOW_TIER_MAX}:2:100,unbounded:3:1000"));
    put("PQ_PK_HASHES", join_hex(&hashes));
    put("PQ_VETO_N", "3".into());
    put("PQ_VETO_M", "2".into());
    put("PQ_VETO_TABLE_ID", "77".repeat(32));
    put("PQ_VETO_ROOT", hex::encode(veto_root_of(VETO_INDEX, &veto_hashes(), &veto_path())));
    put("PQ_COLD_SPK", p2pk("ee"));
    put("PQ_UNVAULT_FEE_CAP", "100000000".into());
    put("PQ_STAGING_FEE_CAP", "100000000".into());
    put("PQ_TXID", "ab".repeat(32));
    put("PQ_INDEX", "1".into());
    put("PQ_AMOUNT", amount.to_string());
    put("PQ_OUT", format!("0:00:{staged}"));
    put("PQ_VALID_FROM", "1000".into());
    put("PQ_VALID_UNTIL", "2000".into());
    put("PQ_PROPOSAL_ID", "PROP-T1".into());
    put("PQ_MEMO", "offline signer test".into());
    put("PQ_DESTS", format!("{}:{first},{}:{second}", p2pk("cd"), p2pk("ef")));
    put("PQ_VETO_INDEX", VETO_INDEX.to_string());
    put("PQ_VETO_HASHES", join_hex(&veto_hashes()));
    put("PQ_VETO_PATH", join_hex(&veto_path()));

    // The output is the P2SH of the staging script: build it, then put it in.
    let r = Request::from_map(&vars).unwrap();
    let (_, delay) = tier_for(&r.policy.tiers, amount).unwrap();
    let spk = staging_spk(&r.policy, &r.unvault, delay);
    vars.insert("PQ_OUT".into(), format!("0:{}:{staged}", hex::encode(&spk[2..])));
    Fixture { keys, vars }
}

fn request(vars: &BTreeMap<String, String>) -> Request {
    Request::from_map(vars).unwrap()
}

/// Executes the v2 guest exactly as prove_vault_v2_tn10 feeds it.
fn run(r: &Request, signers: Vec<Signer>) -> Result<Vec<u8>, String> {
    let (p, u) = (&r.policy, &r.unvault);
    let inputs: Vec<([u8; 32], u64, u64)> = vec![(u.txid, u.index, u.amount)];
    let outputs: Vec<(Vec<u8>, u64)> = vec![(u.out_spk.clone(), u.out_amount)];
    let ctx = context_digest(&u.proposal_id, &u.memo);
    let env = ExecutorEnv::builder()
        .write(&p.tiers).unwrap()
        .write(&p.pk_hashes).unwrap()
        .write(&p.veto_n).unwrap()
        .write(&p.veto_m).unwrap()
        .write(&p.table_id).unwrap()
        .write(&p.veto_root).unwrap()
        .write(&p.cold_spk).unwrap()
        .write(&p.unvault_fee_cap).unwrap()
        .write(&p.staging_fee_cap).unwrap()
        .write(&inputs).unwrap()
        .write(&outputs).unwrap()
        .write(&u.valid_from).unwrap()
        .write(&u.valid_until).unwrap()
        .write(&ctx).unwrap()
        .write(&u.dests).unwrap()
        .write(&u.veto_index).unwrap()
        .write(&u.veto_hashes).unwrap()
        .write(&u.veto_path).unwrap()
        .write(&signers).unwrap()
        .build()
        .unwrap();
    default_executor()
        .execute(env, PQ_WALLET_GUEST_V2_ELF)
        .map(|s| s.journal.bytes)
        .map_err(|e| e.to_string())
}

/// What signer `idx` hands over: the JSON file sign_proposal sign-v2 writes.
fn signed(fx: &Fixture, r: &Request, idx: usize) -> String {
    let c = check(r).unwrap();
    signer_json(&sign_unvault(r, &c, idx, &fx.keys[idx], None).unwrap())
}

#[test]
fn o1_guest_accepts_an_offline_quorum() {
    let fx = fixture(LOW_TIER_MAX);
    let r = request(&fx.vars);
    let c = check(&r).unwrap();
    assert_eq!((c.required_k, c.delay_blocks), (2, 100));
    assert_eq!(c.preimage.len(), 226);
    // Two non-adjacent signers, handed over as files, collected as PQ_SIGS is.
    let files = vec![signed(&fx, &r, 3), signed(&fx, &r, 1)];
    let signers = collect_signatures(&files, &r.policy.pk_hashes, &c.preimage, c.required_k).unwrap();
    assert_eq!(signers.iter().map(|s| s.0).collect::<Vec<_>>(), vec![1, 3]);
    let journal = run(&r, signers).expect("guest refused an offline quorum");
    assert_eq!(journal, c.preimage, "the guest committed something other than what was signed");
}

#[test]
fn o2_upper_tier_needs_three_and_the_guest_agrees() {
    let fx = fixture(20_000_000_000);
    let r = request(&fx.vars);
    let c = check(&r).unwrap();
    assert_eq!((c.required_k, c.delay_blocks), (3, 1000));
    let two = vec![signed(&fx, &r, 0), signed(&fx, &r, 2)];
    let err = collect_signatures(&two, &r.policy.pk_hashes, &c.preimage, c.required_k).unwrap_err();
    assert!(err.contains("quorum"), "{err}");
    let three = vec![signed(&fx, &r, 0), signed(&fx, &r, 2), signed(&fx, &r, 4)];
    let signers = collect_signatures(&three, &r.policy.pk_hashes, &c.preimage, c.required_k).unwrap();
    assert_eq!(run(&r, signers).expect("guest refused"), c.preimage);
}

#[test]
fn o3_signer_refuses_destinations_the_staging_output_does_not_commit() {
    // The coordinator shows one set of destinations and stages another. The
    // preimage only carries the output's hash, so this is the check that
    // makes the review mean anything.
    let fx = fixture(LOW_TIER_MAX);
    let honest = request(&fx.vars);
    let mut vars = fx.vars.clone();
    let shown = vars["PQ_DESTS"].replace(&p2pk("cd"), &p2pk("c0"));
    vars.insert("PQ_DESTS".into(), shown);
    let shown = request(&vars);
    let err = check(&shown).err().expect("signer accepted destinations the output does not commit");
    assert!(err.contains("staging"), "{err}");
    // The guest refuses the same request even with a valid quorum over it,
    // because the destinations are part of what it rebuilds.
    let c = check(&honest).unwrap();
    let sigs = vec![signed(&fx, &honest, 0), signed(&fx, &honest, 1)];
    let signers = collect_signatures(&sigs, &honest.policy.pk_hashes, &c.preimage, 2).unwrap();
    assert!(run(&shown, signers).is_err(), "guest accepted the swapped destinations");
}

#[test]
fn o4_signer_refuses_a_veto_row_outside_the_policy_table() {
    let fx = fixture(LOW_TIER_MAX);
    let mut vars = fx.vars.clone();
    let mut path = veto_path();
    path[4] = sha256(b"not the table");
    vars.insert("PQ_VETO_PATH".into(), join_hex(&path));
    let err = check(&request(&vars)).err().expect("signer accepted a veto row outside the table");
    assert!(err.contains("veto row"), "{err}");
}

#[test]
fn o5_signer_refuses_an_unvault_fee_over_the_cap() {
    let fx = fixture(LOW_TIER_MAX);
    let mut vars = fx.vars.clone();
    let out = vars["PQ_OUT"].clone();
    let (head, _) = out.rsplit_once(':').unwrap();
    vars.insert("PQ_OUT".into(), format!("{head}:{}", LOW_TIER_MAX - 200_000_000));
    let err = check(&request(&vars)).err().expect("signer accepted an unvault fee over the cap");
    assert!(err.contains("unvault fee"), "{err}");
}

#[test]
fn o6_signer_refuses_a_key_that_is_not_the_policy_entry_at_its_index() {
    let fx = fixture(LOW_TIER_MAX);
    let r = request(&fx.vars);
    let c = check(&r).unwrap();
    let err = sign_unvault(&r, &c, 1, &fx.keys[0], None).unwrap_err();
    assert!(err.contains("policy entry"), "{err}");
    let err = sign_unvault(&r, &c, N, &fx.keys[0], None).unwrap_err();
    assert!(err.contains("index"), "{err}");
}

#[test]
fn o7_signer_refuses_a_policy_hash_other_than_the_expected_one() {
    let fx = fixture(LOW_TIER_MAX);
    let r = request(&fx.vars);
    let c = check(&r).unwrap();
    let err = sign_unvault(&r, &c, 0, &fx.keys[0], Some(&[0u8; 32])).unwrap_err();
    assert!(err.contains("policy hash"), "{err}");
    assert!(sign_unvault(&r, &c, 0, &fx.keys[0], Some(&c.policy_hash)).is_ok());
}

#[test]
fn o8_collector_refuses_duplicates_forgeries_and_strangers() {
    let fx = fixture(LOW_TIER_MAX);
    let r = request(&fx.vars);
    let c = check(&r).unwrap();
    let hashes = &r.policy.pk_hashes;
    let s0 = signed(&fx, &r, 0);
    let s1 = signed(&fx, &r, 1);

    // the same signer twice is one signature, not a quorum of two
    let err = collect_signatures(&[s0.clone(), s0.clone()], hashes, &c.preimage, 2).unwrap_err();
    assert!(err.contains("increasing"), "{err}");

    // a flipped signature byte
    let mut v: serde_json::Value = serde_json::from_str(&s1).unwrap();
    let mut sig = hex::decode(v["sig_hex"].as_str().unwrap()).unwrap();
    sig[100] ^= 1;
    v["sig_hex"] = hex::encode(sig).into();
    let err = collect_signatures(&[s0.clone(), v.to_string()], hashes, &c.preimage, 2).unwrap_err();
    assert!(err.contains("verify"), "{err}");

    // a valid signature over another request (one sompi more to the miner)
    let mut other = fx.vars.clone();
    let out = other["PQ_OUT"].clone();
    let (head, amt) = out.rsplit_once(':').unwrap();
    other.insert("PQ_OUT".into(), format!("{head}:{}", amt.parse::<u64>().unwrap() - 1));
    let ro = request(&other);
    let elsewhere = signed(&fx, &ro, 1);
    let err = collect_signatures(&[s0.clone(), elsewhere], hashes, &c.preimage, 2).unwrap_err();
    assert!(err.contains("verify"), "{err}");

    // a real key filed under another signer's index
    let mut v: serde_json::Value = serde_json::from_str(&s1).unwrap();
    v["index"] = 2.into();
    let err = collect_signatures(&[s0, v.to_string()], hashes, &c.preimage, 2).unwrap_err();
    assert!(err.contains("policy entry"), "{err}");
}

#[test]
fn o9_malformed_requests_are_refused_before_anything_is_signed() {
    let fx = fixture(LOW_TIER_MAX);
    let mut missing = fx.vars.clone();
    missing.remove("PQ_TXID");
    assert!(Request::from_map(&missing).unwrap_err().contains("PQ_TXID"));

    let mut bounded = fx.vars.clone();
    bounded.insert("PQ_TIERS".into(), format!("{LOW_TIER_MAX}:2:100,20000000000:3:1000"));
    let err = check(&request(&bounded)).err().expect("accepted a ladder with a bounded top tier");
    assert!(err.contains("unbounded"), "{err}");

    let text = serde_json::to_string(&fx.vars).unwrap();
    let r = Request::from_json(&text).unwrap();
    assert_eq!(check(&r).unwrap().preimage, check(&request(&fx.vars)).unwrap().preimage);
    assert!(Request::from_json("[1, 2]").is_err());
    assert!(Request::from_json(r#"{"PQ_INDEX": 1}"#).unwrap_err().contains("string"));
}

#[test]
fn o10_prover_refuses_a_short_quorum_cleanly() {
    // HS-1: one signature where the tier needs two. prove_vault_v2_tn10 must
    // refuse in one line with exit code 3, not panic (101), and start no proof.
    let fx = fixture(LOW_TIER_MAX);
    let r = request(&fx.vars);
    let dir = std::env::temp_dir().join(format!("pq-v2-o10-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sig = dir.join("sig0.json");
    std::fs::write(&sig, signed(&fx, &r, 0)).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_prove_vault_v2_tn10"))
        .env_clear()
        .envs(&fx.vars)
        .env("PQ_SIGS", &sig)
        .current_dir(&dir)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "stdout:\n{stdout}\nstderr:\n{stderr}");
    let lines: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "{stderr}");
    assert!(lines[0].starts_with("REFUSED"), "{stderr}");
    assert!(lines[0].contains("quorum of 2, got 1"), "{stderr}");
    assert!(!stdout.contains("Proving"), "a proof was started:\n{stdout}");
}

#[test]
fn o11_prover_refuses_an_unvault_fee_over_the_cap_cleanly() {
    // X12: an over-cap fee reached the guest, and its refusal came back as a
    // host panic (101). It must be refused in one line, exit 3, no proof.
    let fx = fixture(LOW_TIER_MAX);
    let mut vars = fx.vars.clone();
    let out = vars["PQ_OUT"].clone();
    let (head, _) = out.rsplit_once(':').unwrap();
    vars.insert("PQ_OUT".into(), format!("{head}:{}", LOW_TIER_MAX - 200_000_000));
    let dir = std::env::temp_dir().join(format!("pq-v2-o11-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_prove_vault_v2_tn10"))
        .env_clear()
        .envs(&vars)
        .current_dir(&dir)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "stdout:\n{stdout}\nstderr:\n{stderr}");
    let lines: Vec<&str> = stderr.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "{stderr}");
    assert!(lines[0].starts_with("REFUSED"), "{stderr}");
    assert!(lines[0].contains("unvault fee of 200000000 sompi exceeds the policy's cap of 100000000"),
            "{stderr}");
    assert!(!stdout.contains("Proving"), "a proof was started:\n{stdout}");
}
