// Vault proof bound to a REAL testnet-10 outpoint.
//
// Differs from prove_wallet.rs in the two ways the on-chain anchor needs:
//   1. PERSISTED policy keys. The vault address is a function of the policy
//      hash, so the key set must exist BEFORE funding and be the same one
//      that signs afterwards. Ephemeral keys would change the address between
//      the two runs and the funded UTXO would be unspendable.
//   2. The spend context comes from the environment, not from constants, so
//      the journal binds the outpoint that funding actually created and the
//      outputs the spend actually pays.
//
// TESTNET-10 ONLY. These are throwaway ML-DSA seeds on a networked machine.
// A production vault's policy keys are generated offline; see
// docs/KEY-CEREMONY.md in kaspa-pq-wallet.
//
//   PQ_MODE=policy cargo run --release --bin prove_vault_tn10
//     creates the key set if absent, prints the policy hash, exits
//
//   PQ_TXID=<hex32> PQ_INDEX=<n> PQ_AMOUNT=<sompi> \
//   PQ_OUT0=<ver>:<script_hex>:<amt> PQ_OUT1=<ver>:<script_hex>:<amt> \
//     cargo run --release --bin prove_vault_tn10
//
// Optional: PQ_KEYDIR (default keys/tn10-vault), PQ_EXPORT (default
// proof-export/tn10-vault).
//
// A token spend (journal layout 3, scheme 0x03) adds PQ_TOKEN_LEG=<leg.json>,
// a host::binding::TokenLeg the wallet writes (wallet/tn10/token_runbook.py):
// the quorum signs the 257-byte token preimage instead of the 161-byte KAS
// one, and the guest rebuilds the delivery script from the template pieces
// in the leg before it commits that preimage. The guest is unchanged.

use host::binding::{preimage_ma, Proposal, TokenLeg};
use methods::{PQ_WALLET_GUEST_ELF, PQ_WALLET_GUEST_ID};
use ml_dsa::{Generate, Keypair, MlDsa44, Seed, SigningKey};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use sha2::{Digest, Sha256};
use std::{env, fs, time::Instant};

const SCHEME_MLDSA44: u8 = 0x01;
const K: u8 = 2;
const N: u8 = 3;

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

fn seed_path(dir: &str, i: usize) -> String {
    format!("{dir}/signer{i}.seed")
}

/// Load the persisted key set, creating it on first use. Files are written in
/// SORTED pk-hash order so that file index i is the signer's position in the
/// canonical policy (the same convention as sign_proposal keygen).
fn load_or_create_keys(dir: &str) -> Vec<SigningKey<MlDsa44>> {
    if !fs::metadata(seed_path(dir, 0)).is_ok() {
        fs::create_dir_all(dir).unwrap();
        let mut made: Vec<([u8; 32], String)> = (0..N)
            .map(|_| {
                let sk = SigningKey::<MlDsa44>::generate();
                let pk = sk.verifying_key().encode().to_vec();
                (sha256(&pk), hex::encode(sk.to_seed().as_slice()))
            })
            .collect();
        made.sort_by(|a, b| a.0.cmp(&b.0));
        for (i, (_, seed)) in made.iter().enumerate() {
            fs::write(seed_path(dir, i), seed).unwrap();
        }
        eprintln!("created {N} throwaway policy seeds in {dir}/");
    }
    (0..N as usize)
        .map(|i| {
            let bytes = hex::decode(fs::read_to_string(seed_path(dir, i)).unwrap().trim()).unwrap();
            let mut seed = Seed::default();
            seed.copy_from_slice(&bytes);
            SigningKey::<MlDsa44>::from_seed(&seed)
        })
        .collect()
}

/// "<version>:<script_hex>:<amount>"
fn parse_output(spec: &str) -> (u16, Vec<u8>, u64) {
    let p: Vec<&str> = spec.split(':').collect();
    assert_eq!(p.len(), 3, "output spec must be <ver>:<script_hex>:<amount>, got {spec}");
    (p[0].parse().unwrap(), hex::decode(p[1]).unwrap(), p[2].parse().unwrap())
}

fn env_or(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    let keydir = env_or("PQ_KEYDIR", "keys/tn10-vault");
    let export = env_or("PQ_EXPORT", "proof-export/tn10-vault");

    let keys = load_or_create_keys(&keydir);
    let mut pk_hashes: Vec<[u8; 32]> =
        keys.iter().map(|sk| sha256(&sk.verifying_key().encode().to_vec())).collect();
    // Loaded in sorted order already; assert rather than re-sort, so a keydir
    // written by some other tool cannot silently desynchronise index and policy.
    let sorted = {
        let mut c = pk_hashes.clone();
        c.sort();
        c
    };
    assert_eq!(pk_hashes, sorted, "key files are not in sorted pk-hash order");
    pk_hashes.dedup();
    assert_eq!(pk_hashes.len(), N as usize, "duplicate policy keys");

    let mut policy_buf = vec![0x02u8, K, N];
    for h in &pk_hashes {
        policy_buf.extend_from_slice(h);
    }
    let policy_hash = sha256(&policy_buf);
    println!("policy:        {K}-of-{N}");
    println!("policy_hash    = {}", hex::encode(policy_hash));

    // The policy hash alone is opaque: whoever consumes it cannot tell
    // whether the tier ladder or key set beside it is the one that produced
    // it. Emit the key hashes so the wallet can recompute and check.
    fs::write(
        format!("{keydir}/pk_hashes.json"),
        format!("[{}]", pk_hashes.iter().map(|h| format!("\"{}\"", hex::encode(h)))
            .collect::<Vec<_>>().join(", ")),
    )
    .unwrap();

    if env::var("PQ_MODE").as_deref() == Ok("policy") {
        let image: Vec<u8> = PQ_WALLET_GUEST_ID.iter().flat_map(|x| x.to_le_bytes()).collect();
        println!("guest image id = {}", hex::encode(&image));
        println!("(policy mode: no proof generated)");
        return;
    }

    // ---- real spend context ----
    let txid_hex = env::var("PQ_TXID").expect("PQ_TXID required");
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&hex::decode(&txid_hex).unwrap());
    let outpoint_index: u64 = env::var("PQ_INDEX").expect("PQ_INDEX required").parse().unwrap();
    let input_amount: u64 = env::var("PQ_AMOUNT").expect("PQ_AMOUNT required").parse().unwrap();
    let (out0_ver, out0_script, out0_amt) = parse_output(&env::var("PQ_OUT0").expect("PQ_OUT0 required"));
    let (out1_ver, out1_script, out1_amt) = parse_output(&env::var("PQ_OUT1").expect("PQ_OUT1 required"));

    let out0_spk = spk_bytes(out0_ver, &out0_script);
    let out1_spk = spk_bytes(out1_ver, &out1_script);
    let outpoint_index_sn = scriptnum(outpoint_index);
    let input_amount_sn = scriptnum(input_amount);
    let amt0_sn = scriptnum(out0_amt);
    let amt1_sn = scriptnum(out1_amt);

    let mut outputs_buf = Vec::new();
    outputs_buf.extend_from_slice(&sha256(&out0_spk));
    outputs_buf.extend_from_slice(&sha256(&amt0_sn));
    outputs_buf.extend_from_slice(&sha256(&out1_spk));
    outputs_buf.extend_from_slice(&sha256(&amt1_sn));
    // Layout 3 when a token leg is given. Its preimage comes from the same
    // binding::preimage_ma that prove_proposal and sign_proposal use.
    let leg: Option<TokenLeg> = env::var("PQ_TOKEN_LEG").ok().map(|path| {
        serde_json::from_str(&fs::read_to_string(&path).expect("PQ_TOKEN_LEG unreadable"))
            .expect("PQ_TOKEN_LEG is not a token leg")
    });
    let layout: u8 = if leg.is_some() { 3 } else { 1 };
    // A token spend has a second input, the token, whose KAS carrier the
    // outputs also spend; its value is not in the journal, so it is stated.
    let carrier_in: u64 = if leg.is_some() {
        env::var("PQ_TOKEN_CARRIER").expect("PQ_TOKEN_CARRIER required with PQ_TOKEN_LEG")
            .parse().unwrap()
    } else {
        0
    };
    assert!(out0_amt + out1_amt < input_amount + carrier_in, "outputs must leave a positive fee");
    let preimage = match &leg {
        Some(l) => {
            let prop: Proposal = serde_json::from_value(serde_json::json!({
                "version": 1, "scheme": SCHEME_MLDSA44,
                "policy": {"k": K, "n": N,
                           "pk_hashes": pk_hashes.iter().map(hex::encode).collect::<Vec<_>>()},
                "vault": {"image_id": "00".repeat(32), "control_id": "00".repeat(32),
                          "recovery_hash": "00".repeat(32), "recovery_lock_daa": 0},
                "spend": {"outpoint": {"txid": txid_hex.clone(), "index": outpoint_index},
                          "input_amount": input_amount,
                          "outputs": [
                              {"spk_version": out0_ver, "spk_hex": hex::encode(&out0_script), "amount": out0_amt},
                              {"spk_version": out1_ver, "spk_hex": hex::encode(&out1_script), "amount": out1_amt}]}
            }))
            .unwrap();
            assert_eq!(host::binding::policy_hash(&prop.policy), policy_hash);
            println!("token leg:     covenant {}, delivery {} (shape {})",
                     l.token_cov_id_hex, l.token_out_spk_hex, l.state_shape);
            preimage_ma(&prop, l)
        }
        None => {
            let mut p = Vec::new();
            p.push(SCHEME_MLDSA44);
            p.extend_from_slice(&policy_hash);
            p.extend_from_slice(&txid);
            p.extend_from_slice(&sha256(&outpoint_index_sn));
            p.extend_from_slice(&sha256(&input_amount_sn));
            p.extend_from_slice(&sha256(&outputs_buf));
            assert_eq!(p.len(), 161);
            p
        }
    };
    let journal_digest = sha256(&preimage);
    println!("binding:       outpoint {txid_hex}:{outpoint_index}, in {input_amount} sompi,");
    println!("               out0 {out0_amt}, out1 {out1_amt}, fee {}",
             input_amount + carrier_in - out0_amt - out1_amt);
    println!("journal_digest = {}", hex::encode(journal_digest));

    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = (0..K as usize)
        .map(|i| {
            (i as u8, keys[i].verifying_key().encode().to_vec(), host::signing::sign_hedged(&keys[i], &preimage).expect("ML-DSA signing failed (no OS randomness)").encode().to_vec())
        })
        .collect();

    let mut envb = ExecutorEnv::builder();
    envb.write(&K).unwrap()
        .write(&N).unwrap()
        .write(&pk_hashes).unwrap()
        .write(&signers).unwrap()
        .write(&layout).unwrap()  // 1 = KAS 161-byte preimage, 3 = token 257 bytes
        .write(&txid.to_vec()).unwrap()
        .write(&outpoint_index_sn).unwrap()
        .write(&input_amount_sn).unwrap()
        .write(&out0_spk).unwrap()
        .write(&amt0_sn).unwrap()
        .write(&out1_spk).unwrap()
        .write(&amt1_sn).unwrap();
    if let Some(l) = &leg {
        host::write_token_leg(&mut envb, l).unwrap_or_else(|e| panic!("token leg refused: {e}"));
    }
    let env_zk = envb.build().unwrap();

    println!("Proving {K}-of-{N} ML-DSA-44 threshold (composite STARK)...");
    let t = Instant::now();
    let receipt = default_prover().prove(env_zk, PQ_WALLET_GUEST_ELF).unwrap().receipt;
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
        host::export_tag021_fields(&export, &succinct, PQ_WALLET_GUEST_ID).unwrap();
        let ctx = format!(
            concat!(
                "{{\n  \"txid_hex\": \"{}\",\n  \"outpoint_index\": {},\n",
                "  \"input_amount\": {},\n  \"out0_ver\": {},\n  \"out0_script_hex\": \"{}\",\n",
                "  \"out0_amt\": {},\n  \"out1_ver\": {},\n  \"out1_script_hex\": \"{}\",\n",
                "  \"out1_amt\": {},\n  \"policy_hash_hex\": \"{}\",\n",
                "  \"journal_digest_hex\": \"{}\",\n  \"k\": {},\n  \"n\": {},\n",
                "  \"journal_layout\": {}\n}}\n"
            ),
            hex::encode(txid), outpoint_index, input_amount, out0_ver,
            hex::encode(&out0_script), out0_amt, out1_ver, hex::encode(&out1_script),
            out1_amt, hex::encode(policy_hash), hex::encode(journal_digest), K, N, layout
        );
        fs::write(format!("{export}/e2e_context.json"), ctx).unwrap();
        println!("  tag-0x21 fields + e2e_context.json -> {export}/");
    } else {
        println!("  DEV MODE: logic check only, no succinct fields exported");
    }
}
