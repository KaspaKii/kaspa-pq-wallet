// Prove a vault spend from a coordinator quorum-witness (proposal + collected
// ML-DSA signatures). This is the production prover path: it binds the REAL
// outpoint and outputs from the proposal and the REAL signatures from the
// signers (no synthetic context, no in-prover keygen). Emits the tag-0x21
// fields for exactly this proposal.
//
//   RISC0_DEV_MODE=1 cargo run --release --bin prove_proposal -- <witness.json> <export_dir>
//   cargo run --release --bin prove_proposal -- <witness.json> <export_dir>

use host::binding::{policy_hash, preimage, preimage_ma, scriptnum, spk_bytes, Proposal, TokenLeg};
use methods::{PQ_WALLET_GUEST_ELF, PQ_WALLET_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use serde::Deserialize;
use std::fs;

#[derive(Deserialize)]
struct SignerOut {
    index: u8,
    pk_hex: String,
    sig_hex: String,
}

#[derive(Deserialize)]
struct Witness {
    proposal: Proposal,
    signers: Vec<SignerOut>,
    /// Present only for a multi-asset token spend (journal layout 3). Absent
    /// is a plain KAS roll, journal layout 1 (AUD-30).
    token_leg: Option<TokenLeg>,
}

fn h32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).unwrap();
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    let witness_path = std::env::args().nth(1).expect("witness.json");
    let export_dir = std::env::args().nth(2).expect("export dir");
    let w: Witness = serde_json::from_str(&fs::read_to_string(&witness_path).unwrap())
        .expect("bad witness json");
    let prop: Proposal = w.proposal;

    // AUD-30: layout 3 is a token spend. preimage_ma was written and never
    // called, so no host prover could produce a token receipt and step 5 of
    // RUNBOOK-TN10-TOKEN could not be executed. The witness now carries the
    // leg, and the guest gets the template and delivery fields it needs to
    // prove token_out_spk is the authorized delivery.
    let leg: Option<TokenLeg> = w.token_leg;
    let layout: u8 = if leg.is_some() { 3 } else { 1 };
    let pre = match &leg {
        Some(l) => preimage_ma(&prop, l),
        None => preimage(&prop),
    };
    let _ph = policy_hash(&prop.policy); // validates canonical policy form

    let k = prop.policy.k;
    let n = prop.policy.n;
    let mut pk_hashes: Vec<[u8; 32]> = prop.policy.pk_hashes.iter().map(|s| h32(s)).collect();
    pk_hashes.sort();

    let mut signers: Vec<(u8, Vec<u8>, Vec<u8>)> = w
        .signers
        .iter()
        .map(|s| (s.index, hex::decode(&s.pk_hex).unwrap(), hex::decode(&s.sig_hex).unwrap()))
        .collect();
    signers.sort_by_key(|(i, _, _)| *i);
    assert_eq!(signers.len(), k as usize, "need exactly K signatures");

    // Context byte strings, exactly as the guest reads and the script pushes.
    let txid = hex::decode(&prop.spend.outpoint.txid).unwrap();
    let oidx_sn = scriptnum(prop.spend.outpoint.index as u64);
    let inamt_sn = scriptnum(prop.spend.input_amount);
    let o0 = &prop.spend.outputs[0];
    let o1 = &prop.spend.outputs[1];
    let spk0 = spk_bytes(o0.spk_version, &hex::decode(&o0.spk_hex).unwrap());
    let amt0_sn = scriptnum(o0.amount);
    let spk1 = spk_bytes(o1.spk_version, &hex::decode(&o1.spk_hex).unwrap());
    let amt1_sn = scriptnum(o1.amount);

    let mut envb = ExecutorEnv::builder();
    envb.write(&k).unwrap()
        .write(&n).unwrap()
        .write(&pk_hashes).unwrap()
        .write(&signers).unwrap()
        .write(&layout).unwrap()  // 1 = KAS 161 bytes, 3 = token 257 bytes
        .write(&txid).unwrap()
        .write(&oidx_sn).unwrap()
        .write(&inamt_sn).unwrap()
        .write(&spk0).unwrap()
        .write(&amt0_sn).unwrap()
        .write(&spk1).unwrap()
        .write(&amt1_sn).unwrap();
    if let Some(l) = &leg {
        // Guest read order for layout 3 (wallet/guest-wallet/src/main.rs).
        let cov = h32(&l.token_cov_id_hex);
        assert_ne!(cov, [0u8; 32], "token covenant id must be non-zero");
        let dest_owner = hex::decode(&l.dest_owner_hex).unwrap();
        let dest_amount_le = hex::decode(&l.dest_amount_le_hex).unwrap();
        assert_eq!(dest_owner.len(), 32, "dest owner must be 32 bytes");
        assert_eq!(dest_amount_le.len(), 8, "amount is fixed 8-byte little-endian");
        assert_eq!(l.dest_is_minter, 0, "delivery must not carry isMinter");
        assert!(l.state_shape == 1 || l.state_shape == 2, "state_shape must be 1 or 2");
        envb.write(&hex::decode(&l.token_in_spk_hex).unwrap()).unwrap()
            .write(&hex::decode(&l.token_out_spk_hex).unwrap()).unwrap()
            // Vec, not [u8; 32]: the guest reads Vec<u8>, which is length
            // prefixed, and a fixed array would silently shift every read
            // after it.
            .write(&cov.to_vec()).unwrap()
            .write(&hex::decode(&l.tmpl_prefix_hex).unwrap()).unwrap()
            .write(&hex::decode(&l.tmpl_suffix_hex).unwrap()).unwrap()
            .write(&dest_owner).unwrap()
            .write(&l.dest_id_type).unwrap()
            .write(&dest_amount_le).unwrap()
            .write(&l.dest_is_minter).unwrap()
            .write(&l.state_shape).unwrap();
    }
    let env = envb.build().unwrap();

    println!("Proving {k}-of-{n} vault spend for proposal (composite STARK)...");
    let receipt = default_prover().prove(env, PQ_WALLET_GUEST_ELF).unwrap().receipt;
    receipt.verify(PQ_WALLET_GUEST_ID).unwrap();
    assert_eq!(receipt.journal.bytes, pre, "guest journal != proposal preimage");
    println!("  committed journal == proposal preimage");

    let succinct = default_prover().compress(&ProverOpts::succinct(), &receipt).unwrap();
    succinct.verify(PQ_WALLET_GUEST_ID).unwrap();
    if succinct.inner.succinct().is_ok() {
        host::export_tag021_fields(&export_dir, &succinct, PQ_WALLET_GUEST_ID).unwrap();
        // Emit the e2e_context.json the broker/tests consume, from the proposal.
        let ctx = format!(
            concat!(
                "{{\n  \"txid_hex\": \"{}\",\n  \"outpoint_index\": {},\n",
                "  \"input_amount\": {},\n  \"out0_ver\": {},\n  \"out0_script_hex\": \"{}\",\n",
                "  \"out0_amt\": {},\n  \"out1_ver\": {},\n  \"out1_script_hex\": \"{}\",\n",
                "  \"out1_amt\": {},\n  \"policy_hash_hex\": \"{}\",\n",
                "  \"journal_digest_hex\": \"{}\",\n  \"k\": {},\n  \"n\": {}\n}}\n"
            ),
            prop.spend.outpoint.txid, prop.spend.outpoint.index, prop.spend.input_amount,
            o0.spk_version, o0.spk_hex, o0.amount, o1.spk_version, o1.spk_hex, o1.amount,
            hex::encode(host::binding::policy_hash(&prop.policy)),
            hex::encode(host::binding::sha256(&pre)), k, n
        );
        fs::write(format!("{export_dir}/e2e_context.json"), ctx).unwrap();
        println!("  exported tag-0x21 fields + e2e_context.json -> {export_dir}/");
    } else {
        println!("  DEV MODE: logic verified, no succinct fields exported");
    }
}
