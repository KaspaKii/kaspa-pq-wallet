// Offline ML-DSA-44 vault signer + test keygen.
//
// A policy officer runs this air-gapped. It INDEPENDENTLY reconstructs the
// 161-byte binding preimage from the SpendProposal (it does not trust a
// preimage handed to it), prints a human-readable review of exactly what is
// authorized, and signs the preimage with the officer's ML-DSA-44 key. Output
// is (index, pk, signature), all public-equivalent; no key material leaves.
//
// TEST KEYS ONLY here: `keygen` writes throwaway 32-byte SEEDS (FIPS-204
// KeyGen_internal seeds) for the pipeline demo. A production signer loads the
// officer's real offline seed. We persist the seed, not the expanded key.
//
//   keygen: cargo run --release --bin sign_proposal -- keygen <N> <outdir>
//   sign:   cargo run --release --bin sign_proposal -- sign <proposal.json> \
//               <signer_index> <keydir> <out_sig.json>

use ml_dsa::{EncodedVerifyingKey, Generate, Keypair, MlDsa44, Seed, Signature, Signer,
             SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs;

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

fn seed_path(dir: &str, i: usize) -> String {
    format!("{dir}/signer{i}.seed")
}
fn pk_path(dir: &str, i: usize) -> String {
    format!("{dir}/signer{i}.pk")
}

fn keygen(n: usize, outdir: &str) {
    fs::create_dir_all(outdir).unwrap();
    // Generate, then write files in SORTED pk-hash order so that file index i
    // equals the signer's position in the sorted policy (what the proposal's
    // signer index refers to). No pk-hash collisions in practice.
    let mut keys: Vec<([u8; 32], Vec<u8>, String)> = Vec::new();
    for _ in 0..n {
        let sk = SigningKey::<MlDsa44>::generate();
        let seed = hex::encode(sk.to_seed().as_slice());
        let pk: Vec<u8> = sk.verifying_key().encode().to_vec();
        keys.push((sha256(&pk), pk, seed));
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hs: Vec<[u8; 32]> = Vec::new();
    for (i, (h, pk, seed)) in keys.iter().enumerate() {
        fs::write(seed_path(outdir, i), seed).unwrap();
        fs::write(pk_path(outdir, i), hex::encode(pk)).unwrap();
        hs.push(*h);
    }
    println!("pk_hashes (sorted, for the proposal policy):");
    println!("[{}]", hs.iter().map(|h| format!("\"{}\"", hex::encode(h)))
        .collect::<Vec<_>>().join(", "));
    println!("wrote {n} test key seeds to {outdir}/ (signer<i>.seed / .pk)");
}

fn load_sk(dir: &str, i: usize) -> SigningKey<MlDsa44> {
    let bytes = hex::decode(fs::read_to_string(seed_path(dir, i)).unwrap().trim()).unwrap();
    let mut seed = Seed::default();
    seed.copy_from_slice(&bytes);
    SigningKey::<MlDsa44>::from_seed(&seed)
}

fn sign(proposal_path: &str, index: usize, keydir: &str, out_path: &str) {
    let text = fs::read_to_string(proposal_path).unwrap();
    // Accept either a bare proposal or a witness carrying a token leg. A
    // token spend is authorized over the layout 3 preimage, so signing the
    // KAS preimage would commit to bytes the guest never commits
    // (AUD-30).
    let v: serde_json::Value = serde_json::from_str(&text).expect("bad proposal json");
    let prop: host::binding::Proposal =
        serde_json::from_value(v.get("proposal").cloned().unwrap_or(v.clone()))
            .expect("bad proposal json");
    let leg: Option<host::binding::TokenLeg> =
        v.get("token_leg").cloned().map(|l| serde_json::from_value(l).expect("bad token_leg"));
    let preimage = match &leg {
        Some(l) => host::binding::preimage_ma(&prop, l),
        None => host::binding::preimage(&prop),
    };

    let ph = host::binding::policy_hash(&prop.policy);
    println!("================ VAULT SPEND AUTHORIZATION ================");
    println!("policy:         {}-of-{}", prop.policy.k, prop.policy.n);
    println!("policy hash:    {}", hex::encode(ph));
    println!("journal layout: {}", if leg.is_some() { "3 (token, 257 bytes)" } else { "1 (KAS, 161 bytes)" });
    println!("spending UTXO:  {}:{}", prop.spend.outpoint.txid, prop.spend.outpoint.index);
    println!("input amount:   {} sompi", prop.spend.input_amount);
    if let Some(l) = &leg {
        println!("token delivery: out {}", &l.token_out_spk_hex[..l.token_out_spk_hex.len().min(20)]);
        println!("token cov id:   {}", &l.token_cov_id_hex[..l.token_cov_id_hex.len().min(16)]);
    }
    let mut total = 0u64;
    for (i, o) in prop.spend.outputs.iter().enumerate() {
        println!("  output {i}:      {} sompi  spk[v{}] {}", o.amount, o.spk_version,
                 &o.spk_hex[..o.spk_hex.len().min(20)]);
        total += o.amount;
    }
    println!("fee:            {} sompi", prop.spend.input_amount - total);
    println!("journal digest: {}", hex::encode(sha256(&preimage)));
    println!("signer index:   {index}");
    println!("==========================================================");

    let sk = load_sk(keydir, index);
    let pk: Vec<u8> = sk.verifying_key().encode().to_vec();

    // This signer's pk MUST be the policy entry at `index` (sorted order).
    let mut hs: Vec<[u8; 32]> = prop.policy.pk_hashes.iter()
        .map(|s| { let v = hex::decode(s).unwrap(); let mut a = [0u8; 32]; a.copy_from_slice(&v); a })
        .collect();
    hs.sort();
    assert_eq!(sha256(&pk), hs[index], "this key is not policy entry #{index}");

    let sig: Vec<u8> = sk.sign(&preimage).encode().to_vec();
    let vk = VerifyingKey::<MlDsa44>::decode(
        &EncodedVerifyingKey::<MlDsa44>::try_from(pk.as_slice()).unwrap());
    let sg = Signature::<MlDsa44>::try_from(sig.as_slice()).unwrap();
    vk.verify(&preimage, &sg).expect("local verify failed");

    let out = format!(
        "{{\n  \"index\": {index},\n  \"pk_hex\": \"{}\",\n  \"sig_hex\": \"{}\"\n}}\n",
        hex::encode(&pk), hex::encode(&sig));
    fs::write(out_path, out).unwrap();
    println!("signed. wrote {out_path}");
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("keygen") => keygen(a[2].parse().unwrap(), &a[3]),
        Some("sign") => sign(&a[2], a[3].parse().unwrap(), &a[4], &a[5]),
        _ => {
            eprintln!("usage:\n  sign_proposal keygen <N> <outdir>\n  sign_proposal sign <proposal.json> <index> <keydir> <out_sig.json>");
            std::process::exit(2);
        }
    }
}
