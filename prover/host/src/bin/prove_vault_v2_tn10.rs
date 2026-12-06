// v2 UNVAULT proof bound to a REAL testnet-10 outpoint.
//
// Same two departures from the exercisers as prove_vault_tn10: PERSISTED
// policy keys (the vault address is a function of the policy hash, so the key
// set must exist before funding and be the same one that signs afterwards),
// and a spend context taken from the environment rather than constants.
//
// The tier ladder is also an input to the policy hash, so it is passed in
// explicitly and must match the ladder the Python side uses to build the
// staging script. Getting them out of step produces a vault whose address
// nobody can compute twice, which is a bad way to lose testnet coins.
//
// TESTNET-10 ONLY. Throwaway ML-DSA seeds on a networked machine.
//
//   PQ_MODE=policy PQ_TIERS=... cargo run --release --bin prove_vault_v2_tn10
//
//   PQ_TIERS=<max:k:delay,...>  amounts in sompi, last max may be "unbounded"
//   PQ_TXID=<hex32> PQ_INDEX=<n> PQ_AMOUNT=<sompi>
//   PQ_OUT=<ver>:<script_hex>:<amt>        the single staging output
//   PQ_VALID_FROM=<daa> PQ_VALID_UNTIL=<daa>
//   PQ_PROPOSAL_ID=<str> PQ_MEMO=<str>
//   PQ_DESTS=<spk_hex:amount,...>          the completion's destinations
//   PQ_VETO_INDEX=<k> PQ_VETO_HASHES=<hex32,...> PQ_VETO_PATH=<hex32 x10>
//     cargo run --release --bin prove_vault_v2_tn10
//
// Both modes also need the policy's staging rules (policy version 3,
// WC-RT-66/67, wallet/v2/binding.py StagingPolicy): PQ_VETO_N, PQ_VETO_M,
// PQ_VETO_TABLE_ID=<hex32>, PQ_VETO_ROOT=<hex32>,
// PQ_COLD_SPK=<version-prefixed hex>, PQ_UNVAULT_FEE_CAP, PQ_STAGING_FEE_CAP.
//
// Optional: PQ_KEYDIR (default keys/tn10-vault-v2), PQ_EXPORT (default
// proof-export/tn10-vault-v2).
//
// Offline keys (HS-1): PQ_PK_HASHES=<hex32 x N, in policy order> means the
// policy keys live on offline signers (sign_proposal sign-v2). This machine
// then reads no seed and never creates one; policy mode needs nothing more,
// and a spend proves from PQ_SIGS=<sig.json,...>, the files the signers hand
// over, each checked against this preimage before the proof starts. A set
// that fails those checks (fewer than the tier's K, a duplicate, a stranger,
// a signature over anything else) is refused with one line on stderr and
// exit code 3, and no proof is started.

use methods::{PQ_WALLET_GUEST_V2_ELF, PQ_WALLET_GUEST_V2_ID};
use ml_dsa::{Generate, Keypair, MlDsa44, Seed, SigningKey};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts};
use sha2::{Digest, Sha256};
use std::{env, fs, time::Instant};

const JOURNAL_VERSION_V2: u8 = 0x02;
const SCHEME_MLDSA44: u8 = 0x01;
const POLICY_TYPE_TIERED: u8 = 0x03;
const POLICY_VERSION_V3: u8 = 0x03;       // veto set committed (WC-RT-67)
const UNBOUNDED: u64 = (1u64 << 63) - 1;
const N: u8 = 5;
/// Signatures refused before proving (HS-1). Apart from a panic's 101, so a
/// caller can tell a refusal from a crash.
const EXIT_REFUSED: i32 = 3;

fn refuse(why: &str) -> ! {
    eprintln!("REFUSED, no proof started: {why}");
    std::process::exit(EXIT_REFUSED);
}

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
    if *out.last().unwrap() & 0x80 != 0 {
        out.push(0);
    }
    out
}

fn spk_bytes(ver: u16, script: &[u8]) -> Vec<u8> {
    let mut o = ver.to_be_bytes().to_vec();
    o.extend_from_slice(script);
    o
}

/// The policy's staging rules (WC-RT-66/67), committed by the policy hash.
struct VetoPolicy {
    n: u8,
    m: u8,
    table_id: [u8; 32],
    root: [u8; 32],
    cold_spk: Vec<u8>,
    unvault_fee_cap: u64,
    staging_fee_cap: u64,
}

fn hex32_env(name: &str) -> [u8; 32] {
    hex::decode(env::var(name).unwrap_or_else(|_| panic!("{name} required")))
        .unwrap()
        .try_into()
        .unwrap_or_else(|_| panic!("{name} must be 32 bytes"))
}

fn num_env<T: std::str::FromStr>(name: &str) -> T {
    env::var(name)
        .unwrap_or_else(|_| panic!("{name} required"))
        .parse()
        .unwrap_or_else(|_| panic!("{name} is not a number"))
}

fn veto_policy() -> VetoPolicy {
    VetoPolicy {
        n: num_env("PQ_VETO_N"),
        m: num_env("PQ_VETO_M"),
        table_id: hex32_env("PQ_VETO_TABLE_ID"),
        root: hex32_env("PQ_VETO_ROOT"),
        cold_spk: hex::decode(env::var("PQ_COLD_SPK").expect("PQ_COLD_SPK required")).unwrap(),
        unvault_fee_cap: num_env("PQ_UNVAULT_FEE_CAP"),
        staging_fee_cap: num_env("PQ_STAGING_FEE_CAP"),
    }
}

fn policy_hash(tiers: &[(u64, u8, u64)], pk_hashes: &[[u8; 32]], veto: &VetoPolicy) -> [u8; 32] {
    // WC-RT-42: fixed width. Version 3 adds the veto configuration; see
    // wallet/v2/binding.py policy_hash_v3, which this must match byte for byte.
    let mut buf = vec![POLICY_TYPE_TIERED, POLICY_VERSION_V3, pk_hashes.len() as u8, tiers.len() as u8];
    for &(m, k, d) in tiers {
        buf.extend_from_slice(&m.to_be_bytes());
        buf.push(k);
        buf.extend_from_slice(&d.to_be_bytes());
    }
    for h in pk_hashes {
        buf.extend_from_slice(h);
    }
    buf.push(veto.n);
    buf.push(veto.m);
    buf.extend_from_slice(&veto.table_id);
    buf.extend_from_slice(&veto.root);
    buf.extend_from_slice(&sha256(&veto.cold_spk));
    buf.extend_from_slice(&veto.unvault_fee_cap.to_be_bytes());
    buf.extend_from_slice(&veto.staging_fee_cap.to_be_bytes());
    sha256(&buf)
}

/// WC-RT-46: validate the ladder here too. This binary can print a policy
/// hash and exit, and that hash becomes an address that gets funded, so an
/// invalid ladder minted here produces a vault every later proof panics on.
fn validate_tiers(tiers: &[(u64, u8, u64)], n: u8) {
    assert!(!tiers.is_empty() && tiers.len() <= 8, "need 1..8 tiers");
    assert!(tiers.last().unwrap().0 == UNBOUNDED, "the top tier must be unbounded");
    for (i, &(max_amount, k, delay)) in tiers.iter().enumerate() {
        assert!(k >= 1 && k <= n, "tier K must be within 1..N");
        if i > 0 {
            let (pm, pk, pd) = tiers[i - 1];
            assert!(max_amount > pm, "tier thresholds must strictly ascend");
            assert!(k >= pk, "tier K must not decrease as amounts rise");
            assert!(delay >= pd, "tier delay must not decrease as amounts rise");
        }
    }
}

fn parse_tiers(spec: &str) -> Vec<(u64, u8, u64)> {
    spec.split(',')
        .map(|t| {
            let p: Vec<&str> = t.split(':').collect();
            assert_eq!(p.len(), 3, "tier must be <max>:<k>:<delay>, got {t}");
            let max = if p[0] == "unbounded" { UNBOUNDED } else { p[0].parse().unwrap() };
            (max, p[1].parse().unwrap(), p[2].parse().unwrap())
        })
        .collect()
}

fn seed_path(dir: &str, i: usize) -> String {
    format!("{dir}/signer{i}.seed")
}

fn load_or_create_keys(dir: &str) -> Vec<SigningKey<MlDsa44>> {
    if fs::metadata(seed_path(dir, 0)).is_err() {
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

fn env_or(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    let keydir = env_or("PQ_KEYDIR", "keys/tn10-vault-v2");
    let export = env_or("PQ_EXPORT", "proof-export/tn10-vault-v2");
    let tiers = parse_tiers(&env::var("PQ_TIERS").expect("PQ_TIERS required"));
    validate_tiers(&tiers, N);

    let offline = env::var("PQ_PK_HASHES").ok();
    assert!(offline.is_some() || env::var("PQ_SIGS").is_err(),
            "PQ_SIGS needs PQ_PK_HASHES: signatures from offline signers mean no seeds here");
    let keys = if offline.is_some() { Vec::new() } else { load_or_create_keys(&keydir) };
    let pk_hashes: Vec<[u8; 32]> = match &offline {
        Some(list) => host::v2::parse_hex32_list(list, "PQ_PK_HASHES").unwrap_or_else(|e| panic!("{e}")),
        None => keys.iter().map(|sk| sha256(&sk.verifying_key().encode().to_vec())).collect(),
    };
    assert_eq!(pk_hashes.len(), N as usize, "the policy has {N} keys");
    let sorted = {
        let mut c = pk_hashes.clone();
        c.sort();
        c
    };
    assert_eq!(pk_hashes, sorted, "key files are not in sorted pk-hash order");

    let veto = veto_policy();
    let ph = policy_hash(&tiers, &pk_hashes, &veto);
    println!("tiers:         {tiers:?}");
    println!("policy_hash    = {}", hex::encode(ph));

    // The policy hash alone is opaque: whoever consumes it cannot tell
    // whether the tier ladder or key set beside it is the one that produced
    // it. Emit the key hashes so the wallet can recompute and check. With
    // offline keys the wallet supplied them, and there is no keydir.
    if offline.is_none() {
        fs::write(
            format!("{keydir}/pk_hashes.json"),
            format!("[{}]", pk_hashes.iter().map(|h| format!("\"{}\"", hex::encode(h)))
                .collect::<Vec<_>>().join(", ")),
        )
        .unwrap();
    }

    if env::var("PQ_MODE").as_deref() == Ok("policy") {
        let image: Vec<u8> = PQ_WALLET_GUEST_V2_ID.iter().flat_map(|x| x.to_le_bytes()).collect();
        println!("guest image id = {}", hex::encode(&image));
        println!("(policy mode: no proof generated)");
        return;
    }

    // ---- the real UNVAULT context ----
    let txid_hex = env::var("PQ_TXID").expect("PQ_TXID required");
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&hex::decode(&txid_hex).unwrap());
    let index: u64 = env::var("PQ_INDEX").unwrap().parse().unwrap();
    let amount: u64 = env::var("PQ_AMOUNT").unwrap().parse().unwrap();
    let out = env::var("PQ_OUT").expect("PQ_OUT required");
    let op: Vec<&str> = out.split(':').collect();
    let (out_ver, out_script, out_amt): (u16, Vec<u8>, u64) =
        (op[0].parse().unwrap(), hex::decode(op[1]).unwrap(), op[2].parse().unwrap());
    let valid_from: u64 = env::var("PQ_VALID_FROM").unwrap().parse().unwrap();
    let valid_until: u64 = env::var("PQ_VALID_UNTIL").unwrap().parse().unwrap();
    let proposal_id = env::var("PQ_PROPOSAL_ID").expect("PQ_PROPOSAL_ID required");
    // The staging script the tier and veto set define. The guest rebuilds it,
    // deriving the destinations digest itself from the destinations.
    let dests: Vec<(Vec<u8>, u64)> = env::var("PQ_DESTS")
        .expect("PQ_DESTS required")
        .split(',')
        .map(|d| {
            let (spk, amt) = d.rsplit_once(':').expect("PQ_DESTS entries are spk_hex:amount");
            (hex::decode(spk).unwrap(), amt.parse().unwrap())
        })
        .collect();
    // WC-RT-67: this staging's row of the policy's veto table, and its path.
    let veto_index: u32 = env::var("PQ_VETO_INDEX").expect("PQ_VETO_INDEX required").parse().unwrap();
    let hex32_list = |name: &str| -> Vec<[u8; 32]> {
        env::var(name)
            .unwrap_or_else(|_| panic!("{name} required"))
            .split(',')
            .map(|h| hex::decode(h).unwrap().try_into().expect("32-byte hash expected"))
            .collect()
    };
    let veto_hashes = hex32_list("PQ_VETO_HASHES");
    let veto_path = hex32_list("PQ_VETO_PATH");
    let memo = env_or("PQ_MEMO", "");

    // context_digest = SHA256(SHA256(proposal_id) || SHA256(memo)), matching
    // wallet/v2/binding.py. The guest treats it as opaque, so if these two
    // disagree nothing fails until the on-chain reconstruction, which is a
    // miserable place to find out.
    let ctx: [u8; 32] = {
        let mut b = Vec::new();
        b.extend_from_slice(&sha256(proposal_id.as_bytes()));
        b.extend_from_slice(&sha256(memo.as_bytes()));
        sha256(&b)
    };

    let inputs: Vec<([u8; 32], u64, u64)> = vec![(txid, index, amount)];
    let out_spk = spk_bytes(out_ver, &out_script);
    let outputs: Vec<(Vec<u8>, u64)> = vec![(out_spk.clone(), out_amt)];
    let total_in = amount;
    // X12 (extended TN10 pass): these reached the guest, whose refusal came
    // back as a host panic (exit 101). Refuse them here, before any proof.
    if out_amt >= total_in {
        refuse("the staging output must leave a positive fee");
    }
    if total_in - out_amt > veto.unvault_fee_cap {
        refuse(&format!("the unvault fee of {} sompi exceeds the policy's cap of {} sompi",
                        total_in - out_amt, veto.unvault_fee_cap));
    }

    let mut ib = scriptnum(inputs.len() as u64);
    for &(t, i, a) in &inputs {
        ib.extend_from_slice(&t);
        ib.extend_from_slice(&sha256(&scriptnum(i)));
        ib.extend_from_slice(&sha256(&scriptnum(a)));
    }
    let mut ob = scriptnum(outputs.len() as u64);
    for (spk, amt) in &outputs {
        ob.extend_from_slice(&sha256(spk));
        ob.extend_from_slice(&sha256(&scriptnum(*amt)));
    }
    let mut pre = Vec::with_capacity(226);
    pre.push(JOURNAL_VERSION_V2);
    pre.push(SCHEME_MLDSA44);
    pre.extend_from_slice(&ph);
    pre.extend_from_slice(&sha256(&ib));
    pre.extend_from_slice(&sha256(&scriptnum(total_in)));
    pre.extend_from_slice(&sha256(&ob));
    pre.extend_from_slice(&sha256(&scriptnum(valid_from)));
    pre.extend_from_slice(&sha256(&scriptnum(valid_until)));
    pre.extend_from_slice(&ctx);
    assert_eq!(pre.len(), 226);
    let journal_digest = sha256(&pre);

    // The guest selects the tier from the amount ITSELF and enforces the
    // quorum, so signing with more keys than needed is fine and signing with
    // fewer is rejected inside the zkVM. Sign with exactly what this amount
    // demands, so a mis-sized ladder fails here rather than silently.
    let required_k = tiers.iter().find(|&&(m, _, _)| total_in <= m).expect("no tier covers this amount").1;
    println!("amount {total_in} selects K={required_k}");
    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = if offline.is_some() {
        let files = env::var("PQ_SIGS").expect("PQ_SIGS required: with PQ_PK_HASHES the signatures come from the offline signers");
        let texts: Vec<String> = files.split(',')
            .map(|f| fs::read_to_string(f.trim()).unwrap_or_else(|e| panic!("{f}: {e}")))
            .collect();
        host::v2::collect_signatures(&texts, &pk_hashes, &pre, required_k)
            .unwrap_or_else(|e| refuse(&e))
    } else {
        (0..required_k as usize)
            .map(|i| (i as u8, keys[i].verifying_key().encode().to_vec(), host::signing::sign_hedged(&keys[i], &pre).expect("ML-DSA signing failed (no OS randomness)").encode().to_vec()))
            .collect()
    };
    println!("journal_digest = {}", hex::encode(journal_digest));

    let env_zk = ExecutorEnv::builder()
        .write(&tiers).unwrap()
        .write(&pk_hashes).unwrap()
        // WC-RT-66/67: the policy's veto configuration, folded into its hash
        .write(&veto.n).unwrap()
        .write(&veto.m).unwrap()
        .write(&veto.table_id).unwrap()
        .write(&veto.root).unwrap()
        .write(&veto.cold_spk).unwrap()
        .write(&veto.unvault_fee_cap).unwrap()
        .write(&veto.staging_fee_cap).unwrap()
        .write(&inputs).unwrap()
        .write(&outputs).unwrap()
        .write(&valid_from).unwrap()
        .write(&valid_until).unwrap()
        .write(&ctx).unwrap()
        // WC-RT-59: the staging script's components, so the guest can rebuild
        // it and refuse an output that is not the P2SH of exactly that script.
        .write(&dests).unwrap()
        .write(&veto_index).unwrap()
        .write(&veto_hashes).unwrap()
        .write(&veto_path).unwrap()
        .write(&signers).unwrap()
        .build()
        .unwrap();

    println!("Proving tiered {required_k}-of-{N} ML-DSA-44 (composite STARK)...");
    let t = Instant::now();
    let receipt = default_prover().prove(env_zk, PQ_WALLET_GUEST_V2_ELF).unwrap().receipt;
    println!("  composite: {:.1}s", t.elapsed().as_secs_f64());
    receipt.verify(PQ_WALLET_GUEST_V2_ID).unwrap();
    assert_eq!(receipt.journal.bytes, pre, "guest journal != host preimage");
    println!("  committed journal == host preimage");

    println!("Compressing to succinct...");
    let t = Instant::now();
    let succinct = default_prover().compress(&ProverOpts::succinct(), &receipt).unwrap();
    println!("  succinct: {:.1}s", t.elapsed().as_secs_f64());
    succinct.verify(PQ_WALLET_GUEST_V2_ID).unwrap();

    if succinct.inner.succinct().is_ok() {
        host::export_tag021_fields(&export, &succinct, PQ_WALLET_GUEST_V2_ID).unwrap();
        let ctx_json = format!(
            concat!(
                "{{\n  \"txid_hex\": \"{}\",\n  \"outpoint_index\": {},\n",
                "  \"input_amount\": {},\n  \"staging_ver\": {},\n",
                "  \"staging_script_hex\": \"{}\",\n  \"staging_amt\": {},\n",
                "  \"valid_from\": {},\n  \"valid_until\": {},\n",
                "  \"proposal_id\": \"{}\",\n  \"memo\": \"{}\",\n",
                "  \"context_digest_hex\": \"{}\",\n  \"policy_hash_hex\": \"{}\",\n",
                "  \"journal_digest_hex\": \"{}\",\n  \"k\": {},\n  \"n\": {}\n}}\n"
            ),
            hex::encode(txid), index, amount, out_ver, hex::encode(&out_script), out_amt,
            valid_from, valid_until, proposal_id, memo, hex::encode(ctx),
            hex::encode(ph), hex::encode(journal_digest), required_k, N
        );
        fs::write(format!("{export}/v2_context.json"), ctx_json).unwrap();
        println!("  tag-0x21 fields + v2_context.json -> {export}/");
    } else {
        println!("  DEV MODE: logic check only, no succinct fields exported");
    }
}
