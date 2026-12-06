//! v2 UNVAULT, host side, for the offline signer (HS-1).
//!
//! The v2 guest (methods/guest-wallet-v2) is the authority. This module
//! repeats its checks so an offline signer refuses a bad request before it
//! signs, instead of the prover failing after a 19-minute proof, and so the
//! signer can tell a human exactly what the signature authorizes.
//!
//! The one check the guest cannot make for the signer: the 226-byte
//! preimage carries only the HASH of the staging output, and the guest
//! rebuilds the staging script from destinations the coordinator supplies.
//! A coordinator could show signers one set of destinations and stage
//! another. `check` rebuilds the staging script from the destinations it is
//! about to display and refuses unless the output is its P2SH, so what the
//! review shows is what the signature commits to.
//!
//! The request is the prover's environment as JSON (wallet/v2/tn10.py
//! `prover_env`) plus PQ_PK_HASHES: one list of variables, kept in one place.
//! It holds nothing secret. Veto hashes and the veto path end up on chain in
//! the staging script; veto seeds and recovery secrets are never in it.
//!
//! host/tests/v2_offline.rs executes the real guest on what this module
//! builds, so a divergence from the guest fails a test, not a spend.
//!
//! Copyright (c) 2026 KiiLabs.

use crate::binding::{scriptnum, sha256, spk_bytes};
use crate::signing::sign_hedged;
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa44, Signature, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeMap;
use std::str::FromStr;

pub const JOURNAL_VERSION_V2: u8 = 0x02;
pub const SCHEME_MLDSA44: u8 = 0x01;
pub const POLICY_TYPE_TIERED: u8 = 0x03;
pub const POLICY_VERSION_V3: u8 = 0x03;
pub const JOURNAL_LEN_V2: usize = 226;
pub const UNBOUNDED: u64 = (1u64 << 63) - 1;
// The guest's bounds, repeated so a request the guest would refuse is
// refused here first.
const MAX_POLICY_KEYS: usize = 16;
const MAX_TIERS: usize = 8;
const MAX_VETOERS: usize = 16;
const VETO_TABLE_DEPTH: usize = 10;
const VETO_TABLE_SIZE: u32 = 1 << VETO_TABLE_DEPTH;
const MIN_UNVAULT_FEE_CAP: u64 = 100_000_000;
const MAX_UNVAULT_FEE_CAP: u64 = 10_000_000_000;
const MIN_STAGING_FEE_CAP: u64 = 10_000_000;
const MAX_STAGING_FEE_CAP: u64 = 1_000_000_000;

/// (index, public key, signature), as the guest reads its quorum.
pub type Signer = (u8, Vec<u8>, Vec<u8>);

/// A policy-3 v2 policy: what its hash commits.
#[derive(Clone, Debug)]
pub struct Policy {
    pub tiers: Vec<(u64, u8, u64)>,
    pub pk_hashes: Vec<[u8; 32]>,
    pub veto_n: u8,
    pub veto_m: u8,
    pub table_id: [u8; 32],
    pub veto_root: [u8; 32],
    pub cold_spk: Vec<u8>,
    pub unvault_fee_cap: u64,
    pub staging_fee_cap: u64,
}

/// One UNVAULT: the vault UTXO, the staging output and what staging pays.
#[derive(Clone, Debug)]
pub struct Unvault {
    pub txid: [u8; 32],
    pub index: u64,
    pub amount: u64,
    /// version-prefixed, as the guest compares it
    pub out_spk: Vec<u8>,
    pub out_amount: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub proposal_id: String,
    pub memo: String,
    pub dests: Vec<(Vec<u8>, u64)>,
    pub veto_index: u32,
    pub veto_hashes: Vec<[u8; 32]>,
    pub veto_path: Vec<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct Request {
    pub policy: Policy,
    pub unvault: Unvault,
}

/// What `check` derives. Everything a signer is shown comes from here or
/// from the request it was checked against.
#[derive(Clone, Debug)]
pub struct Checked {
    pub policy_hash: [u8; 32],
    pub preimage: Vec<u8>,
    pub required_k: u8,
    pub delay_blocks: u64,
    pub unvault_fee: u64,
    pub completion_fee: u64,
}

// ------------------------------------------------------------------ parse

fn get<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, String> {
    m.get(k).map(|s| s.as_str()).ok_or_else(|| format!("{k} missing"))
}

fn num<T: FromStr>(s: &str, k: &str) -> Result<T, String> {
    s.trim().parse().map_err(|_| format!("{k} is not a number: {s:?}"))
}

fn hex_bytes(s: &str, k: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.trim()).map_err(|_| format!("{k} is not hex"))
}

fn hex32(s: &str, k: &str) -> Result<[u8; 32], String> {
    hex_bytes(s, k)?.try_into().map_err(|_| format!("{k} must hold 32-byte values"))
}

fn hex32_list(m: &BTreeMap<String, String>, k: &str) -> Result<Vec<[u8; 32]>, String> {
    get(m, k)?.split(',').map(|h| hex32(h, k)).collect()
}

/// PQ_PK_HASHES, PQ_VETO_HASHES, PQ_VETO_PATH: comma-separated 32-byte hex.
pub fn parse_hex32_list(s: &str, what: &str) -> Result<Vec<[u8; 32]>, String> {
    s.split(',').map(|h| hex32(h, what)).collect()
}

/// PQ_TIERS: `<max>:<k>:<delay>,...`, the last max may be `unbounded`.
pub fn parse_tiers(spec: &str) -> Result<Vec<(u64, u8, u64)>, String> {
    spec.split(',')
        .map(|t| {
            let p: Vec<&str> = t.split(':').collect();
            if p.len() != 3 {
                return Err(format!("tier must be <max>:<k>:<delay>, got {t:?}"));
            }
            let max = if p[0] == "unbounded" { UNBOUNDED } else { num(p[0], "PQ_TIERS")? };
            Ok((max, num(p[1], "PQ_TIERS")?, num(p[2], "PQ_TIERS")?))
        })
        .collect()
}

impl Request {
    /// From the prover's variables (PQ_TIERS, PQ_OUT, PQ_DESTS, ...).
    pub fn from_map(m: &BTreeMap<String, String>) -> Result<Self, String> {
        let policy = Policy {
            tiers: parse_tiers(get(m, "PQ_TIERS")?)?,
            pk_hashes: hex32_list(m, "PQ_PK_HASHES")?,
            veto_n: num(get(m, "PQ_VETO_N")?, "PQ_VETO_N")?,
            veto_m: num(get(m, "PQ_VETO_M")?, "PQ_VETO_M")?,
            table_id: hex32(get(m, "PQ_VETO_TABLE_ID")?, "PQ_VETO_TABLE_ID")?,
            veto_root: hex32(get(m, "PQ_VETO_ROOT")?, "PQ_VETO_ROOT")?,
            cold_spk: hex_bytes(get(m, "PQ_COLD_SPK")?, "PQ_COLD_SPK")?,
            unvault_fee_cap: num(get(m, "PQ_UNVAULT_FEE_CAP")?, "PQ_UNVAULT_FEE_CAP")?,
            staging_fee_cap: num(get(m, "PQ_STAGING_FEE_CAP")?, "PQ_STAGING_FEE_CAP")?,
        };
        let out: Vec<&str> = get(m, "PQ_OUT")?.split(':').collect();
        if out.len() != 3 {
            return Err("PQ_OUT must be <ver>:<script_hex>:<amount>".into());
        }
        let dests = get(m, "PQ_DESTS")?
            .split(',')
            .map(|d| {
                let (spk, amt) = d.rsplit_once(':').ok_or("PQ_DESTS entries are <spk_hex>:<amount>")?;
                Ok((hex_bytes(spk, "PQ_DESTS")?, num(amt, "PQ_DESTS")?))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let unvault = Unvault {
            txid: hex32(get(m, "PQ_TXID")?, "PQ_TXID")?,
            index: num(get(m, "PQ_INDEX")?, "PQ_INDEX")?,
            amount: num(get(m, "PQ_AMOUNT")?, "PQ_AMOUNT")?,
            out_spk: spk_bytes(num(out[0], "PQ_OUT")?, &hex_bytes(out[1], "PQ_OUT")?),
            out_amount: num(out[2], "PQ_OUT")?,
            valid_from: num(get(m, "PQ_VALID_FROM")?, "PQ_VALID_FROM")?,
            valid_until: num(get(m, "PQ_VALID_UNTIL")?, "PQ_VALID_UNTIL")?,
            proposal_id: get(m, "PQ_PROPOSAL_ID")?.to_string(),
            memo: m.get("PQ_MEMO").cloned().unwrap_or_default(),
            dests,
            veto_index: num(get(m, "PQ_VETO_INDEX")?, "PQ_VETO_INDEX")?,
            veto_hashes: hex32_list(m, "PQ_VETO_HASHES")?,
            veto_path: hex32_list(m, "PQ_VETO_PATH")?,
        };
        Ok(Request { policy, unvault })
    }

    /// From a sign request file: one JSON object of string values.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("request is not JSON: {e}"))?;
        let obj = v.as_object().ok_or("request must be a JSON object")?;
        let mut m = BTreeMap::new();
        for (k, val) in obj {
            let s = val.as_str().ok_or_else(|| format!("{k} must be a string"))?;
            m.insert(k.clone(), s.to_string());
        }
        Self::from_map(&m)
    }
}

// ---------------------------------------------------------------- binding

/// wallet/v2/binding.py policy_hash_v3, fixed width (WC-RT-42).
pub fn policy_hash(p: &Policy) -> [u8; 32] {
    let mut buf = vec![POLICY_TYPE_TIERED, POLICY_VERSION_V3, p.pk_hashes.len() as u8, p.tiers.len() as u8];
    for &(m, k, d) in &p.tiers {
        buf.extend_from_slice(&m.to_be_bytes());
        buf.push(k);
        buf.extend_from_slice(&d.to_be_bytes());
    }
    for h in &p.pk_hashes {
        buf.extend_from_slice(h);
    }
    buf.push(p.veto_n);
    buf.push(p.veto_m);
    buf.extend_from_slice(&p.table_id);
    buf.extend_from_slice(&p.veto_root);
    buf.extend_from_slice(&sha256(&p.cold_spk));
    buf.extend_from_slice(&p.unvault_fee_cap.to_be_bytes());
    buf.extend_from_slice(&p.staging_fee_cap.to_be_bytes());
    sha256(&buf)
}

/// SHA256(SHA256(proposal_id) || SHA256(memo)), as wallet/v2/binding.py.
pub fn context_digest(proposal_id: &str, memo: &str) -> [u8; 32] {
    let mut b = Vec::with_capacity(64);
    b.extend_from_slice(&sha256(proposal_id.as_bytes()));
    b.extend_from_slice(&sha256(memo.as_bytes()));
    sha256(&b)
}

/// The 226-byte v2 binding preimage the guest commits as its journal.
pub fn preimage(policy_hash: &[u8; 32], u: &Unvault) -> Vec<u8> {
    let mut ib = scriptnum(1);
    ib.extend_from_slice(&u.txid);
    ib.extend_from_slice(&sha256(&scriptnum(u.index)));
    ib.extend_from_slice(&sha256(&scriptnum(u.amount)));
    let mut ob = scriptnum(1);
    ob.extend_from_slice(&sha256(&u.out_spk));
    ob.extend_from_slice(&sha256(&scriptnum(u.out_amount)));
    let mut pre = Vec::with_capacity(JOURNAL_LEN_V2);
    pre.push(JOURNAL_VERSION_V2);
    pre.push(SCHEME_MLDSA44);
    pre.extend_from_slice(policy_hash);
    pre.extend_from_slice(&sha256(&ib));
    pre.extend_from_slice(&sha256(&scriptnum(u.amount)));
    pre.extend_from_slice(&sha256(&ob));
    pre.extend_from_slice(&sha256(&scriptnum(u.valid_from)));
    pre.extend_from_slice(&sha256(&scriptnum(u.valid_until)));
    pre.extend_from_slice(&context_digest(&u.proposal_id, &u.memo));
    pre
}

/// The tier an amount selects: (K, delay blocks). The first tier whose max
/// covers it, as the guest selects.
pub fn tier_for(tiers: &[(u64, u8, u64)], amount: u64) -> Option<(u8, u64)> {
    tiers.iter().find(|&&(m, _, _)| amount <= m).map(|&(_, k, d)| (k, d))
}

// ----------------------------------------------------------------- script
// A port of the guest's staging_script and helpers (themselves a port of
// wallet/v2/scripts.py). Any divergence builds a different P2SH, which
// refuses an honest request: it fails closed, and v2_offline catches it.
const OP_0: u8 = 0x00;
const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_VERIFY: u8 = 0x69;
const OP_TOALTSTACK: u8 = 0x6B;
const OP_FROMALTSTACK: u8 = 0x6C;
const OP_CAT: u8 = 0x7E;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_ADD: u8 = 0x93;
const OP_NUMEQUALVERIFY: u8 = 0x9D;
const OP_GREATERTHANOREQUAL: u8 = 0xA2;
const OP_SHA256: u8 = 0xA8;
const OP_BLAKE2B: u8 = 0xAA;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xB0;
const OP_TX_INPUT_COUNT: u8 = 0xB3;
const OP_TX_OUTPUT_COUNT: u8 = 0xB4;
const OP_TX_INPUT_INDEX: u8 = 0xB9;
const OP_TX_INPUT_AMOUNT: u8 = 0xBE;
const OP_TX_INPUT_DAA_SCORE: u8 = 0xC0;
const OP_TX_OUTPUT_AMOUNT: u8 = 0xC2;
const OP_TX_OUTPUT_SPK: u8 = 0xC3;

fn push_data(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n < 0x4c {
        out.push(n as u8);
    } else if n <= 0xff {
        out.push(0x4c);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0x4d);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(0x4e);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// A small number is a one-byte DATA push, not OP_1..OP_16 (pqvault.push_number).
fn push_number(out: &mut Vec<u8>, v: u64) {
    if v == 0 {
        out.push(OP_0);
    } else {
        push_data(out, &scriptnum(v));
    }
}

fn outputs_digest_fragment(out: &mut Vec<u8>, count: u64) {
    push_data(out, &scriptnum(count));
    for i in 0..count {
        push_number(out, i);
        out.push(OP_TX_OUTPUT_SPK);
        out.push(OP_SHA256);
        out.push(OP_CAT);
        push_number(out, i);
        out.push(OP_TX_OUTPUT_AMOUNT);
        out.push(OP_SHA256);
        out.push(OP_CAT);
    }
    out.push(OP_SHA256);
}

fn m_of_n_secret_check(out: &mut Vec<u8>, hashes: &[[u8; 32]], m: u8) {
    for h in hashes {
        out.push(OP_IF);
        out.push(OP_SIZE);
        push_number(out, 32);
        out.push(OP_NUMEQUALVERIFY);
        out.push(OP_SHA256);
        push_data(out, h);
        out.push(OP_EQUALVERIFY);
        push_number(out, 1);
        out.push(OP_ELSE);
        push_number(out, 0);
        out.push(OP_ENDIF);
        out.push(OP_TOALTSTACK);
    }
    out.push(OP_FROMALTSTACK);
    for _ in 0..hashes.len() - 1 {
        out.push(OP_FROMALTSTACK);
        out.push(OP_ADD);
    }
    push_number(out, m as u64);
    out.push(OP_GREATERTHANOREQUAL);
    out.push(OP_VERIFY);
}

fn output_binding(out: &mut Vec<u8>, spk: &[u8], max_fee: u64) {
    out.push(OP_TX_INPUT_COUNT);
    push_number(out, 1);
    out.push(OP_NUMEQUALVERIFY);
    out.push(OP_TX_OUTPUT_COUNT);
    push_number(out, 1);
    out.push(OP_NUMEQUALVERIFY);
    push_number(out, 0);
    out.push(OP_TX_OUTPUT_SPK);
    push_data(out, spk);
    out.push(OP_EQUALVERIFY);
    push_number(out, 0);
    out.push(OP_TX_OUTPUT_AMOUNT);
    push_number(out, max_fee);
    out.push(OP_ADD);
    out.push(OP_TX_INPUT_INDEX);
    out.push(OP_TX_INPUT_AMOUNT);
    out.push(OP_GREATERTHANOREQUAL);
    out.push(OP_VERIFY);
}

fn staging_script(
    dest_digest: &[u8],
    dest_count: u64,
    delay_blocks: u64,
    veto_hashes: &[[u8; 32]],
    veto_m: u8,
    cold_spk: &[u8],
    veto_max_fee: u64,
) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(OP_IF);
    // COMPLETE: keyless, one input, only `delay` blocks after the staging UTXO
    s.push(OP_TX_INPUT_COUNT);
    push_number(&mut s, 1);
    s.push(OP_NUMEQUALVERIFY);
    s.push(OP_TX_INPUT_INDEX);
    s.push(OP_TX_INPUT_DAA_SCORE);
    push_number(&mut s, delay_blocks);
    s.push(OP_ADD);
    s.push(OP_CHECKLOCKTIMEVERIFY);
    s.push(OP_TX_OUTPUT_COUNT);
    push_number(&mut s, dest_count);
    s.push(OP_NUMEQUALVERIFY);
    outputs_digest_fragment(&mut s, dest_count);
    push_data(&mut s, dest_digest);
    s.push(OP_EQUALVERIFY);
    push_number(&mut s, 1);
    s.push(OP_ELSE);
    // VETO: immediate, pays only the committed cold script
    m_of_n_secret_check(&mut s, veto_hashes, veto_m);
    output_binding(&mut s, cold_spk, veto_max_fee);
    push_number(&mut s, 1);
    s.push(OP_ENDIF);
    s
}

fn blake2b256(data: &[u8]) -> [u8; 32] {
    use blake2::digest::consts::U32;
    use blake2::{Blake2b, Digest};
    let mut h = Blake2b::<U32>::new();
    h.update(data);
    h.finalize().into()
}

/// Kaspa P2SH script pubkey, version-prefixed.
fn p2sh_spk(redeem: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, OP_BLAKE2B, 0x20];
    out.extend_from_slice(&blake2b256(redeem));
    out.push(OP_EQUAL);
    out
}

/// A standard version-0 P2PK, P2PK-ECDSA or P2SH output (pqvault.spk_class).
fn is_standard_spk(spk: &[u8]) -> bool {
    if spk.len() < 3 || spk[0] != 0 || spk[1] != 0 {
        return false;
    }
    let s = &spk[2..];
    (s.len() == 34 && s[0] == 0x20 && s[33] == 0xAC)
        || (s.len() == 35 && s[0] == 0x21 && s[34] == 0xAB)
        || (s.len() == 35 && s[0] == OP_BLAKE2B && s[1] == 0x20 && s[34] == OP_EQUAL)
}

/// The digest the staging script commits for its destinations.
pub fn dest_digest(dests: &[(Vec<u8>, u64)]) -> [u8; 32] {
    let mut b = scriptnum(dests.len() as u64);
    for (spk, amount) in dests {
        b.extend_from_slice(&sha256(spk));
        b.extend_from_slice(&sha256(&scriptnum(*amount)));
    }
    sha256(&b)
}

/// The root a veto row and its path walk to (wallet/v2/veto.py leaf, node).
pub fn veto_root_of(k: u32, hashes: &[[u8; 32]], path: &[[u8; 32]]) -> [u8; 32] {
    let mut buf = vec![0x00u8];
    buf.extend_from_slice(&(k as u16).to_be_bytes());
    for h in hashes {
        buf.extend_from_slice(h);
    }
    let mut h = sha256(&buf);
    for (level, sib) in path.iter().enumerate() {
        let mut nb = vec![0x01u8];
        if (k >> level) & 1 == 1 {
            nb.extend_from_slice(sib);
            nb.extend_from_slice(&h);
        } else {
            nb.extend_from_slice(&h);
            nb.extend_from_slice(sib);
        }
        h = sha256(&nb);
    }
    h
}

/// The P2SH of the staging script this policy, delay and veto row define
/// for `u`'s destinations.
pub fn staging_spk(p: &Policy, u: &Unvault, delay_blocks: u64) -> Vec<u8> {
    p2sh_spk(&staging_script(
        &dest_digest(&u.dests),
        u.dests.len() as u64,
        delay_blocks,
        &u.veto_hashes,
        p.veto_m,
        &p.cold_spk,
        p.staging_fee_cap,
    ))
}

// ------------------------------------------------------------------ check

fn need(ok: bool, why: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(why.to_string())
    }
}

/// Every check the v2 guest makes before its quorum, in the guest's order,
/// plus the derivation of the preimage the signers sign.
pub fn check(r: &Request) -> Result<Checked, String> {
    let (p, u) = (&r.policy, &r.unvault);
    need(p.veto_m >= 1 && p.veto_m <= p.veto_n && (p.veto_n as usize) <= MAX_VETOERS,
         "veto threshold out of range")?;
    need(is_standard_spk(&p.cold_spk), "cold spk must be a standard version-0 output")?;
    need((MIN_UNVAULT_FEE_CAP..=MAX_UNVAULT_FEE_CAP).contains(&p.unvault_fee_cap),
         "unvault fee cap out of range")?;
    need((MIN_STAGING_FEE_CAP..=MAX_STAGING_FEE_CAP).contains(&p.staging_fee_cap),
         "staging fee cap out of range")?;
    let n = p.pk_hashes.len();
    need(n >= 1 && n <= MAX_POLICY_KEYS, "N out of range")?;
    need(!p.tiers.is_empty() && p.tiers.len() <= MAX_TIERS, "tier count out of range")?;
    need(p.tiers.last().unwrap().0 == UNBOUNDED,
         "the top tier must be unbounded, or some amounts have no tier")?;
    need(p.pk_hashes.windows(2).all(|w| w[0] < w[1]), "policy pk hashes must be sorted and unique")?;
    let (mut pa, mut pk, mut pd) = (0u64, 0u8, 0u64);
    for (i, &(max_amount, k, delay)) in p.tiers.iter().enumerate() {
        need(max_amount > pa, "tier thresholds must strictly ascend")?;
        need(k >= pk, "tier K must not decrease as amounts rise")?;
        need(i == 0 || delay >= pd, "tier delay must not decrease as amounts rise")?;
        need(k as usize <= n, "tier K exceeds N")?;
        need(k >= 1, "tier K must be at least 1")?;
        (pa, pk, pd) = (max_amount, k, delay);
    }
    let policy_hash = policy_hash(p);

    need(u.valid_until > u.valid_from, "validity window must be positive")?;
    need(u.out_amount < u.amount, "the staging output must leave a positive fee")?;
    let unvault_fee = u.amount - u.out_amount;
    need(unvault_fee <= p.unvault_fee_cap, "the unvault fee exceeds the policy's cap")?;
    let (required_k, delay_blocks) =
        tier_for(&p.tiers, u.amount).ok_or("no tier covers this amount")?;

    let count = u.dests.len();
    need((1..=64).contains(&count), "destination count out of range")?;
    let mut dest_total: u64 = 0;
    for (_, amount) in &u.dests {
        need(*amount > 0, "every destination amount must be positive")?;
        dest_total = dest_total.checked_add(*amount).ok_or("destination overflow")?;
    }
    need(dest_total < u.out_amount, "the completion must leave a positive fee")?;
    let completion_fee = u.out_amount - dest_total;
    need(completion_fee <= p.staging_fee_cap, "the completion fee exceeds the policy's cap")?;
    need(u.veto_index < VETO_TABLE_SIZE, "veto index out of range")?;
    need(u.veto_hashes.len() == p.veto_n as usize, "the veto row must hold N hashes")?;
    need(u.veto_path.len() == VETO_TABLE_DEPTH, "the veto path must have depth 10")?;
    need(veto_root_of(u.veto_index, &u.veto_hashes, &u.veto_path) == p.veto_root,
         "the veto row is not in the policy's veto table")?;
    need(u.out_spk == staging_spk(p, u, delay_blocks),
         "the output is not the staging script these destinations, this tier and this veto row define")?;

    let preimage = preimage(&policy_hash, u);
    need(preimage.len() == JOURNAL_LEN_V2, "preimage length")?;
    Ok(Checked { policy_hash, preimage, required_k, delay_blocks, unvault_fee, completion_fee })
}

// ----------------------------------------------------------------- review

/// What the signer is shown before it signs. Script pubkeys are printed in
/// full: a truncated one is a prefix an attacker can match.
pub fn review(r: &Request, c: &Checked, signer_index: usize) -> String {
    let (p, u) = (&r.policy, &r.unvault);
    let tier = |m: u64| if m == UNBOUNDED { "unbounded".to_string() } else { m.to_string() };
    let mut s = String::new();
    s.push_str("================ v2 UNVAULT AUTHORIZATION ================\n");
    s.push_str(&format!("policy hash:     {}\n", hex::encode(c.policy_hash)));
    s.push_str(&format!("policy:          {} keys; tiers (max sompi: K, delay blocks)\n", p.pk_hashes.len()));
    for &(m, k, d) in &p.tiers {
        s.push_str(&format!("                   up to {}: {k}, {d}\n", tier(m)));
    }
    s.push_str(&format!("spending UTXO:   {}:{}  {} sompi\n", hex::encode(u.txid), u.index, u.amount));
    s.push_str(&format!("this amount:     needs K={} of {}; veto window {} blocks\n",
                        c.required_k, p.pk_hashes.len(), c.delay_blocks));
    s.push_str(&format!("staging output:  {} sompi to the P2SH of the staging script (rebuilt and matched)\n",
                        u.out_amount));
    s.push_str(&format!("unvault fee:     {} sompi (policy cap {})\n", c.unvault_fee, p.unvault_fee_cap));
    s.push_str("after the window, unless vetoed, completion pays:\n");
    for (i, (spk, amount)) in u.dests.iter().enumerate() {
        s.push_str(&format!("  dest {i}:        {amount} sompi  spk {}\n", hex::encode(spk)));
    }
    s.push_str(&format!("completion fee:  {} sompi (policy cap {})\n", c.completion_fee, p.staging_fee_cap));
    s.push_str(&format!("veto:            {}-of-{} secrets, row {} of table {} (matched to the policy root)\n",
                        p.veto_m, p.veto_n, u.veto_index, hex::encode(p.table_id)));
    s.push_str(&format!("a veto pays:     spk {}\n", hex::encode(&p.cold_spk)));
    s.push_str(&format!("valid:           DAA {} to {}\n", u.valid_from, u.valid_until));
    s.push_str(&format!("proposal id:     {}\n", u.proposal_id));
    s.push_str(&format!("memo:            {}\n", u.memo));
    s.push_str(&format!("journal digest:  {}\n", hex::encode(sha256(&c.preimage))));
    s.push_str(&format!("signer index:    {signer_index}\n"));
    s.push_str("==========================================================\n");
    s
}

// ------------------------------------------------------------- signatures

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let enc = EncodedVerifyingKey::<MlDsa44>::try_from(pk)
        .map_err(|_| "invalid ML-DSA-44 public key length".to_string())?;
    let vk = VerifyingKey::<MlDsa44>::decode(&enc);
    let sg = Signature::<MlDsa44>::try_from(sig)
        .map_err(|_| "invalid ML-DSA-44 signature length".to_string())?;
    vk.verify(msg, &sg).map_err(|_| "signature does not verify".to_string())
}

/// Sign a checked request as policy entry `index`, hedged. Refuses a key
/// that is not that entry, and, when the operator gives the policy hash
/// recorded at the key ceremony, any other policy.
pub fn sign_unvault(
    r: &Request,
    c: &Checked,
    index: usize,
    sk: &SigningKey<MlDsa44>,
    expect_policy: Option<&[u8; 32]>,
) -> Result<Signer, String> {
    if let Some(want) = expect_policy {
        need(&c.policy_hash == want, "the policy hash is not the expected one: not this vault's policy")?;
    }
    need(index < r.policy.pk_hashes.len(), "signer index out of policy range")?;
    let pk = sk.verifying_key().encode().to_vec();
    need(sha256(&pk) == r.policy.pk_hashes[index],
         &format!("this key is not policy entry #{index}"))?;
    let sig = sign_hedged(sk, &c.preimage)
        .map_err(|_| "ML-DSA signing failed (no OS randomness)".to_string())?
        .encode()
        .to_vec();
    verify(&pk, &c.preimage, &sig)?;
    Ok((index as u8, pk, sig))
}

/// The signature file a signer hands over: public-equivalent only.
pub fn signer_json(s: &Signer) -> String {
    format!("{{\n  \"index\": {},\n  \"pk_hex\": \"{}\",\n  \"sig_hex\": \"{}\"\n}}\n",
            s.0, hex::encode(&s.1), hex::encode(&s.2))
}

/// The prover's side: parse the collected signature files, order them as
/// the guest requires, and refuse a set the guest would refuse (a
/// duplicate, a key that is not its policy entry, a signature over anything
/// but `preimage`, fewer than `required_k`) before a proof is started.
pub fn collect_signatures(
    files: &[String],
    pk_hashes: &[[u8; 32]],
    preimage: &[u8],
    required_k: u8,
) -> Result<Vec<Signer>, String> {
    let mut out: Vec<Signer> = Vec::new();
    for (i, text) in files.iter().enumerate() {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("signature {i} is not JSON: {e}"))?;
        let index = v["index"].as_u64().filter(|x| *x <= u8::MAX as u64)
            .ok_or_else(|| format!("signature {i}: bad index"))? as u8;
        let pk = hex_bytes(v["pk_hex"].as_str().ok_or_else(|| format!("signature {i}: no pk_hex"))?, "pk_hex")?;
        let sig = hex_bytes(v["sig_hex"].as_str().ok_or_else(|| format!("signature {i}: no sig_hex"))?, "sig_hex")?;
        out.push((index, pk, sig));
    }
    out.sort_by_key(|s| s.0);
    for (j, (index, pk, sig)) in out.iter().enumerate() {
        if j > 0 {
            need(*index > out[j - 1].0, "signer indices must be strictly increasing (a duplicate)")?;
        }
        let idx = *index as usize;
        need(idx < pk_hashes.len(), "signer index out of policy range")?;
        need(sha256(pk) == pk_hashes[idx], &format!("signer {idx}: pk does not match policy entry"))?;
        verify(pk, preimage, sig).map_err(|e| format!("signer {idx}: {e}: does not verify over this preimage"))?;
    }
    need(out.len() >= required_k as usize,
         &format!("this amount needs a quorum of {required_k}, got {}", out.len()))?;
    Ok(out)
}
