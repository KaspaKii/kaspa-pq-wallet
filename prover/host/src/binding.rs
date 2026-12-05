//! Vault binding: the SpendProposal schema and the canonical 161-byte binding
//! preimage, shared by the offline signer (sign_proposal) and the prover
//! (prove_wallet). This is a THIRD independent implementation of the preimage
//! (alongside Python wallet/pipeline/proposal.py and the zkVM guest); all three
//! must agree byte-for-byte, which the pipeline tests cross-check.

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const SCHEME_MLDSA44: u8 = 0x01;
pub const SCHEME_TOKEN: u8 = 0x03;
pub const POLICY_TYPE_THRESHOLD: u8 = 0x02;
pub const JOURNAL_LEN: usize = 161;
pub const JOURNAL_LEN_TOKEN: usize = 257;
pub const LAYOUT_KAS: u8 = 1;
pub const LAYOUT_TOKEN: u8 = 3;

#[derive(Deserialize, Clone)]
pub struct Policy {
    pub k: u8,
    pub n: u8,
    pub pk_hashes: Vec<String>,
}

#[derive(Deserialize, Clone)]
pub struct Vault {
    pub image_id: String,
    pub control_id: String,
    pub recovery_hash: String,
    pub recovery_lock_daa: u64,
}

#[derive(Deserialize, Clone)]
pub struct Outpoint {
    pub txid: String,
    pub index: u32,
}

#[derive(Deserialize, Clone)]
pub struct Output {
    pub spk_version: u16,
    pub spk_hex: String,
    pub amount: u64,
}

#[derive(Deserialize, Clone)]
pub struct Spend {
    pub outpoint: Outpoint,
    pub input_amount: u64,
    pub outputs: Vec<Output>,
}

#[derive(Deserialize, Clone)]
pub struct Proposal {
    pub version: u32,
    pub scheme: u8,
    pub policy: Policy,
    pub vault: Vault,
    pub spend: Spend,
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().into()
}

pub fn scriptnum(mut v: u64) -> Vec<u8> {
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

pub fn spk_bytes(ver: u16, script: &[u8]) -> Vec<u8> {
    let mut o = ver.to_be_bytes().to_vec();
    o.extend_from_slice(script);
    o
}

fn h32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("hex");
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

pub fn policy_hash(p: &Policy) -> [u8; 32] {
    let mut hs: Vec<[u8; 32]> = p.pk_hashes.iter().map(|s| h32(s)).collect();
    // Enforce canonical form: sorted, unique (guest enforces the same).
    for w in hs.windows(2) {
        assert!(w[0] < w[1], "policy pk hashes must be sorted and unique");
    }
    assert!(p.k >= 1 && p.k <= p.n && p.n as usize == hs.len(), "bad policy k/n");
    let mut buf = vec![POLICY_TYPE_THRESHOLD, p.k, p.n];
    for h in hs.drain(..) {
        buf.extend_from_slice(&h);
    }
    sha256(&buf)
}

/// The 161-byte binding preimage a signer signs and the guest commits.
pub fn preimage(prop: &Proposal) -> Vec<u8> {
    assert_eq!(prop.scheme, SCHEME_MLDSA44, "only ML-DSA-44 in v1");
    assert_eq!(prop.spend.outputs.len(), 2, "rolling vault: exactly 2 outputs");
    let ph = policy_hash(&prop.policy);

    let mut outputs_buf = Vec::new();
    for o in &prop.spend.outputs {
        let spk = spk_bytes(o.spk_version, &hex::decode(&o.spk_hex).expect("hex"));
        outputs_buf.extend_from_slice(&sha256(&spk));
        outputs_buf.extend_from_slice(&sha256(&scriptnum(o.amount)));
    }

    let mut pre = Vec::with_capacity(JOURNAL_LEN);
    pre.push(SCHEME_MLDSA44);
    pre.extend_from_slice(&ph);
    pre.extend_from_slice(&h32(&prop.spend.outpoint.txid));
    pre.extend_from_slice(&sha256(&scriptnum(prop.spend.outpoint.index as u64)));
    pre.extend_from_slice(&sha256(&scriptnum(prop.spend.input_amount)));
    pre.extend_from_slice(&sha256(&outputs_buf));
    assert_eq!(pre.len(), JOURNAL_LEN);
    pre
}

/// The 257-byte multi-asset (token spend) binding preimage. Must match
/// wallet/ma_journal.py and the layout-3 guest path.
#[derive(Deserialize, Clone)]
pub struct TokenLeg {
    pub token_in_spk_hex: String,
    pub token_out_spk_hex: String,
    pub token_cov_id_hex: String,
    /// The template pieces and delivery fields the guest needs to rebuild
    /// the delivery SPK itself (MA-RT-01, AUD-30). Without them the guest
    /// cannot prove that token_out_spk is the authorized delivery rather
    /// than a bystander, which is why layout 3 stayed unwired.
    pub tmpl_prefix_hex: String,
    pub tmpl_suffix_hex: String,
    pub dest_owner_hex: String,
    pub dest_id_type: u8,
    /// Fixed 8-byte little-endian amount, exactly as the guest reads it
    /// (AUD-37 verified this against the SilverScript encoder).
    pub dest_amount_le_hex: String,
    pub dest_is_minter: u8,
    /// 1 = Final KCC-20, 2 = legacy four-field.
    pub state_shape: u8,
}

pub fn preimage_ma(prop: &Proposal, leg: &TokenLeg) -> Vec<u8> {
    assert_eq!(prop.scheme, SCHEME_MLDSA44, "signature scheme is still ML-DSA-44");
    assert_eq!(prop.spend.outputs.len(), 2, "token spend: exactly 2 outputs");
    let ph = policy_hash(&prop.policy);

    let mut outputs_buf = Vec::new();
    for o in &prop.spend.outputs {
        let spk = spk_bytes(o.spk_version, &hex::decode(&o.spk_hex).expect("hex"));
        outputs_buf.extend_from_slice(&sha256(&spk));
        outputs_buf.extend_from_slice(&sha256(&scriptnum(o.amount)));
    }

    let token_in_spk = hex::decode(&leg.token_in_spk_hex).expect("hex");
    let token_out_spk = hex::decode(&leg.token_out_spk_hex).expect("hex");
    let token_cov_id = h32(&leg.token_cov_id_hex);

    let mut pre = Vec::with_capacity(JOURNAL_LEN_TOKEN);
    pre.push(SCHEME_TOKEN);
    pre.extend_from_slice(&ph);
    pre.extend_from_slice(&h32(&prop.spend.outpoint.txid));
    pre.extend_from_slice(&sha256(&scriptnum(prop.spend.outpoint.index as u64)));
    pre.extend_from_slice(&sha256(&scriptnum(prop.spend.input_amount)));
    pre.extend_from_slice(&sha256(&token_in_spk));
    pre.extend_from_slice(&sha256(&token_out_spk));
    pre.extend_from_slice(&sha256(&token_cov_id));
    pre.extend_from_slice(&sha256(&outputs_buf));
    assert_eq!(pre.len(), JOURNAL_LEN_TOKEN);
    pre
}
