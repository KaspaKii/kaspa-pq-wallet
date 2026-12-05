// PQ wallet spend guest v0.3 — K-of-N ML-DSA-44 (FIPS 204) threshold
// authorization over the Kaspa vault binding tuple, proved inside the
// RISC Zero zkVM.
//
// Institutional custody semantics: "K distinct holders out of the N-key
// policy committed to by policy_hash each authorized EXACTLY this spend."
// All signatures and public keys are PRIVATE witness; the chain sees one
// succinct receipt regardless of K and N, so a 4-of-7 board quorum costs
// the same bytes on-chain as single custody. Single custody is K = N = 1.
//
// policy_hash (canonical): SHA256(0x02 || K || N || pk_hashes[0..N]) where
// pk_hash_i = SHA256(encoded vk_i) and the list is required to be sorted
// ascending and strictly unique. The guest enforces canonical form, so a
// given policy has exactly one hash (wallet/pqvault.py policy_hash).
//
// Journal layouts (wallet/pqvault.py, wallet/ma_journal.py):
//
// layout 1 (KAS roll, 161 bytes):
//   scheme(1) || policy_hash(32) || outpoint_txid(32)
//   || SHA256(SN(outpoint_index))(32) || SHA256(SN(input_amount))(32)
//   || SHA256( SHA256(spk0) || SHA256(SN(amt0)) || SHA256(spk1) || SHA256(SN(amt1)) )(32)
//
// layout 3 (token spend, 257 bytes, scheme 0x03):
//   0x03 || policy_hash(32) || outpoint_txid(32)
//   || SHA256(SN(outpoint_index))(32) || SHA256(SN(vault_kas_in))(32)
//   || SHA256(token_in_spk)(32) || SHA256(token_out_spk)(32)
//   || SHA256(token_cov_id)(32) || outputs_digest(32)
//
// Token delivery check (MA-RT-01/04): when layout is 3 the guest reconstructs
// the expected delivery SPK from the witnessed template pieces and delivery
// state and requires it equal token_out_spk; refuses isMinter delivery.
//
// Soundness guards (red team register WC-RT-16..19, MA-RT-01..04):
//   - signer indices strictly increasing: no signature can be counted twice
//   - each witnessed pk must hash to the policy entry at its claimed index
//   - pk_hashes sorted + unique: no key listed twice to inflate N
//   - every signature covers the full preimage: quorum members authorize the
//     exact spend context, not a detached digest
//   - no signature aggregation: plain per-key FIPS 204 verification
//   - token_out_spk must encode the authorized delivery state
//
// Copyright (c) 2026 KiiLabs.

#![no_main]
risc0_zkvm::guest::entry!(main);

use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, Verifier, VerifyingKey};
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Impl, Sha256};

const SCHEME_MLDSA44: u8 = 0x01;
const SCHEME_TOKEN: u8 = 0x03;
const POLICY_TYPE_THRESHOLD: u8 = 0x02;
const MAX_POLICY_KEYS: usize = 8;
const JOURNAL_LEN_KAS: usize = 161;
const JOURNAL_LEN_TOKEN: usize = 257;
const LAYOUT_KAS: u8 = 1;
const LAYOUT_TOKEN: u8 = 3;

// risc0's built-in SHA-256 (precompile-accelerated in the zkVM).
fn sha256(b: &[u8]) -> [u8; 32] {
    Impl::hash_bytes(b).as_bytes().try_into().expect("digest is 32 bytes")
}

/// Blake2b-256 as Kaspa P2SH uses it (unkeyed, 32-byte output).
fn blake2b_256(b: &[u8]) -> [u8; 32] {
    use blake2::{Blake2b, Digest};
    type B2 = Blake2b<blake2::digest::consts::U32>;
    let mut h = B2::new();
    h.update(b);
    h.finalize().into()
}

fn main() {
    // ---- policy (public in spirit; committed via policy_hash) ----
    let k: u8 = env::read();
    let n: u8 = env::read();
    let pk_hashes: Vec<[u8; 32]> = env::read();
    assert!(k >= 1 && k <= n, "need 1 <= K <= N");
    assert!((n as usize) <= MAX_POLICY_KEYS, "N exceeds policy bound");
    assert_eq!(pk_hashes.len(), n as usize, "policy length mismatch");
    for w in pk_hashes.windows(2) {
        assert!(w[0] < w[1], "policy pk hashes must be sorted and unique");
    }
    let mut policy_buf = Vec::with_capacity(3 + 32 * n as usize);
    policy_buf.push(POLICY_TYPE_THRESHOLD);
    policy_buf.push(k);
    policy_buf.push(n);
    for h in &pk_hashes {
        policy_buf.extend_from_slice(h);
    }
    let policy_hash = sha256(&policy_buf);

    // ---- private witness: K signers ----
    // Each entry: (index into the policy, encoded vk, signature).
    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = env::read();
    assert_eq!(signers.len(), k as usize, "need exactly K signers");

    // ---- public spend context ----
    let layout: u8 = env::read();
    let outpoint_txid: Vec<u8> = env::read();
    let outpoint_index_sn: Vec<u8> = env::read();
    let input_amount_sn: Vec<u8> = env::read();
    let spk0: Vec<u8> = env::read();
    let amt0_sn: Vec<u8> = env::read();
    let spk1: Vec<u8> = env::read();
    let amt1_sn: Vec<u8> = env::read();
    assert_eq!(outpoint_txid.len(), 32, "outpoint txid must be 32 bytes");

    let mut outputs_buf = Vec::with_capacity(128);
    outputs_buf.extend_from_slice(&sha256(&spk0));
    outputs_buf.extend_from_slice(&sha256(&amt0_sn));
    outputs_buf.extend_from_slice(&sha256(&spk1));
    outputs_buf.extend_from_slice(&sha256(&amt1_sn));

    let mut preimage: Vec<u8> = Vec::with_capacity(JOURNAL_LEN_TOKEN);

    if layout == LAYOUT_KAS {
        preimage.push(SCHEME_MLDSA44);
        preimage.extend_from_slice(&policy_hash);
        preimage.extend_from_slice(&outpoint_txid);
        preimage.extend_from_slice(&sha256(&outpoint_index_sn));
        preimage.extend_from_slice(&sha256(&input_amount_sn));
        preimage.extend_from_slice(&sha256(&outputs_buf));
        assert_eq!(preimage.len(), JOURNAL_LEN_KAS, "KAS journal must be 161 bytes");
    } else if layout == LAYOUT_TOKEN {
        let token_in_spk: Vec<u8> = env::read();
        let token_out_spk: Vec<u8> = env::read();
        let token_cov_id: Vec<u8> = env::read();
        // Delivery reconstruction pieces (MA-RT-01): guest must see that
        // token_out_spk is exactly the authorized delivery, not a bystander.
        let tmpl_prefix: Vec<u8> = env::read();
        let tmpl_suffix: Vec<u8> = env::read();
        let dest_owner: Vec<u8> = env::read();
        let dest_id_type: u8 = env::read();
        let dest_amount_le: Vec<u8> = env::read();
        let dest_is_minter: u8 = env::read();
        let state_shape: u8 = env::read(); // 1 = Final KCC-20, 2 = legacy 4-field

        assert_eq!(token_cov_id.len(), 32, "token covenant id must be 32 bytes");
        assert_ne!(token_cov_id, [0u8; 32][..], "token covenant id must be non-zero");
        assert_eq!(dest_owner.len(), 32, "dest owner must be 32 bytes");
        assert_eq!(dest_amount_le.len(), 8, "amount is fixed 8-byte little-endian");
        assert_eq!(dest_is_minter, 0, "delivery must not carry isMinter");
        assert!(state_shape == 1 || state_shape == 2, "state_shape must be 1 or 2");

        // AUD-08 / MA-RT-01: reconstruct the delivery SPK from template and
        // state (PushExplicit fields, Final KCC-20 layout) and require it
        // equal the witnessed token_out_spk. P2SH = OP_BLAKE2B <32> <hash> OP_EQUAL
        // where hash = Blake2b-256(prefix || state_pushes || suffix).
        assert!(!tmpl_prefix.is_empty() && !tmpl_suffix.is_empty(), "template parts required");
        let mut state = Vec::with_capacity(96);
        if state_shape == 1 {
            // Final KCC-20: amount, owner, owner_scheme, borrow_scheme, guard, ext
            state.push(8u8);
            state.extend_from_slice(&dest_amount_le);
            state.push(32u8);
            state.extend_from_slice(&dest_owner);
            state.push(1u8);
            state.push(dest_id_type);
            state.push(1u8);
            state.push(0u8); // borrow_scheme = disabled
            state.push(32u8);
            state.extend_from_slice(&[0u8; 32]);
            state.push(32u8);
            state.extend_from_slice(&[0u8; 32]);
        } else {
            // Legacy 4-field: ownerIdentifier, identifierType, amount, isMinter
            state.push(32u8);
            state.extend_from_slice(&dest_owner);
            state.push(1u8);
            state.push(dest_id_type);
            state.push(8u8);
            state.extend_from_slice(&dest_amount_le);
            state.push(1u8);
            state.push(0u8); // isMinter = false
        }
        let mut redeem = Vec::new();
        redeem.extend_from_slice(&tmpl_prefix);
        redeem.extend_from_slice(&state);
        redeem.extend_from_slice(&tmpl_suffix);
        let hash = blake2b_256(&redeem);
        // AUD-27: OpTxOutputSpk pushes version || script (u16 BE version 0).
        let mut expect_spk = Vec::with_capacity(37);
        expect_spk.push(0x00u8);
        expect_spk.push(0x00u8);
        expect_spk.push(0xAAu8); // OP_BLAKE2B
        expect_spk.push(0x20u8); // OP_DATA_32
        expect_spk.extend_from_slice(&hash);
        expect_spk.push(0x87u8); // OP_EQUAL
        assert_eq!(token_out_spk, expect_spk, "token_out_spk does not encode the authorized delivery");
        assert!(!token_in_spk.is_empty(), "token_in_spk required");
        assert_ne!(token_in_spk, token_out_spk, "token delivery must change SPK");

        preimage.push(SCHEME_TOKEN);
        preimage.extend_from_slice(&policy_hash);
        preimage.extend_from_slice(&outpoint_txid);
        preimage.extend_from_slice(&sha256(&outpoint_index_sn));
        preimage.extend_from_slice(&sha256(&input_amount_sn));
        preimage.extend_from_slice(&sha256(&token_in_spk));
        preimage.extend_from_slice(&sha256(&token_out_spk));
        preimage.extend_from_slice(&sha256(&token_cov_id));
        preimage.extend_from_slice(&sha256(&outputs_buf));
        assert_eq!(preimage.len(), JOURNAL_LEN_TOKEN, "token journal must be 257 bytes");
    } else {
        panic!("unknown journal layout");
    }

    // ---- verify the quorum ----
    let mut prev_index: i16 = -1;
    for (index, pk_bytes, sig_bytes) in &signers {
        let idx = *index as i16;
        assert!(idx > prev_index, "signer indices must be strictly increasing");
        prev_index = idx;
        let idx = *index as usize;
        assert!(idx < n as usize, "signer index out of policy range");

        // The witnessed key must be the policy key at the claimed index.
        assert_eq!(sha256(pk_bytes), pk_hashes[idx], "pk does not match policy");

        let pk_arr = EncodedVerifyingKey::<MlDsa44>::try_from(pk_bytes.as_slice())
            .expect("invalid ML-DSA-44 public key length");
        let vk = VerifyingKey::<MlDsa44>::decode(&pk_arr);
        let sig = Signature::<MlDsa44>::try_from(sig_bytes.as_slice())
            .expect("invalid ML-DSA-44 signature length");
        vk.verify(&preimage, &sig)
            .expect("ML-DSA-44 quorum signature FAILED");
    }

    // The journal is exactly the preimage the locking script reconstructs.
    env::commit_slice(&preimage);
}
