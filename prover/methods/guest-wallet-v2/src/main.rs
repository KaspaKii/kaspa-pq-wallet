// PQ wallet v2 spend guest: TIERED K-of-N ML-DSA-44 authorization over the
// 226-byte v2 binding preimage, proved inside the RISC Zero zkVM.
//
// What changed from v1, and why it matters:
//
//   TIER ENFORCEMENT. The policy commits a tier table (amount threshold ->
//   required K + staging delay). The guest selects the tier from the total
//   input amount ITSELF and requires at least that many signatures. The
//   coordinator is never trusted to apply the tier, because a compromised
//   coordinator would simply claim the cheapest one.
//
//   VARIABLE-LENGTH BINDING. Inputs and outputs are length-prefixed lists, so
//   one authorization can pay many destinations (corporate batch payments) and
//   consolidate many UTXOs, while the preimage stays fixed-width and injective.
//
//   VALIDITY WINDOW + AUDIT CONTEXT are bound into the authorization.
//
//   VETO SET, COLD AND FEES ARE THE POLICY'S (policy version 3, WC-RT-66/67).
//   The policy hash commits veto N and M, a table id, the root of a table of
//   per-staging veto hashes, the cold script and two fee caps. The guest
//   verifies the row a staging uses against that root and builds the staging
//   script from it, so a party holding K signing keys cannot unvault into a
//   staging whose veto set or cold script is its own, and a veto at one
//   staging reveals nothing usable at another. It also caps the unvault fee
//   and the completion fee, so the same party cannot skip the delay by paying
//   the vault to miners. The staging script's VETO pays cold with a capped fee
//   on one input, and COMPLETE takes one input.
//
// The guest derives every ScriptNum encoding and every hash itself; the host
// supplies only raw values and opaque script-pubkey bytes. Signatures and
// public keys remain private witness and never touch the chain.
//
// Spec: docs/V2-ARCHITECTURE.md, docs/GUEST-SPEC.md.
// Copyright (c) 2026 KiiLabs.

#![no_main]
risc0_zkvm::guest::entry!(main);

// WC-RT-60: no signing trait in a verify-only guest.
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, Verifier, VerifyingKey};
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Impl, Sha256};

const JOURNAL_VERSION_V2: u8 = 0x02;
const SCHEME_MLDSA44: u8 = 0x01;
const POLICY_TYPE_TIERED: u8 = 0x03;
const MAX_POLICY_KEYS: usize = 16;
const MAX_TIERS: usize = 8;
const POLICY_VERSION_V3: u8 = 0x03;
const MAX_VETOERS: usize = 16;
const VETO_TABLE_DEPTH: usize = 10;
const VETO_TABLE_SIZE: u32 = 1 << VETO_TABLE_DEPTH;
// Fee cap bounds, as wallet/v2/binding.py MIN_/MAX_UNVAULT_FEE_CAP and
// MIN_/MAX_STAGING_FEE_CAP.
const MIN_UNVAULT_FEE_CAP: u64 = 100_000_000;
const MAX_UNVAULT_FEE_CAP: u64 = 10_000_000_000;
const MIN_STAGING_FEE_CAP: u64 = 10_000_000;
const MAX_STAGING_FEE_CAP: u64 = 1_000_000_000;
const UNBOUNDED: u64 = (1u64 << 63) - 1;
const JOURNAL_LEN_V2: usize = 226;

fn sha256(b: &[u8]) -> [u8; 32] {
    Impl::hash_bytes(b).as_bytes().try_into().expect("digest is 32 bytes")
}

/// Kaspa minimal ScriptNum encoding, derived in-guest so the host cannot
/// smuggle a non-canonical encoding into the binding.
fn scriptnum(mut v: u64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    while v > 0 {
        out.push((v & 0xff) as u8);
        v >>= 8;
    }
    if out[out.len() - 1] & 0x80 != 0 {
        out.push(0);
    }
    out
}

// ---------------------------------------------------------------- script
// A faithful port of wallet/v2/scripts.py staging_script and its helpers.
// Any divergence produces a different P2SH and the assertion above fires, so
// a mistake here fails closed rather than silently weakening anything.
const OP_0: u8 = 0x00;
const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_VERIFY: u8 = 0x69;
const OP_TOALTSTACK: u8 = 0x6B;
const OP_FROMALTSTACK: u8 = 0x6C;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_ADD: u8 = 0x93;
const OP_NUMEQUALVERIFY: u8 = 0x9D;
const OP_GREATERTHANOREQUAL: u8 = 0xA2;
const OP_SHA256: u8 = 0xA8;
const OP_BLAKE2B: u8 = 0xAA;
const OP_CHECKLOCKTIMEVERIFY: u8 = 0xB0;
const OP_TX_OUTPUT_COUNT: u8 = 0xB4;
const OP_TX_OUTPUT_AMOUNT: u8 = 0xC2;
const OP_TX_OUTPUT_SPK: u8 = 0xC3;
const OP_TX_INPUT_INDEX: u8 = 0xB9;
const OP_TX_INPUT_COUNT: u8 = 0xB3;
const OP_TX_INPUT_AMOUNT: u8 = 0xBE;
const OP_TX_INPUT_DAA_SCORE: u8 = 0xC0;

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

/// Matches pqvault.push_number EXACTLY: a small number is a one-byte DATA
/// push, not OP_1..OP_16. Getting this wrong builds a different script, a
/// different P2SH, and the assertion in main() fires. It did, on the first
/// attempt, which is the whole argument for having the guest rebuild the
/// script rather than trust a hash it was handed.
fn push_number(out: &mut Vec<u8>, v: u64) {
    if v == 0 {
        out.push(OP_0);
    } else {
        let sn = scriptnum(v);
        push_data(out, &sn);
    }
}

fn outputs_digest_fragment(out: &mut Vec<u8>, count: u64) {
    push_data(out, &scriptnum(count));
    for i in 0..count {
        push_number(out, i);
        out.push(OP_TX_OUTPUT_SPK);
        out.push(OP_SHA256);
        out.push(0x7E); // OP_CAT
        push_number(out, i);
        out.push(OP_TX_OUTPUT_AMOUNT);
        out.push(OP_SHA256);
        out.push(0x7E);
    }
    out.push(OP_SHA256);
}

fn m_of_n_secret_check(out: &mut Vec<u8>, hashes: &[[u8; 32]], m: u8) {
    for h in hashes.iter() {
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

/// pqvault.recovery_output_binding_fragment: one input, one output paying
/// `spk`, and out0 + max_fee >= in.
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

/// The bound staging shape only (StagingParams with veto_max_fee set). The
/// original shape, which the previous guest built, is never produced here.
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
    // COMPLETE: keyless, one input, only after `delay` blocks from this
    // UTXO's birth (WC-RT-66: two identical stagings cannot be merged)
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
    // VETO: immediate, can only ever pay the committed cold script, and
    // (WC-RT-66) only with at most veto_max_fee left for the miner
    m_of_n_secret_check(&mut s, veto_hashes, veto_m);
    output_binding(&mut s, cold_spk, veto_max_fee);
    push_number(&mut s, 1);
    s.push(OP_ENDIF);
    s
}

/// Kaspa P2SH script pubkey, version-prefixed as OpTxOutputSpk pushes it.
fn p2sh_spk(redeem: &[u8]) -> Vec<u8> {
    let h = blake2b256(redeem);
    let mut out = vec![0x00, 0x00, OP_BLAKE2B, 0x20];
    out.extend_from_slice(&h);
    out.push(OP_EQUAL);
    out
}

/// pqvault.spk_class: a standard version-0 P2PK, P2PK-ECDSA or P2SH output.
fn is_standard_spk(spk: &[u8]) -> bool {
    if spk.len() < 3 || spk[0] != 0 || spk[1] != 0 {
        return false;
    }
    let s = &spk[2..];
    (s.len() == 34 && s[0] == 0x20 && s[33] == 0xAC)
        || (s.len() == 35 && s[0] == 0x21 && s[34] == 0xAB)
        || (s.len() == 35 && s[0] == OP_BLAKE2B && s[1] == 0x20 && s[34] == OP_EQUAL)
}

/// wallet/v2/veto.py leaf and node, and the walk from leaf k to the root.
fn veto_row_under_root(k: u32, hashes: &[[u8; 32]], path: &[[u8; 32]], root: &[u8; 32]) -> bool {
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
    &h == root
}

fn blake2b256(data: &[u8]) -> [u8; 32] {
    use blake2::digest::consts::U32;
    use blake2::{Blake2b, Digest};
    let mut h = Blake2b::<U32>::new();
    h.update(data);
    h.finalize().into()
}

fn main() {
    // ---- policy: tier table + key set (committed by policy_hash) ----
    let tiers: Vec<(u64, u8, u64)> = env::read();   // (max_amount, k, delay_blocks)
    let pk_hashes: Vec<[u8; 32]> = env::read();
    // WC-RT-66/67: the staging rules are policy, not per-spend inputs
    // (wallet/v2/binding.py StagingPolicy, in this order).
    let veto_n: u8 = env::read();
    let veto_m: u8 = env::read();
    let table_id: [u8; 32] = env::read();
    let veto_root: [u8; 32] = env::read();
    let cold_spk: Vec<u8> = env::read();
    let unvault_fee_cap: u64 = env::read();
    let staging_fee_cap: u64 = env::read();
    assert!(
        veto_m >= 1 && veto_m <= veto_n && (veto_n as usize) <= MAX_VETOERS,
        "veto threshold out of range"
    );
    assert!(is_standard_spk(&cold_spk), "cold spk must be a standard version-0 output");
    assert!(
        unvault_fee_cap >= MIN_UNVAULT_FEE_CAP && unvault_fee_cap <= MAX_UNVAULT_FEE_CAP,
        "unvault fee cap out of range"
    );
    assert!(
        staging_fee_cap >= MIN_STAGING_FEE_CAP && staging_fee_cap <= MAX_STAGING_FEE_CAP,
        "staging fee cap out of range"
    );

    let n = pk_hashes.len();
    assert!(n >= 1 && n <= MAX_POLICY_KEYS, "N out of range");
    assert!(!tiers.is_empty() && tiers.len() <= MAX_TIERS, "tier count out of range");
    // WC-RT-45: the guest used to accept ladders the host would reject, which
    // widened the search space for anyone hunting policy-hash collisions and
    // let a bounded top tier make large spends permanently unprovable.
    assert!(
        tiers.last().unwrap().0 == UNBOUNDED,
        "the top tier must be unbounded, or some amounts have no tier"
    );
    for w in pk_hashes.windows(2) {
        assert!(w[0] < w[1], "policy pk hashes must be sorted and unique");
    }
    // The tier ladder must be sane: thresholds strictly ascend, and neither the
    // quorum nor the delay may weaken as amounts rise.
    let mut prev_amount = 0u64;
    let mut prev_k = 0u8;
    let mut prev_delay = 0u64;
    for (i, &(max_amount, k, delay)) in tiers.iter().enumerate() {
        assert!(max_amount > prev_amount, "tier thresholds must strictly ascend");
        assert!(k >= prev_k, "tier K must not decrease as amounts rise");
        assert!(i == 0 || delay >= prev_delay, "tier delay must not decrease as amounts rise");
        assert!(k as usize <= n, "tier K exceeds N");
        assert!(k >= 1, "tier K must be at least 1");
        prev_amount = max_amount;
        prev_k = k;
        prev_delay = delay;
    }

    // WC-RT-42: FIXED WIDTH, not ScriptNum. The previous encoding
    // concatenated three variable-length fields per tier with no length
    // prefix, so the same bytes re-split into a different valid ladder with
    // the same hash, and the quorum the policy claimed to require was not the
    // quorum it actually required. All three implementations shared the flaw
    // because all three implemented the same ambiguous spec.
    let mut policy_buf = vec![POLICY_TYPE_TIERED, POLICY_VERSION_V3, n as u8, tiers.len() as u8];
    for &(max_amount, k, delay) in tiers.iter() {
        policy_buf.extend_from_slice(&max_amount.to_be_bytes());
        policy_buf.push(k);
        policy_buf.extend_from_slice(&delay.to_be_bytes());
    }
    for h in pk_hashes.iter() {
        policy_buf.extend_from_slice(h);
    }
    // Version 3 (wallet/v2/binding.py policy_hash_v3, StagingPolicy.encode).
    policy_buf.push(veto_n);
    policy_buf.push(veto_m);
    policy_buf.extend_from_slice(&table_id);
    policy_buf.extend_from_slice(&veto_root);
    policy_buf.extend_from_slice(&sha256(&cold_spk));
    policy_buf.extend_from_slice(&unvault_fee_cap.to_be_bytes());
    policy_buf.extend_from_slice(&staging_fee_cap.to_be_bytes());
    let policy_hash = sha256(&policy_buf);

    // ---- spend context ----
    // inputs: (txid, index, amount); outputs: (spk_bytes, amount)
    let inputs: Vec<([u8; 32], u64, u64)> = env::read();
    let outputs: Vec<(Vec<u8>, u64)> = env::read();
    // WC-RT-58/59: the deployed vault script authorizes exactly one input and
    // exactly one output. The guest used to accept many of each, which is
    // dead flexibility that only widens what a receipt can be made to mean.
    // Guest and script now authorize the same shapes and nothing else.
    assert_eq!(inputs.len(), 1, "an unvault spends exactly one vault UTXO");
    assert_eq!(outputs.len(), 1, "an unvault pays exactly one staging output");
    let valid_from_daa: u64 = env::read();
    let valid_until_daa: u64 = env::read();
    let context_digest: [u8; 32] = env::read();

    assert!(!inputs.is_empty(), "at least one input required");
    assert!(!outputs.is_empty(), "at least one output required");
    assert!(valid_until_daa > valid_from_daa, "validity window must be positive");

    // total_in is COMPUTED, never taken on trust: it selects the tier.
    let mut total_in: u64 = 0;
    for &(_, _, amount) in inputs.iter() {
        total_in = total_in.checked_add(amount).expect("input amount overflow");
    }
    let mut total_out: u64 = 0;
    for (_, amount) in outputs.iter() {
        total_out = total_out.checked_add(*amount).expect("output amount overflow");
    }
    assert!(total_out < total_in, "outputs must leave a positive fee");
    // Red team S-2 (CRITICAL): otherwise K keys could leave the storage-mass
    // minimum in staging and hand the rest to miners, with no delay or veto.
    assert!(total_in - total_out <= unvault_fee_cap, "the unvault fee exceeds the policy's cap");

    // ---- TIER ENFORCEMENT: the quorum this amount demands ----
    let mut required_k: Option<u8> = None;
    let mut required_delay: Option<u64> = None;
    for &(max_amount, k, delay) in tiers.iter() {
        if total_in <= max_amount {
            required_k = Some(k);
            required_delay = Some(delay);
            break;
        }
    }
    let required_k = required_k.expect("no tier covers this amount (missing unbounded tier)");
    let required_delay = required_delay.expect("no tier covers this amount");

    // ---- the staging script this unvault must pay ----
    // WC-RT-59: the tier's delay IS the veto window, and until now the guest
    // committed it into the policy hash and then never checked that the
    // output it authorized actually carried it. A compromised coordinator
    // could collect the tier's K signatures over an honestly-rendered
    // proposal and build the staging script with a zero-length window. The
    // only thing standing in the way was each signer independently deriving
    // the staging script, which is a human step.
    //
    // Now the guest rebuilds the staging script itself, from the tier's delay
    // and the policy's veto configuration, and refuses unless the single
    // output is the P2SH of exactly that script. The receipt therefore attests
    // the veto window, the veto set and the cold script, not merely the quorum.
    //
    // WC-RT-67: the veto hashes are row `veto_index` of the table the policy
    // commits, checked here against its root. Each staging takes its own row,
    // so preimages revealed by one veto are useless against another staging.
    // Reusing a row is the coordinator's choice and can only make that
    // staging vetoable by anyone, which bounces it to cold.
    // The destinations themselves, so the guest derives the digest the
    // staging script commits AND caps what the completion leaves as fee (red
    // team S-6: an uncapped completion fee pays miners to censor vetoes).
    let dests: Vec<(Vec<u8>, u64)> = env::read();
    let veto_index: u32 = env::read();
    let veto_hashes: Vec<[u8; 32]> = env::read();
    let veto_path: Vec<[u8; 32]> = env::read();
    let dest_count = dests.len() as u64;
    assert!(dest_count >= 1 && dest_count <= 64, "destination count out of range");
    let mut dest_total: u64 = 0;
    let mut dest_buf = scriptnum(dest_count);
    for (spk, amount) in dests.iter() {
        assert!(*amount > 0, "every destination amount must be positive");
        dest_total = dest_total.checked_add(*amount).expect("destination overflow");
        dest_buf.extend_from_slice(&sha256(spk));
        dest_buf.extend_from_slice(&sha256(&scriptnum(*amount)));
    }
    let dest_digest = sha256(&dest_buf);
    let staged = outputs[0].1;
    assert!(dest_total < staged, "the completion must leave a positive fee");
    assert!(staged - dest_total <= staging_fee_cap, "the completion fee exceeds the policy's cap");
    assert!(veto_index < VETO_TABLE_SIZE, "veto index out of range");
    assert_eq!(veto_hashes.len(), veto_n as usize, "the veto row must hold N hashes");
    assert_eq!(veto_path.len(), VETO_TABLE_DEPTH, "the veto path must have depth 10");
    assert!(
        veto_row_under_root(veto_index, &veto_hashes, &veto_path, &veto_root),
        "the veto row is not in the policy's veto table"
    );
    let staging = staging_script(
        &dest_digest,
        dest_count,
        required_delay,
        &veto_hashes,
        veto_m,
        &cold_spk,
        staging_fee_cap,
    );
    let want_spk = p2sh_spk(&staging);
    assert_eq!(
        outputs[0].0, want_spk,
        "the output is not the staging script this tier and veto row define"
    );

    // ---- private witness: the signers ----
    let signers: Vec<(u8, Vec<u8>, Vec<u8>)> = env::read();
    assert!(
        signers.len() >= required_k as usize,
        "this amount requires a larger quorum than was supplied"
    );

    // ---- rebuild the 226-byte v2 binding preimage ----
    let mut inputs_buf = scriptnum(inputs.len() as u64);
    for &(txid, index, amount) in inputs.iter() {
        inputs_buf.extend_from_slice(&txid);
        inputs_buf.extend_from_slice(&sha256(&scriptnum(index)));
        inputs_buf.extend_from_slice(&sha256(&scriptnum(amount)));
    }
    let inputs_digest = sha256(&inputs_buf);

    let mut outputs_buf = scriptnum(outputs.len() as u64);
    for (spk, amount) in outputs.iter() {
        outputs_buf.extend_from_slice(&sha256(spk));
        outputs_buf.extend_from_slice(&sha256(&scriptnum(*amount)));
    }
    let outputs_digest = sha256(&outputs_buf);

    let mut pre = Vec::with_capacity(JOURNAL_LEN_V2);
    pre.push(JOURNAL_VERSION_V2);
    pre.push(SCHEME_MLDSA44);
    pre.extend_from_slice(&policy_hash);
    pre.extend_from_slice(&inputs_digest);
    pre.extend_from_slice(&sha256(&scriptnum(total_in)));
    pre.extend_from_slice(&outputs_digest);
    pre.extend_from_slice(&sha256(&scriptnum(valid_from_daa)));
    pre.extend_from_slice(&sha256(&scriptnum(valid_until_daa)));
    pre.extend_from_slice(&context_digest);
    assert_eq!(pre.len(), JOURNAL_LEN_V2);

    // ---- verify the quorum ----
    let mut prev_index: i32 = -1;
    for (index, pk_bytes, sig_bytes) in signers.iter() {
        let idx = *index as i32;
        assert!(idx > prev_index, "signer indices must be strictly increasing");
        prev_index = idx;
        let idx = *index as usize;
        assert!(idx < n, "signer index out of policy range");
        assert_eq!(sha256(pk_bytes), pk_hashes[idx], "pk does not match policy entry");

        let pk_arr = EncodedVerifyingKey::<MlDsa44>::try_from(pk_bytes.as_slice())
            .expect("invalid ML-DSA-44 public key length");
        let vk = VerifyingKey::<MlDsa44>::decode(&pk_arr);
        let sig = Signature::<MlDsa44>::try_from(sig_bytes.as_slice())
            .expect("invalid ML-DSA-44 signature length");
        vk.verify(&pre, &sig).expect("ML-DSA-44 quorum signature FAILED");
    }

    env::commit_slice(&pre);
}
