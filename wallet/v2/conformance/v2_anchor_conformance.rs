//! Pre-broadcast gate for the v2 UNVAULT: the exact bytes about to be sent.
//!
//! The v2 vault branch is considerably more intricate than v1's. It reads
//! valid_from off the stack, enforces it with CLTV, folds it into the
//! preimage, rebuilds the 226-byte journal with two OpSwap/OpCat pivots, and
//! now also stashes control_id on the alt stack. None of that is provable by
//! unit tests. This runs it on the real engine with the real receipt.
//!
//!   python3 -m wallet.v2.gen_v2_anchor_fixture <export> \
//!       <rusty-kaspa>/crypto/txscript/tests/fixture_v2_anchor.rs
//!   cargo test -p kaspa-txscript --test v2_anchor_conformance -- --nocapture
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_v2_anchor;
use fixture_v2_anchor as F;

use kaspa_consensus_core::{
    hashing::sighash::SigHashReusedValuesUnsync,
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput,
        TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};
use kaspa_txscript::{caches::Cache, pay_to_script_hash_script, EngineCtx, EngineFlags, TxScriptEngine};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn staging_output() -> Vec<TransactionOutput> {
    vec![TransactionOutput::new(
        F::STAGING_AMT,
        ScriptPublicKey::from_vec(F::STAGING_VER, unhex(F::STAGING_SCRIPT_HEX)),
    )]
}

fn run(
    unlock_hex: &str,
    outs: Vec<TransactionOutput>,
    lock_time: u64,
) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    let redeem = unhex(F::REDEEM_HEX);
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes(F::TXID), F::OUTPOINT_INDEX);
    let input = TransactionInput::new_with_compute_budget(outpoint, unhex(unlock_hex), 0, F::COMPUTE_BUDGET);
    let tx = Transaction::new(1, vec![input], outs, lock_time, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let utxo = UtxoEntry::new(F::INPUT_AMOUNT, pay_to_script_hash_script(&redeem), 0, false, None);
    let populated = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let sig_cache = Cache::new(10_000);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm = TxScriptEngine::from_transaction_input(
        &populated,
        &populated.tx.inputs[0],
        0,
        &utxo,
        EngineCtx::new(&sig_cache).with_reused(&reused),
        EngineFlags::default(),
    );
    vm.execute()
}

/// B1: the real v2 UNVAULT verifies end to end. Tiered quorum proved in the
/// zkVM, 226-byte journal rebuilt in-script from introspection plus witness
/// values, verified by the real tag-0x21 precompile.
#[test]
fn b1_real_v2_unvault_verifies() {
    run(F::UNLOCK_HEX, staging_output(), F::VALID_FROM)
        .expect("the v2 unvault about to be broadcast must verify");
}

/// B2: unvaulting anywhere other than the committed staging script must fail.
/// This is the property that makes the two-phase design safe: the delay and
/// the veto are only meaningful if the funds provably land in the staging
/// script that carries them.
#[test]
fn b2_negative_wrong_staging_script_fails() {
    let mut script = unhex(F::STAGING_SCRIPT_HEX);
    script[1] ^= 0xff;
    let bad = vec![TransactionOutput::new(F::STAGING_AMT, ScriptPublicKey::from_vec(F::STAGING_VER, script))];
    assert!(run(F::UNLOCK_HEX, bad, F::VALID_FROM).is_err(), "unvault to a different script must fail");
}

/// B3: changing the staged amount must fail. Skimming on the way into staging
/// would otherwise be invisible until completion.
#[test]
fn b3_negative_altered_staging_amount_fails() {
    let bad = vec![TransactionOutput::new(
        F::STAGING_AMT - 1,
        ScriptPublicKey::from_vec(F::STAGING_VER, unhex(F::STAGING_SCRIPT_HEX)),
    )];
    assert!(run(F::UNLOCK_HEX, bad, F::VALID_FROM).is_err(), "an altered staging amount must fail");
}

/// B4: unvaulting before valid_from must fail. The window is enforced on
/// chain by CLTV, not merely folded into the journal.
#[test]
fn b4_negative_before_valid_from_fails() {
    assert!(
        run(F::UNLOCK_HEX, staging_output(), F::VALID_FROM - 1).is_err(),
        "an unvault before valid_from must fail"
    );
}

/// B5: splitting the unvault into more than one output must fail. Without the
/// output-count check the reconstruction could be fed a different shape.
#[test]
fn b5_negative_extra_output_fails() {
    let mut outs = staging_output();
    outs.push(TransactionOutput::new(1000, ScriptPublicKey::from_vec(0, unhex(F::STAGING_SCRIPT_HEX))));
    assert!(run(F::UNLOCK_HEX, outs, F::VALID_FROM).is_err(), "unvault must pay exactly one output");
}

/// B6: witness-supplied control_id is not a licence to invent one.
#[test]
fn b6_negative_invented_control_id_fails() {
    assert!(
        run(F::UNLOCK_BAD_CONTROL_HEX, staging_output(), F::VALID_FROM).is_err(),
        "a control_id the spender invented must be rejected"
    );
}
