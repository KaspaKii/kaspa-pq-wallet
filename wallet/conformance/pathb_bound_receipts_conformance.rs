//! WC-RT-65 with real receipts: binding the recovery output leaves the spend
//! path alone.
//!
//! wallet/gen_pathb_fixture.py takes the real v1 Path A branch (from
//! fixture_e2e.rs) and the real v2 UNVAULT branch (from fixture_v2_anchor.rs)
//! byte for byte, puts a bound recovery branch beside each, and re-points the
//! real unlock at the longer redeem. These tests spend the real receipts
//! through those redeems, metered by the compute budget the broadcast
//! declares. If the binding disturbed Path A or UNVAULT (stack, element
//! sizes, metering, the push of a longer redeem), they would fail here.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_e2e;
mod fixture_pathb_receipts;
mod fixture_v2_anchor;

use fixture_pathb_receipts as R;
use kaspa_consensus_core::{
    hashing::sighash::SigHashReusedValuesUnsync,
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint,
        TransactionOutput, UtxoEntry,
    },
};
use kaspa_txscript::{caches::Cache, pay_to_script_hash_script, EngineCtx, EngineFlags, TxScriptEngine};
use kaspa_txscript_errors::TxScriptError;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[allow(clippy::too_many_arguments)]
fn run(
    redeem_hex: &str,
    unlock_hex: &str,
    txid: [u8; 32],
    index: u32,
    amount: u64,
    budget: u16,
    outputs: Vec<TransactionOutput>,
    lock_time: u64,
) -> Result<(), TxScriptError> {
    let redeem = unhex(redeem_hex);
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes(txid), index);
    let input = TransactionInput::new_with_compute_budget(outpoint, unhex(unlock_hex), 0, budget);
    let tx = Transaction::new(1, vec![input], outputs, lock_time, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let utxo = UtxoEntry::new(amount, pay_to_script_hash_script(&redeem), 0, false, None);
    let populated = PopulatedTransaction::new(&tx, vec![utxo.clone()]);
    let sig_cache = Cache::new(10_000);
    let reused = SigHashReusedValuesUnsync::new();
    let limit = populated.tx.inputs[0].compute_commit.allowed_script_units();
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &populated,
        &populated.tx.inputs[0],
        0,
        &utxo,
        EngineCtx::new(&sig_cache).with_reused(&reused),
        EngineFlags::default(),
        limit,
    );
    vm.execute()
}

fn v1_outputs() -> Vec<TransactionOutput> {
    use fixture_e2e as E;
    vec![
        TransactionOutput::new(E::OUT0_AMT, ScriptPublicKey::from_vec(E::OUT0_VER, unhex(E::OUT0_SCRIPT_HEX))),
        TransactionOutput::new(E::OUT1_AMT, ScriptPublicKey::from_vec(E::OUT1_VER, unhex(E::OUT1_SCRIPT_HEX))),
    ]
}

fn v2_outputs() -> Vec<TransactionOutput> {
    use fixture_v2_anchor as A;
    vec![TransactionOutput::new(A::STAGING_AMT, ScriptPublicKey::from_vec(A::STAGING_VER, unhex(A::STAGING_SCRIPT_HEX)))]
}

/// PR1: the real 2-of-3 wallet receipt spends through Path A of a vault
/// whose Path B is bound, within the declared 2,500-unit budget.
#[test]
fn pr1_real_path_a_unchanged_beside_bound_path_b() {
    use fixture_e2e as E;
    run(R::V1_REDEEM_HEX, R::V1_UNLOCK_HEX, E::TXID, E::OUTPOINT_INDEX, E::INPUT_AMOUNT, E::COMPUTE_BUDGET, v1_outputs(), 0)
        .expect("real receipt through Path A of a bound vault");
}

/// PR1-negative: the binding did not loosen Path A. One sompi redirected fails.
#[test]
fn pr1_negative_tampered_output_still_fails() {
    use fixture_e2e as E;
    let mut outs = v1_outputs();
    outs[1] = TransactionOutput::new(E::OUT1_AMT + 1, ScriptPublicKey::from_vec(E::OUT1_VER, unhex(E::OUT1_SCRIPT_HEX)));
    assert!(
        run(R::V1_REDEEM_HEX, R::V1_UNLOCK_HEX, E::TXID, E::OUTPOINT_INDEX, E::INPUT_AMOUNT, E::COMPUTE_BUDGET, outs, 0)
            .is_err(),
        "a tampered output must still fail Path A"
    );
}

/// PR3 (WC-RT-70): the same real receipt through a new vault's full shape,
/// whose Path A first refuses a second input: one input spends, two do not.
#[test]
fn pr3_real_path_a_behind_the_single_input_check() {
    use fixture_e2e as E;
    run(R::V1S_REDEEM_HEX, R::V1S_UNLOCK_HEX, E::TXID, E::OUTPOINT_INDEX, E::INPUT_AMOUNT, E::COMPUTE_BUDGET, v1_outputs(), 0)
        .expect("real receipt through the single-input Path A");
    assert!(
        run_two(R::V1S_REDEEM_HEX, R::V1S_UNLOCK_HEX, E::TXID, E::OUTPOINT_INDEX, E::INPUT_AMOUNT, E::COMPUTE_BUDGET, v1_outputs())
            .is_err(),
        "a second input merged into the same authorized outputs must fail"
    );
    // the same real receipt, merged with a second input, still spends the
    // OLD shape: the exposure risk 30 describes
    run_two(R::V1_REDEEM_HEX, R::V1_UNLOCK_HEX, E::TXID, E::OUTPOINT_INDEX, E::INPUT_AMOUNT, E::COMPUTE_BUDGET, v1_outputs())
        .expect("legacy Path A accepts a merged second input");
}

/// Two inputs locked by the same redeem, carrying the same unlock; runs input 0.
#[allow(clippy::too_many_arguments)]
fn run_two(
    redeem_hex: &str,
    unlock_hex: &str,
    txid: [u8; 32],
    index: u32,
    amount: u64,
    budget: u16,
    outputs: Vec<TransactionOutput>,
) -> Result<(), TxScriptError> {
    let redeem = unhex(redeem_hex);
    let inputs: Vec<_> = (0..2u32)
        .map(|i| {
            let op = TransactionOutpoint::new(TransactionId::from_bytes(txid), index + i);
            TransactionInput::new_with_compute_budget(op, unhex(unlock_hex), 0, budget)
        })
        .collect();
    let tx = Transaction::new(1, inputs, outputs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let utxo = UtxoEntry::new(amount, pay_to_script_hash_script(&redeem), 0, false, None);
    let populated = PopulatedTransaction::new(&tx, vec![utxo.clone(), utxo.clone()]);
    let sig_cache = Cache::new(10_000);
    let reused = SigHashReusedValuesUnsync::new();
    let limit = populated.tx.inputs[0].compute_commit.allowed_script_units();
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &populated,
        &populated.tx.inputs[0],
        0,
        &utxo,
        EngineCtx::new(&sig_cache).with_reused(&reused),
        EngineFlags::default(),
        limit,
    );
    vm.execute()
}

/// PR2: the real v2 UNVAULT verifies through a vault script whose RECOVER is bound.
#[test]
fn pr2_real_unvault_unchanged_beside_bound_recover() {
    use fixture_v2_anchor as A;
    run(R::V2_REDEEM_HEX, R::V2_UNLOCK_HEX, A::TXID, A::OUTPOINT_INDEX, A::INPUT_AMOUNT, A::COMPUTE_BUDGET, v2_outputs(), A::VALID_FROM)
        .expect("real v2 unvault through a bound vault script");
}

/// PR2-negative: and still refuses an unvault before valid_from.
#[test]
fn pr2_negative_before_valid_from_still_fails() {
    use fixture_v2_anchor as A;
    assert!(
        run(R::V2_REDEEM_HEX, R::V2_UNLOCK_HEX, A::TXID, A::OUTPOINT_INDEX, A::INPUT_AMOUNT, A::COMPUTE_BUDGET, v2_outputs(), A::VALID_FROM - 1)
            .is_err(),
        "an early unvault must still fail"
    );
}
