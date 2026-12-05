//! WC-RT-66, WC-RT-67, WC-RT-70 engine conformance.
//!
//! The scripts come from the wallet (wallet/v2/gen_staging_fixture.py); this
//! file builds transactions and runs the real v2.1.0 engine.
//!
//!   sc  the bound staging COMPLETE takes one input: two identical stagings
//!       can no longer be completed together, paying the destinations once
//!   sv  the bound staging VETO pays cold, on one input, with at most CAP
//!       left as fee; a veto revealed at another row is no use here
//!   su  the v2 unvault publishes the staging redeem, and the vault script
//!       checks it is output 0's preimage (red team S-1), so a vetoer can act
//!       on a staging nobody showed it
//!   pa  the v1 Path A refuses a second input
//!
//! The legacy VETO's exposure is measured by pqvault_v2_conformance v2_t4,
//! which still passes with 1,000 sompi to cold out of 49,999.5 KAS staged.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_staging;
use fixture_staging as F;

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

fn out(amount: u64, script_hex: &str) -> TransactionOutput {
    TransactionOutput::new(amount, ScriptPublicKey::from_vec(0, unhex(script_hex)))
}

/// Spend `n` UTXOs locked by `redeem` (each `amount`, created at DAA `utxo_daa`)
/// and run input 0. `budget` None runs unmetered, as the precompile-reaching
/// tests do; Some(b) meters exactly as consensus does.
#[allow(clippy::too_many_arguments)]
fn run(
    unlock_hex: &str,
    redeem_hex: &str,
    outputs: Vec<TransactionOutput>,
    amount: u64,
    utxo_daa: u64,
    lock_time: u64,
    n: u32,
    budget: Option<u16>,
) -> Result<(), TxScriptError> {
    let redeem = unhex(redeem_hex);
    let inputs: Vec<_> = (0..n)
        .map(|i| {
            let op = TransactionOutpoint::new(TransactionId::from_bytes(F::TXID), F::OUTPOINT_INDEX + i);
            TransactionInput::new_with_compute_budget(op, unhex(unlock_hex), 0, budget.unwrap_or(3000))
        })
        .collect();
    let tx = Transaction::new(1, inputs, outputs, lock_time, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let utxo = UtxoEntry::new(amount, pay_to_script_hash_script(&redeem), utxo_daa, false, None);
    let populated = PopulatedTransaction::new(&tx, vec![utxo.clone(); n as usize]);
    let sig_cache = Cache::new(10_000);
    let reused = SigHashReusedValuesUnsync::new();
    let ctx = EngineCtx::new(&sig_cache).with_reused(&reused);
    let mut vm = match budget {
        Some(_) => {
            let limit = populated.tx.inputs[0].compute_commit.allowed_script_units();
            TxScriptEngine::from_transaction_input_with_script_units_limit(
                &populated,
                &populated.tx.inputs[0],
                0,
                &utxo,
                ctx,
                EngineFlags::default(),
                limit,
            )
        }
        None => TxScriptEngine::from_transaction_input(&populated, &populated.tx.inputs[0], 0, &utxo, ctx, EngineFlags::default()),
    };
    vm.execute()
}

fn destinations() -> Vec<TransactionOutput> {
    (0..3).map(|i| out(F::DEST_AMT[i], F::DEST_SCRIPT_HEX[i])).collect()
}

const BORN: u64 = 1_000_000;

fn staging(unlock: &str, outputs: Vec<TransactionOutput>, lock_time: u64, n: u32) -> Result<(), TxScriptError> {
    run(unlock, F::STAGING_REDEEM_HEX, outputs, F::STAGED, BORN, lock_time, n, Some(10))
}

// ------------------------------------------------------------------ COMPLETE

/// SC1: the bound COMPLETE pays the committed destinations after the delay.
#[test]
fn sc1_bound_complete_after_delay() {
    staging(F::COMPLETE_UNLOCK_HEX, destinations(), BORN + F::DELAY, 1).expect("complete after the delay");
    assert!(staging(F::COMPLETE_UNLOCK_HEX, destinations(), BORN + F::DELAY - 1, 1).is_err(), "one block early");
}

/// SC2: two identical stagings completed together, paying the destinations
/// once, are refused (WC-RT-66).
#[test]
fn sc2_bound_complete_refuses_a_merge() {
    assert!(staging(F::COMPLETE_UNLOCK_HEX, destinations(), BORN + F::DELAY, 2).is_err(), "merged completion");
}

// ---------------------------------------------------------------------- VETO

/// SV1: the bound VETO pays cold immediately, at an ordinary fee and at the cap.
#[test]
fn sv1_bound_veto_to_cold() {
    staging(F::VETO_UNLOCK_HEX, vec![out(F::STAGED - 1_000_000, F::COLD_SCRIPT_HEX)], 0, 1).expect("veto to cold");
    staging(F::VETO_UNLOCK_HEX, vec![out(F::STAGED - F::CAP, F::COLD_SCRIPT_HEX)], 0, 1).expect("veto at the cap");
}

/// SV2: what a relayer who saw the veto secrets could try, and the rest.
#[test]
fn sv2_bound_veto_negatives() {
    let cold = |a| vec![out(a, F::COLD_SCRIPT_HEX)];
    // the WC-RT-66 attack: cold gets the minimum, the miner the rest
    assert!(staging(F::VETO_UNLOCK_HEX, cold(1_000), 0, 1).is_err(), "veto stripped to dust");
    assert!(staging(F::VETO_UNLOCK_HEX, cold(F::STAGED - F::CAP - 1), 0, 1).is_err(), "fee one over the cap");
    assert!(
        staging(F::VETO_UNLOCK_HEX, vec![out(F::STAGED - 1_000_000, F::OTHER_SCRIPT_HEX)], 0, 1).is_err(),
        "redirected"
    );
    assert!(
        staging(F::VETO_UNLOCK_HEX, vec![out(F::STAGED / 2, F::COLD_SCRIPT_HEX), out(F::STAGED / 2 - 1_000_000, F::OTHER_SCRIPT_HEX)], 0, 1)
            .is_err(),
        "a second output"
    );
    assert!(staging(F::VETO_UNLOCK_HEX, cold(F::STAGED - 1_000_000), 0, 2).is_err(), "two inputs");
    assert!(staging(F::VETO_ONE_HEX, cold(F::STAGED - 1_000_000), 0, 1).is_err(), "below the veto threshold");
    // WC-RT-67: secrets revealed for another row veto nothing here
    assert!(staging(F::VETO_WRONG_ROW_HEX, cold(F::STAGED - 1_000_000), 0, 1).is_err(), "another row's secrets");
}

// ------------------------------------------------------------------- UNVAULT

fn staging_output() -> Vec<TransactionOutput> {
    vec![out(F::STAGED, F::STAGING_SCRIPT_HEX)]
}

fn unvault(unlock: &str) -> Result<(), TxScriptError> {
    run(unlock, F::VAULT_REDEEM_HEX, staging_output(), F::STAGED + 100_000_000, 0, F::VALID_FROM, 1, None)
}

/// SU1: with the staging redeem in the witness, the unvault runs all the way
/// into the precompile (the garbage receipt then fails there, as it must).
#[test]
fn su1_unvault_with_the_staging_redeem_reaches_the_precompile() {
    match unvault(F::UNVAULT_OK_HEX) {
        Err(TxScriptError::ZkIntegrity(_)) => {}
        other => panic!("expected to fail inside the precompile, got {other:?}"),
    }
}

/// SU2: a staging redeem that is not output 0's preimage fails before the
/// precompile, so the published redeem is the real one.
#[test]
fn su2_unvault_with_a_wrong_staging_redeem_fails_first() {
    match unvault(F::UNVAULT_WRONG_STAGING_HEX) {
        Err(TxScriptError::ZkIntegrity(_)) => panic!("the wrong staging redeem reached the precompile"),
        Err(_) => {}
        Ok(()) => panic!("garbage receipt must not verify"),
    }
}

// --------------------------------------------------------------- v1 Path A

/// PA1/PA2: the v1 Path A of a new vault runs into the precompile with one
/// input, and refuses a second input before it.
#[test]
fn pa_v1_path_a_takes_one_input() {
    let outs = || vec![out(1_000, F::COLD_SCRIPT_HEX), out(1_000, F::OTHER_SCRIPT_HEX)];
    match run(F::V1_UNLOCK_A_HEX, F::V1_REDEEM_HEX, outs(), 12_345_678_901, 0, 0, 1, None) {
        Err(TxScriptError::ZkIntegrity(_)) => {}
        other => panic!("one input: expected to fail inside the precompile, got {other:?}"),
    }
    match run(F::V1_UNLOCK_A_HEX, F::V1_REDEEM_HEX, outs(), 12_345_678_901, 0, 0, 2, None) {
        Err(TxScriptError::ZkIntegrity(_)) => panic!("a second input reached the precompile"),
        Err(_) => {}
        Ok(()) => panic!("garbage receipt must not verify"),
    }
}
