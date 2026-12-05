//! Scheme 0x03 multi-asset token-spend conformance.
//!
//! What this proves on the real engine (covenant opcodes are always on from
//! rusty-kaspa v2.1.0; the covenants_enabled flag is gone):
//!   T1  ma_journal_reconstruction_fragment rebuilds the 257-byte journal
//!       digest byte-exactly from introspection of a 2-in/2-out token spend.
//!   T2  one-sompi output tamper changes the reconstructed digest.
//!   T3  wrong input count (not 2) is refused by the fragment.
//!   T4  missing / zero covenant id on input 1 is refused.
//!   T5  covenant id of input 1 != output 0 is refused.
//!   T6  a one-bit change to the token input SPK changes the digest (AUD-27:
//!       the journal binds the version-prefixed SPK of input 1).
//!
//! Input 1 carries a real UTXO entry (token SPK, covenant id) because
//! OpTxInputSpk and OpInputCovenantId read the entry, not the input.
//!
//! Copy this file and a fixture into rusty-kaspa crypto/txscript/tests/:
//!   cp wallet/conformance/token_spend_conformance.rs <rk>/crypto/txscript/tests/
//!   python3 wallet/gen_token_spend_fixture.py <rk>/crypto/txscript/tests/fixture_token.rs
//!   cargo test -p kaspa-txscript --test token_spend_conformance -- --nocapture
//!
//! The probe redeem is the journal reconstruction fragment plus an equality
//! check against the expected digest (same vehicle as journal_probe_redeem).
//! It is a test vehicle and must never deploy.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_token;

use kaspa_consensus_core::{
    hashing::sighash::SigHashReusedValuesUnsync,
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        CovenantBinding, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionInput,
        TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};
use kaspa_hashes::Hash;
use kaspa_txscript::{
    caches::Cache, pay_to_script_hash_script, EngineCtx, EngineFlags, TxScriptEngine,
};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// An all-zero id means "no covenant", which the engine reports as ZERO_HASH.
fn cov_or_none(c: [u8; 32]) -> Option<Hash> {
    if c == [0u8; 32] {
        None
    } else {
        Some(Hash::from_bytes(c))
    }
}

fn run_probe(
    unlock_hex: &str,
    redeem_hex: &str,
    input_count: usize,
    out_tamper_sompi: Option<u64>,
    cov_in1: [u8; 32],
    cov_out0: [u8; 32],
) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    run_probe_with_token_in(
        unlock_hex,
        redeem_hex,
        input_count,
        out_tamper_sompi,
        cov_in1,
        cov_out0,
        fixture_token::TOKEN_IN_SCRIPT_HEX,
    )
}

fn run_probe_with_token_in(
    unlock_hex: &str,
    redeem_hex: &str,
    input_count: usize,
    out_tamper_sompi: Option<u64>,
    cov_in1: [u8; 32],
    cov_out0: [u8; 32],
    token_in_script_hex: &str,
) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    let redeem = unhex(redeem_hex);
    let unlock = unhex(unlock_hex);
    let outpoint = TransactionOutpoint::new(
        kaspa_consensus_core::tx::TransactionId::from_bytes(fixture_token::TXID),
        fixture_token::OUTPOINT_INDEX,
    );
    let input = TransactionInput::new_with_compute_budget(
        outpoint,
        unlock,
        0,
        fixture_token::COMPUTE_BUDGET,
    );
    let utxo = UtxoEntry::new(
        fixture_token::INPUT_AMOUNT,
        pay_to_script_hash_script(&redeem),
        0,
        false,
        None,
    );
    let mut inputs = vec![input];
    let mut entries = vec![utxo.clone()];
    // Input 1 is the token UTXO; any further inputs exist only for the
    // wrong-count test and carry a throwaway entry.
    for i in 1..input_count {
        let op = TransactionOutpoint::new(
            kaspa_consensus_core::tx::TransactionId::from_bytes(fixture_token::TOKEN_TXID),
            i as u32,
        );
        inputs.push(TransactionInput::new_with_compute_budget(op, vec![], 0, 0));
        let (spk, cov) = if i == 1 {
            (
                ScriptPublicKey::from_vec(fixture_token::TOKEN_IN_VER, unhex(token_in_script_hex)),
                cov_or_none(cov_in1),
            )
        } else {
            (ScriptPublicKey::from_vec(0, vec![0x51]), None)
        };
        entries.push(UtxoEntry::new(fixture_token::TOKEN_IN_AMOUNT, spk, 0, false, cov));
    }

    // The token input (index 1) authorizes the delivery output's covenant binding.
    let out0 = TransactionOutput::with_covenant(
        out_tamper_sompi.unwrap_or(fixture_token::OUT0_AMT),
        ScriptPublicKey::from_vec(fixture_token::OUT0_VER, unhex(fixture_token::OUT0_SCRIPT_HEX)),
        cov_or_none(cov_out0).map(|id| CovenantBinding::new(1, id)),
    );
    let out1 = TransactionOutput::new(
        fixture_token::OUT1_AMT,
        ScriptPublicKey::from_vec(fixture_token::OUT1_VER, unhex(fixture_token::OUT1_SCRIPT_HEX)),
    );
    let tx = Transaction::new(1, inputs, vec![out0, out1], 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let populated = PopulatedTransaction::new(&tx, entries);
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

#[test]
fn t1_journal_reconstruction_matches() {
    // Unlock: selector-less probe (journal reconstruction + EQUALVERIFY).
    let r = run_probe(
        fixture_token::PROBE_UNLOCK_HEX,
        fixture_token::PROBE_REDEEM_HEX,
        2,
        None,
        fixture_token::COV_ID,
        fixture_token::COV_ID,
    );
    assert!(r.is_ok(), "T1 probe should verify: {:?}", r);
}

#[test]
fn t2_output_tamper_fails() {
    let r = run_probe(
        fixture_token::PROBE_UNLOCK_HEX,
        fixture_token::PROBE_REDEEM_HEX,
        2,
        Some(fixture_token::OUT0_AMT + 1),
        fixture_token::COV_ID,
        fixture_token::COV_ID,
    );
    assert!(r.is_err(), "T2 one-sompi tamper must fail the digest check");
}

#[test]
fn t3_wrong_input_count_fails() {
    let r = run_probe(
        fixture_token::PROBE_UNLOCK_HEX,
        fixture_token::PROBE_REDEEM_HEX,
        3,
        None,
        fixture_token::COV_ID,
        fixture_token::COV_ID,
    );
    assert!(r.is_err(), "T3 three inputs must fail OpTxInputCount == 2");
}

#[test]
fn t4_zero_covenant_id_fails() {
    let r = run_probe(
        fixture_token::PROBE_UNLOCK_HEX,
        fixture_token::PROBE_REDEEM_HEX,
        2,
        None,
        [0u8; 32],
        [0u8; 32],
    );
    assert!(r.is_err(), "T4 zero covenant id must fail");
}

#[test]
fn t5_covenant_id_mismatch_fails() {
    let mut other = fixture_token::COV_ID;
    other[0] ^= 0xff;
    let r = run_probe(
        fixture_token::PROBE_UNLOCK_HEX,
        fixture_token::PROBE_REDEEM_HEX,
        2,
        None,
        fixture_token::COV_ID,
        other,
    );
    assert!(r.is_err(), "T5 input/output covenant id mismatch must fail");
}

#[test]
fn t6_token_input_spk_tamper_fails() {
    let mut tampered = unhex(fixture_token::TOKEN_IN_SCRIPT_HEX);
    let i = tampered.len() / 2;
    tampered[i] ^= 0x01;
    let hex: String = tampered.iter().map(|b| format!("{b:02x}")).collect();
    let r = run_probe_with_token_in(
        fixture_token::PROBE_UNLOCK_HEX,
        fixture_token::PROBE_REDEEM_HEX,
        2,
        None,
        fixture_token::COV_ID,
        fixture_token::COV_ID,
        &hex,
    );
    assert!(r.is_err(), "T6 token input SPK tamper must fail the digest check");
}
