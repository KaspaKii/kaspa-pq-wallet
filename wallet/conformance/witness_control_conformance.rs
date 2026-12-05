//! Does the vault still verify if control_id comes from the WITNESS instead
//! of the redeem script?
//!
//! Why it matters: the redeem script's control_id push is baked into the P2SH
//! address. If consensus ever changes ALLOWED_CONTROL_ROOT, every funded vault
//! address is stranded, because a funded script cannot be edited. If the
//! witness supplies control_id instead, the address does not commit to it and
//! a control-root change costs a re-proof, not the funds.
//!
//! W1 shows the variant verifies. W2 shows it is not a weakening: a
//! control_id the witness invents is rejected, because the precompile
//! requires it to match the one decoded from the seal and to verify as a
//! merkle inclusion under the consensus ALLOWED_CONTROL_ROOT.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_e2e;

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

fn run(unlock_hex: &str) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    let redeem = unhex(fixture_e2e::REDEEM_HEX);
    let unlock = unhex(unlock_hex);
    let outpoint =
        TransactionOutpoint::new(TransactionId::from_bytes(fixture_e2e::TXID), fixture_e2e::OUTPOINT_INDEX);
    let input = TransactionInput::new_with_compute_budget(outpoint, unlock, 0, fixture_e2e::COMPUTE_BUDGET);
    let outs = vec![
        TransactionOutput::new(
            fixture_e2e::OUT0_AMT,
            ScriptPublicKey::from_vec(fixture_e2e::OUT0_VER, unhex(fixture_e2e::OUT0_SCRIPT_HEX)),
        ),
        TransactionOutput::new(
            fixture_e2e::OUT1_AMT,
            ScriptPublicKey::from_vec(fixture_e2e::OUT1_VER, unhex(fixture_e2e::OUT1_SCRIPT_HEX)),
        ),
    ];
    let tx = Transaction::new(1, vec![input], outs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let utxo = UtxoEntry::new(fixture_e2e::INPUT_AMOUNT, pay_to_script_hash_script(&redeem), 0, false, None);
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

/// W0: guard. The fixture generator emits both vault shapes, and W1/W2 only
/// mean anything for the witness form.
#[test]
fn w0_fixture_is_actually_the_witness_form() {
    assert!(
        fixture_e2e::CONTROL_ID_IN_WITNESS,
        "this fixture was generated for a legacy vault; W1/W2 would prove nothing"
    );
}

#[test]
fn w1_witness_supplied_control_id_verifies() {
    run(fixture_e2e::UNLOCK_A_HEX).expect("witness-supplied control_id must verify");
}

#[test]
fn w2_witness_cannot_choose_its_own_control_id() {
    assert!(
        run(fixture_e2e::UNLOCK_BAD_CONTROL_HEX).is_err(),
        "a control_id the witness invented must be rejected"
    );
}
