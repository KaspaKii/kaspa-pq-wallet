//! Pre-broadcast gate for a REAL on-chain vault spend.
//!
//! Everything here runs the EXACT bytes that are about to be broadcast: the
//! redeem script of the funded P2SH, the Path A unlock carrying the real
//! succinct receipt, the real outpoint, and the real outputs the journal
//! bound. If this passes, the only remaining failure modes are mempool
//! policy and mass, which the Python side gates separately.
//!
//!   python3 wallet/gen_e2e_fixture.py <export_dir> \
//!       <checkout>/crypto/txscript/tests/fixture_e2e.rs \
//!       --descriptor wallet/tn10/keys/tn10-vault.testnet-only.json
//!   cp wallet/conformance/tn10_anchor_conformance.rs <checkout>/crypto/txscript/tests/
//!   cargo test -p kaspa-txscript --test tn10_anchor_conformance -- --nocapture
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_e2e;

use kaspa_consensus_core::{
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::ScriptUnits,
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput,
        TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};
use kaspa_txscript::{
    caches::Cache, get_zk_script_units_upper_bound, pay_to_script_hash_script, EngineCtx,
    EngineFlags, TxScriptEngine,
};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn flags() -> EngineFlags {
    EngineFlags::default()
}

fn outputs() -> Vec<TransactionOutput> {
    vec![
        TransactionOutput::new(
            fixture_e2e::OUT0_AMT,
            ScriptPublicKey::from_vec(fixture_e2e::OUT0_VER, unhex(fixture_e2e::OUT0_SCRIPT_HEX)),
        ),
        TransactionOutput::new(
            fixture_e2e::OUT1_AMT,
            ScriptPublicKey::from_vec(fixture_e2e::OUT1_VER, unhex(fixture_e2e::OUT1_SCRIPT_HEX)),
        ),
    ]
}

fn run(budget: u16, outs: Vec<TransactionOutput>) -> Result<(), kaspa_txscript_errors::TxScriptError> {
    let redeem = unhex(fixture_e2e::REDEEM_HEX);
    let unlock = unhex(fixture_e2e::UNLOCK_A_HEX);
    let outpoint =
        TransactionOutpoint::new(TransactionId::from_bytes(fixture_e2e::TXID), fixture_e2e::OUTPOINT_INDEX);
    let input = TransactionInput::new_with_compute_budget(outpoint, unlock, 0, budget);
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
        flags(),
    );
    vm.execute()
}

/// A1: the transaction about to be broadcast spends the funded vault through
/// Path A, with the journal reconstructed in-script from introspection over
/// the real bound context, verified by the real tag-0x21 precompile.
#[test]
fn a1_real_spend_verifies() {
    run(fixture_e2e::COMPUTE_BUDGET, outputs()).expect("the spend about to be broadcast must verify");
}

/// A2: the binding is load-bearing. Move one satoshi between the bound
/// outputs and the reconstruction must diverge from the committed journal.
#[test]
fn a2_negative_altered_output_amount_fails() {
    let mut outs = outputs();
    outs[0] = TransactionOutput::new(outs[0].value + 1, outs[0].script_public_key.clone());
    assert!(run(fixture_e2e::COMPUTE_BUDGET, outs).is_err(), "an altered output must break the binding");
}

/// A3: redirecting a bound output to another script must fail. Without this,
/// a receipt in flight could be re-aimed by whoever relays it.
#[test]
fn a3_negative_redirected_output_fails() {
    let mut outs = outputs();
    let mut script = unhex(fixture_e2e::OUT0_SCRIPT_HEX);
    script[1] ^= 0xff;
    outs[0] = TransactionOutput::new(outs[0].value, ScriptPublicKey::from_vec(fixture_e2e::OUT0_VER, script));
    assert!(run(fixture_e2e::COMPUTE_BUDGET, outs).is_err(), "a redirected output must break the binding");
}

/// A4 (MEASURED BEHAVIOUR, not a wish): the script engine does NOT enforce
/// the declared compute budget. The same spend executes successfully with a
/// declared budget of zero. The budget is therefore checked by mass
/// validation in the mempool and consensus, not by script execution.
///
/// This matters twice over. It means A1 passing tells you nothing about
/// whether the broadcast budget is adequate, which is why A5 exists. And it
/// means an under-declared budget is not a script failure but a rejected or
/// unminable transaction, which is a very different symptom to debug.
///
/// Pinned as an assertion so that a release which starts enforcing this in
/// the engine surfaces here rather than as a surprise on-chain rejection.
#[test]
fn a4_engine_does_not_enforce_the_declared_budget() {
    assert!(
        run(0, outputs()).is_ok(),
        "engine behaviour changed: it now enforces the declared compute budget"
    );
}

/// A5: and it must be sufficient, according to the same consensus helper the
/// mempool uses to decide what to require.
#[test]
fn a5_declared_budget_covers_the_measured_requirement() {
    let redeem = unhex(fixture_e2e::REDEEM_HEX);
    let unlock = unhex(fixture_e2e::UNLOCK_A_HEX);
    let spk = pay_to_script_hash_script(&redeem);
    let ScriptUnits(units) =
        get_zk_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(&unlock, &spk);
    let needed = (units / 100).div_ceil(100);
    println!("A5: measured {needed} compute-budget units, declaring {}", fixture_e2e::COMPUTE_BUDGET);
    assert!(
        needed <= fixture_e2e::COMPUTE_BUDGET as u64,
        "declared budget {} is below the measured requirement {needed}",
        fixture_e2e::COMPUTE_BUDGET
    );
}
