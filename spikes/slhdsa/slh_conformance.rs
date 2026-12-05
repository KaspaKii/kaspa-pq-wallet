//! In-script SLH-DSA (FIPS 205, SLH-DSA-SHA2-128s) vault conformance: MEASUREMENT SPIKE.
//!
//! What this proves on the real engine (rusty-kaspa v2.1.0, metered exactly as
//! consensus check_scripts_sequential meters it: the input's
//! compute_commit.allowed_script_units() passed to
//! from_transaction_input_with_script_units_limit):
//!   S1  a valid K-of-N signature set spends at the exact covering budget, and
//!       the engine's script units equal the Python model's prediction
//!   S2  one compute-budget unit less fails on the meter
//!   S3  a tampered signature fails: a WOTS+ chain value one step ahead (a
//!       "wrong digit"), a flipped R bit, a flipped FORS or top-layer
//!       authentication-path bit, a witness item one byte short
//!   S4  a tampered output (amount or script) fails
//!   S5  the signature replayed on a second deposit to the same address fails
//!   S6  K-1 signatures, one signer used twice, a slot out of range, and a
//!       signature under another slot's key, fail
//!   S7  stateless re-signing: the same keys sign the fee-bumped spend and it
//!       is valid; nothing about the first signature has to be remembered
//!   S8  Path B recovers at its lock time and not before
//!   S9  an added fee-paying input leaves the signature valid
//!   A1  NIST ACVP SLH-DSA-SHA2-128s sigVer vectors (pure and internal
//!       interfaces): every published passing signature verifies inside the
//!       engine through the vault's own signer block, at the predicted units;
//!       every failing one is rejected by the script, not the meter
//!   D1  differential: random, invalid signatures; the script's computed
//!       hypertree root equals the Python reference's (a probe compares it
//!       with the reference's value instead of PK.root), at the predicted
//!       units; one expected-root bit flipped fails
//!   M1  prints redeem size, unlock size, script units, budget, and the
//!       consensus compute / transient / storage mass of each spend, and how
//!       much of each limit is left
//!
//! Negative cases run with the maximum budget, so a failure is the script's
//! verdict and never the meter's.
//!
//! Stage with spikes/slhdsa/run.sh. Test vehicle only: never deploy.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_slh;

use fixture_slh::{Case, CASES, DIFFS, KATS};
use kaspa_consensus_core::{
    config::params::MAINNET_PARAMS,
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::{ComputeBudget, MassCalculator, ScriptUnits},
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint,
        TransactionOutput, UtxoEntry,
    },
};
use kaspa_txscript::{caches::Cache, pay_to_script_hash_script, EngineCtx, EngineFlags, TxScriptEngine};
use kaspa_txscript_errors::TxScriptError;

type Outs = [(u16, &'static [u8], u64); 2];

/// The zk Path A spend, as measured on v2.1.0 (docs/VERSIONS.md,
/// pqvault_conformance t5/t6), and the in-script LMS 2-of-3 h=10 spend
/// (spikes/wots/FINDINGS.md section 4).
const PATH_A_COMPUTE_MASS: u64 = 474_136;
const PATH_A_TRANSIENT_MASS: u64 = 893_664;
const LMS_H10_COMPUTE_MASS: u64 = 39_252;
const LMS_H10_TRANSIENT_MASS: u64 = 141_288;

struct Spend {
    outs: Outs,
    txid: [u8; 32],
    lock_time: u64,
    budget: u16,
    fee_input: bool,
}

impl Spend {
    fn new(budget: u16) -> Self {
        Spend { outs: fixture_slh::OUTS, txid: fixture_slh::TXID, lock_time: 0, budget, fee_input: false }
    }
}

/// A second, unrelated input that only adds fee. Its own script is not run
/// here: only the vault input's verdict is under test.
const FEE_INPUT_AMOUNT: u64 = 100_000_000;

fn build_tx(unlock: &[u8], s: &Spend) -> Transaction {
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes(s.txid), fixture_slh::OUTPOINT_INDEX);
    let mut inputs = vec![TransactionInput::new_with_compute_budget(outpoint, unlock.to_vec(), 0, s.budget)];
    if s.fee_input {
        let fee_outpoint = TransactionOutpoint::new(TransactionId::from_bytes(fixture_slh::OTHER_TXID), 0);
        inputs.push(TransactionInput::new_with_compute_budget(fee_outpoint, vec![], 0, 0));
    }
    let outputs = s
        .outs
        .iter()
        .map(|(ver, script, amount)| TransactionOutput::new(*amount, ScriptPublicKey::from_vec(*ver, script.to_vec())))
        .collect();
    Transaction::new(1, inputs, outputs, s.lock_time, SUBNETWORK_ID_NATIVE, 0, vec![])
}

fn utxo(redeem: &[u8]) -> UtxoEntry {
    UtxoEntry::new(fixture_slh::INPUT_AMOUNT, pay_to_script_hash_script(redeem), 0, false, None)
}

/// Execute input 0 as consensus does and return the script units it used.
fn run(redeem: &[u8], unlock: &[u8], s: &Spend) -> Result<u64, TxScriptError> {
    let tx = build_tx(unlock, s);
    let entry = utxo(redeem);
    let mut entries = vec![entry.clone()];
    if s.fee_input {
        entries.push(UtxoEntry::new(FEE_INPUT_AMOUNT, ScriptPublicKey::from_vec(0, vec![0x51]), 0, false, None));
    }
    let populated = PopulatedTransaction::new(&tx, entries);
    let sig_cache = Cache::new(10_000);
    let reused = SigHashReusedValuesUnsync::new();
    let limit = populated.tx.inputs[0].compute_commit.allowed_script_units();
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &populated,
        &populated.tx.inputs[0],
        0,
        &entry,
        EngineCtx::new(&sig_cache).with_reused(&reused),
        EngineFlags::default(),
        limit,
    );
    vm.execute()?;
    Ok(vm.used_script_units().0)
}

fn exact_budget_for(units: u64) -> u16 {
    ComputeBudget::checked_covering_script_units(ScriptUnits(units)).expect("fits u16").value()
}

/// The smallest declared budget that covers the spend, from the engine's own
/// measurement at the maximum budget.
fn exact_budget(c: &Case) -> u16 {
    exact_budget_for(run(c.redeem, c.unlock, &Spend::new(u16::MAX)).expect("valid spend"))
}

fn must_fail(label: &str, what: &str, r: Result<u64, TxScriptError>) {
    match r {
        Ok(units) => panic!("{label}: {what} SPENT ({units} units)"),
        Err(TxScriptError::ExceededCommittedScriptUnits { .. }) => {
            panic!("{label}: {what} failed on the meter, not the script")
        }
        Err(e) => println!("{label:<22} {what:<26} -> {e}"),
    }
}

fn negative(c: &Case, name: &str) -> Option<&'static [u8]> {
    c.negatives.iter().find(|(n, _)| *n == name).map(|(_, u)| *u)
}

#[test]
fn s1_valid_signature_spends_at_exact_budget() {
    for c in CASES {
        let budget = exact_budget(c);
        let units = run(c.redeem, c.unlock, &Spend::new(budget)).expect("valid spend at exact budget");
        assert_eq!(units, c.predicted_units, "{}: engine and model disagree", c.label);
        println!("{:<22} spends at {budget} CBU, {units} script units (model {})", c.label, c.predicted_units);
    }
}

#[test]
fn s2_one_budget_unit_less_fails_on_the_meter() {
    for c in CASES {
        let budget = exact_budget(c);
        let r = run(c.redeem, c.unlock, &Spend::new(budget - 1));
        assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{}: {r:?}", c.label);
    }
}

#[test]
fn s3_tampered_signature_fails() {
    for c in CASES {
        for name in ["wrong_digit", "flipped_R", "fors_auth_bit", "top_auth_bit", "truncated_item"] {
            must_fail(c.label, name, run(c.redeem, negative(c, name).unwrap(), &Spend::new(u16::MAX)));
        }
    }
}

#[test]
fn s4_tampered_output_fails() {
    for c in CASES {
        let mut s = Spend::new(u16::MAX);
        s.outs[0].2 += 1;
        must_fail(c.label, "output 0 amount + 1 sompi", run(c.redeem, c.unlock, &s));
        let mut script = fixture_slh::OUTS[1].1.to_vec();
        script[10] ^= 0x01;
        let script: &'static [u8] = Box::leak(script.into_boxed_slice());
        let mut s = Spend::new(u16::MAX);
        s.outs[1].1 = script;
        must_fail(c.label, "output 1 script bit flip", run(c.redeem, c.unlock, &s));
    }
}

#[test]
fn s5_replay_on_second_deposit_fails() {
    for c in CASES {
        let mut s = Spend::new(u16::MAX);
        s.txid = fixture_slh::OTHER_TXID;
        must_fail(c.label, "replay on other outpoint", run(c.redeem, c.unlock, &s));
    }
}

#[test]
fn s6_wrong_signer_set_fails() {
    for c in CASES {
        let mut names = vec!["out_of_range_slot", "wrong_slot_claimed"];
        if c.k >= 2 {
            names.extend(["k_minus_1_signatures", "duplicate_slot"]);
        }
        for name in names {
            must_fail(c.label, name, run(c.redeem, negative(c, name).unwrap(), &Spend::new(u16::MAX)));
        }
    }
}

#[test]
fn s7_stateless_re_sign_is_valid() {
    for c in CASES.iter().filter(|c| !c.unlock_bump.is_empty()) {
        let mut bump = Spend::new(u16::MAX);
        bump.outs = fixture_slh::OUTS_BUMP;
        run(c.redeem, c.unlock_bump, &bump).expect("the fee-bump re-sign by the same keys is valid");
        run(c.redeem, c.unlock, &Spend::new(u16::MAX)).expect("the first signature is still valid");
        must_fail(c.label, "first signature on bumped tx", run(c.redeem, c.unlock, &bump));
        println!("{:<22} re-signed by the same keys: both spends valid on their own transaction", c.label);
    }
}

#[test]
fn s8_path_b_recovers_at_lock_time_only() {
    for c in CASES {
        let mut s = Spend::new(u16::MAX);
        s.lock_time = fixture_slh::RECOVERY_LOCK_TIME;
        run(c.redeem, c.path_b, &s).expect("Path B at its lock time");
        s.lock_time -= 1;
        must_fail(c.label, "Path B before lock time", run(c.redeem, c.path_b, &s));
    }
}

#[test]
fn s9_fee_input_added_keeps_the_signature_valid() {
    for c in CASES {
        let mut s = Spend::new(u16::MAX);
        s.fee_input = true;
        run(c.redeem, c.unlock, &s).expect("an added fee input does not change M");
    }
}

#[test]
fn a1_acvp_sigver_vectors_in_the_engine() {
    let (mut accepted, mut rejected) = (0, 0);
    for k in KATS {
        let r = run(k.redeem, k.unlock, &Spend::new(u16::MAX));
        let label = format!("ACVP tcId {} {}", k.tc_id, k.interface);
        if k.passed {
            let units = r.unwrap_or_else(|e| panic!("{label}: NIST passing vector rejected: {e}"));
            assert_eq!(units, k.predicted_units, "{label}: engine and model disagree");
            println!("{label:<22} NIST pass -> verified in script, {units} script units");
            accepted += 1;
        } else {
            must_fail(&label, "NIST fail vector", r);
            rejected += 1;
        }
    }
    println!("A1 {accepted} NIST passing vectors verified, {rejected} NIST failing vectors rejected");
    assert!(accepted >= 2 && rejected >= 2);
}

#[test]
fn d1_differential_root_matches_the_reference() {
    for (i, d) in DIFFS.iter().enumerate() {
        let units = run(d.redeem, d.unlock, &Spend::new(u16::MAX))
            .unwrap_or_else(|e| panic!("differential probe {i}: script root differs from the reference: {e}"));
        assert_eq!(units, d.predicted_units, "differential probe {i}: engine and model disagree");
    }
    println!("D1 {} random signatures: script root == reference root, units == model", DIFFS.len());
    let r = run(fixture_slh::DIFF_BAD_REDEEM, fixture_slh::DIFF_BAD_UNLOCK, &Spend::new(u16::MAX));
    must_fail("D1", "expected root bit flipped", r);
}

#[test]
fn m1_measure() {
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let limits = MAINNET_PARAMS.block_mass_limits;
    let cap = MAINNET_PARAMS.max_signature_script_len;
    println!(
        "M1 rusty-kaspa v2.1.0, MAINNET_PARAMS limits: compute {} transient {} storage {}, max sig script {} B",
        limits.compute, limits.transient, limits.storage, cap
    );
    println!(
        "{:<22} {:>7} {:>7} {:>9} {:>6} {:>8} {:>8} {:>8} {:>5} {:>9}",
        "case", "redeem", "unlock", "units", "budget", "compute", "transnt", "storage", "depth", "minfeeKAS"
    );
    for c in CASES {
        let budget = exact_budget(c);
        let s = Spend::new(budget);
        let units = run(c.redeem, c.unlock, &s).expect("valid spend");
        assert_eq!(units, c.predicted_units, "{}", c.label);
        let tx = build_tx(c.unlock, &s);
        let nc = calc.calc_non_contextual_masses(&tx);
        let populated = PopulatedTransaction::new(&tx, vec![utxo(c.redeem)]);
        let storage = calc.calc_contextual_masses(&populated).expect("storage mass").storage_mass;
        assert!(nc.compute_mass <= limits.compute && nc.transient_mass <= limits.transient && storage <= limits.storage);
        assert!(c.unlock.len() <= cap);
        // Mempool relay floor: max(compute, transient normalised to the
        // compute limit) at 100,000 sompi per 1,000 grams (check_transaction_standard).
        let fee_mass = nc.compute_mass.max(nc.transient_mass * limits.compute / limits.transient);
        println!(
            "{:<22} {:>7} {:>7} {:>9} {:>6} {:>8} {:>8} {:>8} {:>5} {:>9.5}",
            c.label,
            c.redeem.len(),
            c.unlock.len(),
            units,
            budget,
            nc.compute_mass,
            nc.transient_mass,
            storage,
            c.predicted_max_depth,
            (fee_mass * 100_000 / 1000) as f64 / 1e8
        );
        println!(
            "{:<22} headroom: sig script {} B, transient {}, compute {}; per block {} (transient) / {} (compute)",
            "",
            cap - c.unlock.len(),
            limits.transient - nc.transient_mass,
            limits.compute - nc.compute_mass,
            limits.transient / nc.transient_mass,
            limits.compute / nc.compute_mass
        );
        println!(
            "{:<22} vs Path A: compute 1/{:.2}, transient 1/{:.2}; vs LMS h=10 2-of-3: compute x{:.2}, transient x{:.2}",
            "",
            PATH_A_COMPUTE_MASS as f64 / nc.compute_mass as f64,
            PATH_A_TRANSIENT_MASS as f64 / nc.transient_mass as f64,
            nc.compute_mass as f64 / LMS_H10_COMPUTE_MASS as f64,
            nc.transient_mass as f64 / LMS_H10_TRANSIENT_MASS as f64
        );
    }
}
