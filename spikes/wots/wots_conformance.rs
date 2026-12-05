//! In-script LM-OTS (WOTS, n=32, w=16) vault conformance: MEASUREMENT SPIKE.
//!
//! What this proves on the real engine (rusty-kaspa v2.1.0, metered exactly as
//! consensus check_scripts_sequential meters it: the input's
//! compute_commit.allowed_script_units() passed to
//! from_transaction_input_with_script_units_limit):
//!   W1  a valid K-of-N signature set spends at the exact covering budget, and
//!       the engine's script units equal the Python model's prediction
//!   W2  one compute-budget unit less fails on the meter
//!   W3  a chain value one step ahead (a "wrong digit") fails
//!   W4  a flipped randomizer fails
//!   W5  a tampered output (amount or script) fails
//!   W6  the signature replayed on a second deposit to the same address fails
//!   W7  a reused-key forgery attempt (both signatures of an unsafe fee-bump
//!       re-sign, ground for the attacker's outputs) fails
//!   W8  K-1 signatures fail
//!   W9  one signer's signature used twice fails
//!   W10 a slot out of range, or a signature under another slot's key, fails
//!   W11 Path B recovers at its lock time and not before
//!   W12 K=4 exceeds the 244-item stack limit
//!   W13 an added fee-paying input leaves the signature valid (M binds the
//!       vault input and both outputs only), so fees can rise without a
//!       second signature
//!   L1  RFC 8554 Appendix F Test Case 2 (LMS_SHA256_M32_H10 over
//!       LMOTS_SHA256_N32_W4): the published signature verifies inside the
//!       engine through the vault's own signer block; one path bit flipped fails
//!   L2  LMS slots: a wrong, non-canonical or out-of-range leaf index, and a
//!       tampered or truncated authentication path, fail
//!   M1  prints redeem size, unlock size, script units, budget, and the
//!       consensus compute / transient / storage mass of each spend
//!
//! Negative cases run with the maximum budget, so a failure is the script's
//! verdict and never the meter's.
//!
//! Stage with spikes/wots/run.sh. Test vehicle only: never deploy.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_wots;

use fixture_wots::{Case, Expect, CASES};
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

/// The zk Path A spend this replaces, as measured on v2.1.0 (docs/VERSIONS.md,
/// pqvault_conformance t5/t6).
const PATH_A_SCRIPT_UNITS: u64 = 25_000_000;
const PATH_A_COMPUTE_MASS: u64 = 474_136;
const PATH_A_TRANSIENT_MASS: u64 = 893_664;
const PATH_A_UNLOCK_BYTES: u64 = 223_164;

struct Spend {
    outs: Outs,
    txid: [u8; 32],
    lock_time: u64,
    budget: u16,
    fee_input: bool,
}

impl Spend {
    fn new(budget: u16) -> Self {
        Spend { outs: fixture_wots::OUTS, txid: fixture_wots::TXID, lock_time: 0, budget, fee_input: false }
    }
}

/// A second, unrelated input that only adds fee. Its own script is not run
/// here: only the vault input's verdict is under test.
const FEE_INPUT_AMOUNT: u64 = 100_000_000;

fn build_tx(unlock: &[u8], s: &Spend) -> Transaction {
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes(s.txid), fixture_wots::OUTPOINT_INDEX);
    let mut inputs = vec![TransactionInput::new_with_compute_budget(outpoint, unlock.to_vec(), 0, s.budget)];
    if s.fee_input {
        let fee_outpoint = TransactionOutpoint::new(TransactionId::from_bytes(fixture_wots::OTHER_TXID), 0);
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
    UtxoEntry::new(fixture_wots::INPUT_AMOUNT, pay_to_script_hash_script(redeem), 0, false, None)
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

fn spendable() -> impl Iterator<Item = &'static Case> {
    CASES.iter().filter(|c| matches!(c.expect, Expect::Spend))
}

/// The smallest declared budget that covers the spend, from the engine's own
/// measurement at the maximum budget.
fn exact_budget(c: &Case) -> u16 {
    let units = run(c.redeem, c.unlock, &Spend::new(u16::MAX)).expect("valid spend");
    ComputeBudget::checked_covering_script_units(ScriptUnits(units)).expect("fits u16").value()
}

fn must_fail(c: &Case, what: &str, r: Result<u64, TxScriptError>) {
    match r {
        Ok(units) => panic!("{}: {what} SPENT ({units} units)", c.label),
        Err(TxScriptError::ExceededCommittedScriptUnits { .. }) => {
            panic!("{}: {what} failed on the meter, not the script", c.label)
        }
        Err(e) => println!("{:<21} {what:<28} -> {e}", c.label),
    }
}

fn negative(c: &Case, name: &str) -> Option<&'static [u8]> {
    c.negatives.iter().find(|(n, _)| *n == name).map(|(_, u)| *u)
}

#[test]
fn w1_valid_signature_spends_at_exact_budget() {
    for c in spendable() {
        let budget = exact_budget(c);
        let units = run(c.redeem, c.unlock, &Spend::new(budget)).expect("valid spend at exact budget");
        assert_eq!(units, c.predicted_units, "{}: engine and model disagree", c.label);
    }
}

#[test]
fn w2_one_budget_unit_less_fails_on_the_meter() {
    for c in spendable() {
        let budget = exact_budget(c);
        let r = run(c.redeem, c.unlock, &Spend::new(budget - 1));
        assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{}: {r:?}", c.label);
    }
}

#[test]
fn w3_wrong_digit_fails() {
    for c in spendable() {
        must_fail(c, "wrong_digit", run(c.redeem, negative(c, "wrong_digit").unwrap(), &Spend::new(u16::MAX)));
    }
}

#[test]
fn w4_flipped_randomizer_fails() {
    for c in spendable() {
        let u = negative(c, "flipped_randomizer").unwrap();
        must_fail(c, "flipped_randomizer", run(c.redeem, u, &Spend::new(u16::MAX)));
    }
}

#[test]
fn w5_tampered_output_fails() {
    for c in spendable() {
        let mut s = Spend::new(u16::MAX);
        s.outs[0].2 += 1;
        must_fail(c, "output 0 amount + 1 sompi", run(c.redeem, c.unlock, &s));
        let mut script = fixture_wots::OUTS[1].1.to_vec();
        script[10] ^= 0x01;
        let script: &'static [u8] = Box::leak(script.into_boxed_slice());
        let mut s = Spend::new(u16::MAX);
        s.outs[1].1 = script;
        must_fail(c, "output 1 script bit flip", run(c.redeem, c.unlock, &s));
    }
}

#[test]
fn w6_replay_on_second_deposit_fails() {
    for c in spendable() {
        let mut s = Spend::new(u16::MAX);
        s.txid = fixture_wots::OTHER_TXID;
        must_fail(c, "replay on other outpoint", run(c.redeem, c.unlock, &s));
    }
}

#[test]
fn w7_reused_key_forgery_attempt_fails() {
    for c in spendable() {
        // Bare keys: the unsafe re-sign is itself a valid spend of the bumped
        // tx, which is exactly why it leaks: two valid signatures per one-time
        // key. LMS: the re-sign takes a fresh leaf and leaks nothing; the
        // forgery below uses a second signature on one reused leaf.
        let mut bump = Spend::new(u16::MAX);
        bump.outs = fixture_wots::OUTS_BUMP;
        run(c.redeem, c.unlock_bump, &bump).expect("the fee-bump re-sign is valid on its own");
        let mut s = Spend::new(u16::MAX);
        s.outs = fixture_wots::ATTACK_OUTS;
        must_fail(c, "reused-key forgery", run(c.redeem, c.unlock_forged, &s));
        for (slot, reached, p) in c.forgery {
            println!(
                "{:<21} slot {slot}: best of 2^14 trials reached {reached}/67 chains; one trial succeeds with p = 2^{:.1}",
                c.label,
                p.log2()
            );
        }
    }
}

#[test]
fn w8_k_minus_1_signatures_fail() {
    for c in spendable().filter(|c| c.k >= 2) {
        let u = negative(c, "k_minus_1_signatures").unwrap();
        must_fail(c, "k_minus_1_signatures", run(c.redeem, u, &Spend::new(u16::MAX)));
    }
}

#[test]
fn w9_duplicate_slot_fails() {
    for c in spendable().filter(|c| c.k >= 2) {
        let u = negative(c, "duplicate_slot").unwrap();
        must_fail(c, "duplicate_slot", run(c.redeem, u, &Spend::new(u16::MAX)));
    }
}

#[test]
fn w10_slot_out_of_range_or_wrong_key_fails() {
    for c in spendable() {
        for name in ["out_of_range_slot", "wrong_slot_claimed"] {
            must_fail(c, name, run(c.redeem, negative(c, name).unwrap(), &Spend::new(u16::MAX)));
        }
    }
}

#[test]
fn w11_path_b_recovers_at_lock_time_only() {
    for c in CASES {
        let mut s = Spend::new(u16::MAX);
        s.lock_time = fixture_wots::RECOVERY_LOCK_TIME;
        run(c.redeem, c.path_b, &s).expect("Path B at its lock time");
        s.lock_time -= 1;
        must_fail(c, "Path B before lock time", run(c.redeem, c.path_b, &s));
    }
}

#[test]
fn w12_k4_exceeds_the_stack_limit() {
    for c in CASES.iter().filter(|c| matches!(c.expect, Expect::StackLimit)) {
        let r = run(c.redeem, c.unlock, &Spend::new(u16::MAX));
        assert!(matches!(r, Err(TxScriptError::StackSizeExceeded(_, 244))), "{}: {r:?}", c.label);
        println!("{:<21} unlock {} B -> {:?}", c.label, c.unlock.len(), r.unwrap_err());
    }
}

#[test]
fn w13_fee_input_added_keeps_the_signature_valid() {
    for c in spendable() {
        let mut s = Spend::new(u16::MAX);
        s.fee_input = true;
        run(c.redeem, c.unlock, &s).expect("an added fee input does not change M");
    }
}

#[test]
fn l1_rfc8554_test_case_2_verifies_in_the_engine() {
    let units = run(fixture_wots::KAT_REDEEM, fixture_wots::KAT_UNLOCK, &Spend::new(u16::MAX))
        .expect("RFC 8554 Test Case 2 top-level signature must verify in script");
    assert_eq!(units, fixture_wots::KAT_PREDICTED_UNITS, "engine and model disagree");
    println!("L1 RFC 8554 TC2 (H10, W4, SHA-256) verified in script: {units} script units");
    let r = run(fixture_wots::KAT_REDEEM, fixture_wots::KAT_UNLOCK_TAMPERED, &Spend::new(u16::MAX));
    assert!(r.is_err() && !matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{r:?}");
    println!("L1 one path bit flipped -> {}", r.unwrap_err());
}

#[test]
fn l2_lms_leaf_index_and_path_tamper_fail() {
    for c in spendable().filter(|c| c.height > 0) {
        for name in
            ["wrong_leaf_index", "noncanonical_leaf_index", "leaf_index_out_of_range", "path_tampered", "path_truncated"]
        {
            must_fail(c, name, run(c.redeem, negative(c, name).unwrap(), &Spend::new(u16::MAX)));
        }
    }
}

#[test]
fn m1_measure() {
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let limits = MAINNET_PARAMS.block_mass_limits;
    println!(
        "M1 rusty-kaspa v2.1.0, MAINNET_PARAMS limits: compute {} transient {} storage {}, max sig script {} B",
        limits.compute, limits.transient, limits.storage, MAINNET_PARAMS.max_signature_script_len
    );
    println!(
        "{:<21} {:>7} {:>7} {:>10} {:>6} {:>8} {:>8} {:>8} {:>5} {:>9}",
        "case", "redeem", "unlock", "units", "budget", "compute", "transnt", "storage", "depth", "minfeeKAS"
    );
    for c in spendable() {
        let budget = exact_budget(c);
        let s = Spend::new(budget);
        let units = run(c.redeem, c.unlock, &s).expect("valid spend");
        assert_eq!(units, c.predicted_units, "{}", c.label);
        let tx = build_tx(c.unlock, &s);
        let nc = calc.calc_non_contextual_masses(&tx);
        let populated = PopulatedTransaction::new(&tx, vec![utxo(c.redeem)]);
        let storage = calc.calc_contextual_masses(&populated).expect("storage mass").storage_mass;
        assert!(nc.compute_mass <= limits.compute && nc.transient_mass <= limits.transient && storage <= limits.storage);
        assert!(c.unlock.len() <= MAINNET_PARAMS.max_signature_script_len);
        // Mempool relay floor: max(compute, transient normalised to the
        // compute limit) at 100,000 sompi per 1,000 grams (check_transaction_standard).
        let fee_mass = nc.compute_mass.max(nc.transient_mass * limits.compute / limits.transient);
        println!(
            "{:<21} {:>7} {:>7} {:>10} {:>6} {:>8} {:>8} {:>8} {:>5} {:>9.5}",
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
            "{:<21} vs Path A: units 1/{:.0}, compute 1/{:.1} ({:.1}% of block), transient 1/{:.1} ({:.1}% of block), unlock 1/{:.1}",
            "",
            PATH_A_SCRIPT_UNITS as f64 / units as f64,
            PATH_A_COMPUTE_MASS as f64 / nc.compute_mass as f64,
            100.0 * nc.compute_mass as f64 / limits.compute as f64,
            PATH_A_TRANSIENT_MASS as f64 / nc.transient_mass as f64,
            100.0 * nc.transient_mass as f64 / limits.transient as f64,
            PATH_A_UNLOCK_BYTES as f64 / c.unlock.len() as f64
        );
    }
}
