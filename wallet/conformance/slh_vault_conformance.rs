//! SLH-DSA vault engine conformance (docs/SLH-DSA-VAULT.md): the PRODUCT redeem.
//!
//! Every script comes from the wallet (wallet/slh/gen_conformance_fixture.py
//! calls wallet.slh.vault and wallet.pqvault); this file only builds
//! transactions and runs the real engine, metered exactly as consensus meters
//! it: the input's compute_commit.allowed_script_units() passed to
//! from_transaction_input_with_script_units_limit. Masses come from the
//! consensus MassCalculator with MAINNET_PARAMS. Cases, for a 1-of-3, a 2-of-3
//! and a 3-of-3 (allow_k3) vault:
//!   V1  the honest spend, as pq vault spend assembles it, spends at the exact
//!       covering budget, and the engine's script units equal the Python
//!       model's (wallet.slh.engine) to the unit
//!   V2  one budget unit less fails on the meter
//!   V3  a tampered signature fails: a layer-0 WOTS+ chain value one step
//!       ahead (a "wrong digit"), a flipped R bit
//!   V4  a tampered output fails: output 0 amount minus 1 sompi, one bit of
//!       output 1's script
//!   V5  K-1 signatures, one signer twice, a valid signature filed under
//!       another slot, fail
//!   V6  the honest unlock in a transaction with a second input fails on
//!       input 0 (the one-input rule, WC-RT-70)
//!   V7  a quorum-signed spend one sompi over the in-script fee cap fails; a
//!       quorum-signed spend at exactly the cap spends
//!   V8  bound Path B: at the horizon, to the pinned destination, fee equal to
//!       the cap, spends; lock time one below the horizon, fee cap plus 1,
//!       another destination, and two outputs, fail
//!   V9  the valid spend replayed against a second deposit to the same
//!       address fails
//!   M1  prints redeem, unlock, units, budget, and the consensus compute,
//!       transient and storage mass of each spend with its headroom against
//!       the 250,000-byte signature-script cap and the block limits; asserts
//!       each spend fits and that the masses equal pqvault.transaction_masses
//!
//! Negative cases run with the maximum budget, so a failure is the script's
//! verdict and never the meter's.
//!
//! Stage with wallet/conformance/run.sh. Test vehicle only: never deploy.
//!
//! Copyright (c) 2026 KiiLabs.

mod fixture_slh_vault;
use fixture_slh_vault::{self as F, Case, Outs, PyMasses, CASES};

use kaspa_consensus_core::{
    config::params::MAINNET_PARAMS,
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::{ComputeBudget, MassCalculator, MassCofactors, ScriptUnits},
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint,
        TransactionOutput, UtxoEntry,
    },
};
use kaspa_txscript::{caches::Cache, pay_to_script_hash_script, EngineCtx, EngineFlags, TxScriptEngine};
use kaspa_txscript_errors::TxScriptError;

/// V6: an unrelated input that only adds value. Its own script is not run
/// here: the vault input's verdict is the one under test.
const SECOND_INPUT_AMOUNT: u64 = 100_000_000;
/// mining/src/mempool/config.rs DEFAULT_MINIMUM_RELAY_TRANSACTION_FEE, sompi/kg.
const MIN_RELAY_FEE_PER_KG: u64 = 100_000;

struct Spend {
    txid: [u8; 32],
    outs: Vec<TransactionOutput>,
    lock_time: u64,
    budget: u16,
    second_input: bool,
}

fn out(script: &[u8], amount: u64) -> TransactionOutput {
    TransactionOutput::new(amount, ScriptPublicKey::from_vec(0, script.to_vec()))
}

fn outputs(o: &Outs) -> Vec<TransactionOutput> {
    o.iter().map(|(v, s, a)| TransactionOutput::new(*a, ScriptPublicKey::from_vec(*v, s.to_vec()))).collect()
}

impl Spend {
    fn new(outs: &Outs, budget: u16) -> Self {
        Spend { txid: F::TXID, outs: outputs(outs), lock_time: 0, budget, second_input: false }
    }

    fn recovery(outs: Vec<TransactionOutput>, lock_time: u64, budget: u16) -> Self {
        Spend { txid: F::TXID, outs, lock_time, budget, second_input: false }
    }
}

fn build_tx(unlock: &[u8], s: &Spend) -> Transaction {
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes(s.txid), F::OUTPOINT_INDEX);
    let mut inputs = vec![TransactionInput::new_with_compute_budget(outpoint, unlock.to_vec(), 0, s.budget)];
    if s.second_input {
        let other = TransactionOutpoint::new(TransactionId::from_bytes(F::OTHER_TXID), 0);
        inputs.push(TransactionInput::new_with_compute_budget(other, vec![], 0, 0));
    }
    Transaction::new(1, inputs, s.outs.clone(), s.lock_time, SUBNETWORK_ID_NATIVE, 0, vec![])
}

fn utxo(redeem: &[u8]) -> UtxoEntry {
    UtxoEntry::new(F::INPUT_AMOUNT, pay_to_script_hash_script(redeem), 0, false, None)
}

/// Execute input 0 as consensus does and return the script units it used.
fn run(redeem: &[u8], unlock: &[u8], s: &Spend) -> Result<u64, TxScriptError> {
    let tx = build_tx(unlock, s);
    let entry = utxo(redeem);
    let mut entries = vec![entry.clone()];
    if s.second_input {
        entries.push(UtxoEntry::new(SECOND_INPUT_AMOUNT, ScriptPublicKey::from_vec(0, vec![0x51]), 0, false, None));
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

fn covering_budget(units: u64) -> u16 {
    ComputeBudget::checked_covering_script_units(ScriptUnits(units)).expect("fits u16").value()
}

/// The smallest declared budget that covers a spend, from the engine's own
/// measurement at the maximum budget.
fn exact_budget(redeem: &[u8], unlock: &[u8], outs: &Outs) -> u16 {
    covering_budget(run(redeem, unlock, &Spend::new(outs, u16::MAX)).expect("valid spend"))
}

fn must_fail(label: &str, what: &str, r: Result<u64, TxScriptError>) -> TxScriptError {
    match r {
        Ok(units) => panic!("{label}: {what} SPENT ({units} units)"),
        Err(TxScriptError::ExceededCommittedScriptUnits { .. }) => {
            panic!("{label}: {what} failed on the meter, not the script")
        }
        Err(e) => {
            println!("{label:<20} {what:<34} -> {e}");
            e
        }
    }
}

fn negative(c: &Case, name: &str) -> &'static [u8] {
    c.negatives.iter().find(|(n, _)| *n == name).map(|(_, u)| *u).unwrap_or_else(|| panic!("{}: no {name}", c.label))
}

fn pinned(amount: u64) -> TransactionOutput {
    out(F::RECOVERY_DEST, amount)
}

#[test]
fn v1_honest_spend_at_exact_budget_units_equal_model() {
    for c in CASES {
        let budget = exact_budget(c.redeem, c.unlock, &c.outs);
        assert_eq!(budget, c.model_covering_budget, "{}: covering budget differs from the model's", c.label);
        let units = run(c.redeem, c.unlock, &Spend::new(&c.outs, budget)).expect("valid spend at exact budget");
        assert_eq!(units, c.model_units, "{}: engine and model disagree", c.label);
        let declared = run(c.redeem, c.unlock, &Spend::new(&c.outs, c.declared_budget)).expect("spend at the declared budget");
        assert_eq!(declared, c.model_units);
        println!(
            "{:<20} spends at {budget} CBU (wallet declares {}), {units} script units (model {})",
            c.label, c.declared_budget, c.model_units
        );
    }
}

#[test]
fn v2_one_budget_unit_less_fails_on_the_meter() {
    for c in CASES {
        let budget = exact_budget(c.redeem, c.unlock, &c.outs);
        let r = run(c.redeem, c.unlock, &Spend::new(&c.outs, budget - 1));
        assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{}: {r:?}", c.label);
        println!("{:<20} at {} CBU -> {}", c.label, budget - 1, r.unwrap_err());
    }
}

#[test]
fn v3_tampered_signature_fails() {
    for c in CASES {
        for name in ["wrong_digit", "flipped_R"] {
            must_fail(c.label, name, run(c.redeem, negative(c, name), &Spend::new(&c.outs, u16::MAX)));
        }
    }
}

#[test]
fn v4_tampered_outputs_fail() {
    for c in CASES {
        let mut s = Spend::new(&c.outs, u16::MAX);
        s.outs[0] = out(c.outs[0].1, c.outs[0].2 - 1);
        must_fail(c.label, "output 0 amount - 1 sompi", run(c.redeem, c.unlock, &s));
        let mut script = c.outs[1].1.to_vec();
        script[F::OUT1_SCRIPT_FLIP_AT] ^= 0x01;
        let mut s = Spend::new(&c.outs, u16::MAX);
        s.outs[1] = out(&script, c.outs[1].2);
        must_fail(c.label, "output 1 script, one bit flipped", run(c.redeem, c.unlock, &s));
    }
}

#[test]
fn v5_wrong_signer_set_fails() {
    for c in CASES {
        let mut names = vec!["k_minus_1_signatures", "valid_sig_other_slot"];
        if c.k >= 2 {
            names.push("one_signer_twice");
        }
        for name in names {
            must_fail(c.label, name, run(c.redeem, negative(c, name), &Spend::new(&c.outs, u16::MAX)));
        }
    }
}

#[test]
fn v6_second_input_fails_on_input_0() {
    for c in CASES {
        let mut s = Spend::new(&c.outs, u16::MAX);
        s.second_input = true;
        let e = must_fail(c.label, "honest unlock, second input added", run(c.redeem, c.unlock, &s));
        assert!(matches!(e, TxScriptError::VerifyError), "{}: {e:?}", c.label);
    }
}

#[test]
fn v7_in_script_spend_fee_cap() {
    for c in CASES {
        let e = must_fail(c.label, "quorum-signed, fee cap + 1 sompi", run(c.redeem, c.over_unlock, &Spend::new(&c.over_outs, u16::MAX)));
        assert!(matches!(e, TxScriptError::VerifyError), "{}: {e:?}", c.label);
        let budget = exact_budget(c.redeem, c.cap_unlock, &c.cap_outs);
        let units = run(c.redeem, c.cap_unlock, &Spend::new(&c.cap_outs, budget)).expect("a fee exactly at the cap spends");
        assert_eq!(units, c.cap_model_units, "{}: engine and model disagree at the cap", c.label);
        let fee = F::INPUT_AMOUNT - c.cap_outs.iter().map(|o| o.2).sum::<u64>();
        assert_eq!(fee, F::MAX_SPEND_FEE);
        println!("{:<20} fee {fee} (= cap) spends at {budget} CBU, {units} script units (model {})", c.label, c.cap_model_units);
    }
}

#[test]
fn v8_bound_path_b() {
    let cap = F::RECOVERY_MAX_FEE;
    for c in CASES {
        let ok = || vec![pinned(F::INPUT_AMOUNT - cap)];
        let units = run(c.redeem, c.path_b, &Spend::recovery(ok(), F::HORIZON, c.path_b_declared_budget))
            .expect("Path B at the horizon, to the pinned destination, fee at the cap");
        assert_eq!(units, c.path_b_model_units, "{}: Path B engine and model disagree", c.label);
        println!(
            "{:<20} Path B spends at {} CBU (declared by build_recovery), {units} script units (model {})",
            c.label, c.path_b_declared_budget, c.path_b_model_units
        );
        let max = u16::MAX;
        let e = must_fail(c.label, "Path B, lock time horizon - 1", run(c.redeem, c.path_b, &Spend::recovery(ok(), F::HORIZON - 1, max)));
        assert!(matches!(e, TxScriptError::UnsatisfiedLockTime(_)), "{}: {e:?}", c.label);
        let r = run(c.redeem, c.path_b, &Spend::recovery(vec![pinned(F::INPUT_AMOUNT - cap - 1)], F::HORIZON, max));
        must_fail(c.label, "Path B, fee cap + 1", r);
        let r = run(c.redeem, c.path_b, &Spend::recovery(vec![out(F::OTHER_DEST, F::INPUT_AMOUNT - cap)], F::HORIZON, max));
        must_fail(c.label, "Path B, another destination", r);
        let two = vec![pinned(F::INPUT_AMOUNT / 2), out(F::OTHER_DEST, F::INPUT_AMOUNT / 2 - cap)];
        must_fail(c.label, "Path B, two outputs", run(c.redeem, c.path_b, &Spend::recovery(two, F::HORIZON, max)));
    }
}

#[test]
fn v9_replay_on_second_deposit_fails() {
    for c in CASES {
        let mut s = Spend::new(&c.outs, u16::MAX);
        s.txid = F::OTHER_TXID;
        must_fail(c.label, "replay on a second deposit", run(c.redeem, c.unlock, &s));
    }
}

/// Consensus masses of `tx` spending `redeem`, checked against the wallet's
/// own model and the limits. Returns (compute, transient, storage, relay floor).
fn masses(label: &str, redeem: &[u8], tx: &Transaction, py: &PyMasses) -> (u64, u64, u64, u64) {
    let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
    let limits = MAINNET_PARAMS.block_mass_limits;
    let nc = calc.calc_non_contextual_masses(tx);
    let populated = PopulatedTransaction::new(tx, vec![utxo(redeem)]);
    let storage = calc.calc_contextual_masses(&populated).expect("storage mass").storage_mass;
    assert_eq!(
        (nc.compute_mass, nc.transient_mass, storage),
        (py.compute, py.transient, py.storage),
        "{label}: consensus masses differ from pqvault.transaction_masses"
    );
    assert!(nc.compute_mass <= limits.compute, "{label}: compute over the block limit");
    assert!(nc.transient_mass <= limits.transient, "{label}: transient over the block limit");
    assert!(storage <= limits.storage, "{label}: storage over the block limit");
    let fee_mass = nc.compute_mass.max(nc.normalized_transient(&MassCofactors::new(&limits)));
    let floor = (fee_mass * MIN_RELAY_FEE_PER_KG / 1000).max(MIN_RELAY_FEE_PER_KG);
    (nc.compute_mass, nc.transient_mass, storage, floor)
}

#[test]
fn m1_measure() {
    let limits = MAINNET_PARAMS.block_mass_limits;
    let cap = MAINNET_PARAMS.max_signature_script_len;
    println!(
        "M1 MAINNET_PARAMS limits: compute {} transient {} storage {}, max signature script {} B",
        limits.compute, limits.transient, limits.storage, cap
    );
    println!(
        "{:<28} {:>7} {:>7} {:>8} {:>6} {:>8} {:>8} {:>7} {:>10} {:>10}",
        "spend", "redeem", "unlock", "units", "budget", "compute", "transnt", "storage", "fee", "relayfloor"
    );
    for c in CASES {
        let spend = Spend::new(&c.outs, c.declared_budget);
        let units = run(c.redeem, c.unlock, &spend).expect("valid spend");
        assert_eq!(units, c.model_units, "{}", c.label);
        let fee = F::INPUT_AMOUNT - c.outs.iter().map(|o| o.2).sum::<u64>();
        let rows = [
            (format!("{} spend", c.label), c.unlock, spend, units, c.declared_budget, &c.py_masses, fee),
            (
                format!("{} Path B", c.label),
                c.path_b,
                Spend::recovery(vec![pinned(F::INPUT_AMOUNT - F::RECOVERY_MAX_FEE)], F::HORIZON, c.path_b_declared_budget),
                c.path_b_model_units,
                c.path_b_declared_budget,
                &c.path_b_py_masses,
                F::RECOVERY_MAX_FEE,
            ),
        ];
        for (label, unlock, s, units, budget, py, fee) in rows {
            run(c.redeem, unlock, &s).expect("spends at the declared budget");
            let tx = build_tx(unlock, &s);
            let (compute, transient, storage, floor) = masses(&label, c.redeem, &tx, py);
            assert!(unlock.len() <= cap, "{label}: signature script over the cap");
            assert!(fee >= floor, "{label}: fee {fee} under the relay floor {floor}");
            println!(
                "{:<28} {:>7} {:>7} {:>8} {:>6} {:>8} {:>8} {:>7} {:>10} {:>10}",
                label,
                c.redeem.len(),
                unlock.len(),
                units,
                budget,
                compute,
                transient,
                storage,
                fee,
                floor
            );
            println!(
                "{:<28} headroom: sig script {} B, transient {}, compute {}, storage {}; masses == pqvault.transaction_masses",
                "",
                cap - unlock.len(),
                limits.transient - transient,
                limits.compute - compute,
                limits.storage - storage
            );
        }
    }
}
