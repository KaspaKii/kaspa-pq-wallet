//! Sighash conformance: our Python calc_schnorr_signature_hash against the
//! real rusty-kaspa implementation, for BOTH transaction versions.
//!
//! Version 0 and version >= 1 sign different things (v1 drops the sig-op-count
//! commitments and adds a per-output covenant flag). A wallet that gets this
//! wrong produces signatures the engine rejects, so both are pinned here.
//!
//! Copy to consensus/core/tests/ in a rusty-kaspa v2.0.0 checkout and run:
//!   cargo test -p kaspa-consensus-core --test sighash_conformance -- --nocapture

use kaspa_consensus_core::mass::{
    calc_storage_mass, transaction_estimated_serialized_size, MassCalculator, UtxoCell,
};
use kaspa_consensus_core::{
    hashing::{
        sighash::{SigHashReusedValuesUnsync, calc_schnorr_signature_hash},
        sighash_type::SIG_HASH_ALL,
    },
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput,
        TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};

/// P2PK script for an all-zero pubkey: OP_DATA_32 <32 bytes> OP_CHECKSIG.
fn p2pk() -> ScriptPublicKey {
    let mut s = vec![0x20u8];
    s.extend_from_slice(&[0u8; 32]);
    s.push(0xac);
    ScriptPublicKey::from_vec(0, s)
}

fn fixture(version: u16) -> (Transaction, UtxoEntry) {
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes([0u8; 32]), 0);
    let input = if version >= 1 {
        TransactionInput::new_with_compute_budget(outpoint, vec![], 0, 10)
    } else {
        TransactionInput::new(outpoint, vec![], 0, 0)
    };
    let tx = Transaction::new(
        version,
        vec![input],
        vec![TransactionOutput::new(1000, p2pk())],
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        vec![],
    );
    (tx, UtxoEntry::new(2000, p2pk(), 0, false, None))
}

fn sighash_of(version: u16) -> String {
    let (tx, utxo) = fixture(version);
    let populated = PopulatedTransaction::new(&tx, vec![utxo]);
    let reused = SigHashReusedValuesUnsync::new();
    calc_schnorr_signature_hash(&populated, 0, SIG_HASH_ALL, &reused).to_string()
}

/// Expected values produced by wallet/tn10/sighash.py on the same fixture.
const PY_V1: &str = "570d8e6cacfd6eba2c322a3a0d4cb7b0dc59f46ac5b6126141f9b2864430c286";
const PY_V0: &str = "86d9e21676ab1325b69df62757163f8b0616ee72038edf39b643e561dc7eea70";

#[test]
fn sighash_v1_matches_python() {
    let got = sighash_of(1);
    println!("rust v1 = {got}\npy   v1 = {PY_V1}");
    assert_eq!(got, PY_V1, "version 1 sighash diverged from wallet/tn10/sighash.py");
}

#[test]
fn sighash_v0_matches_python() {
    let got = sighash_of(0);
    println!("rust v0 = {got}\npy   v0 = {PY_V0}");
    assert_eq!(got, PY_V0, "version 0 sighash diverged from wallet/tn10/sighash.py");
}

/// The two versions must not coincide: if they did, the test above would pass
/// for a Python implementation that ignored the version entirely.
#[test]
fn versions_actually_differ() {
    assert_ne!(sighash_of(0), sighash_of(1));
}

// ------------------------------------------------------- serialized size

/// The compute-mass byte count our Python fee model uses must equal the one
/// consensus uses. It is NOT the wire size: lengths are u64, the payload
/// contributes a 32-byte hash as well as its bytes, and a version >= 1 input
/// carries 2 extra bytes. A wallet that gets this wrong under-declares the
/// fee, or believes an unminable transaction will fit a block.
fn size_of(version: u16, sig_script_len: usize, out_script_lens: &[usize]) -> u64 {
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes([0u8; 32]), 0);
    let sig = vec![0u8; sig_script_len];
    let input = if version >= 1 {
        TransactionInput::new_with_compute_budget(outpoint, sig, 0, 2500)
    } else {
        TransactionInput::new(outpoint, sig, 0, 1)
    };
    let outputs = out_script_lens
        .iter()
        .map(|n| TransactionOutput::new(1, ScriptPublicKey::from_vec(0, vec![0u8; *n])))
        .collect();
    let tx = Transaction::new(version, vec![input], outputs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    transaction_estimated_serialized_size(&tx)
}

/// Values produced by wallet/pqvault.py estimated_serialized_size on the same
/// shapes. The third case is the real thing: a ~223 KB Path A spend.
#[test]
fn serialized_size_matches_python() {
    let cases: [(u16, usize, &[usize], u64); 4] = [
        (1, 0, &[34, 34], PY_SIZE_V1_EMPTY),
        (0, 0, &[34, 34], PY_SIZE_V0_EMPTY),
        (1, 223_000, &[34, 34], PY_SIZE_V1_REAL),
        (1, 100, &[34], PY_SIZE_V1_ONE_OUT),
    ];
    for (version, sig_len, outs, want) in cases {
        let got = size_of(version, sig_len, outs);
        println!("v{version} sig={sig_len} outs={outs:?}: rust={got} py={want}");
        assert_eq!(got, want, "serialized size diverged for v{version} sig={sig_len}");
    }
}

const PY_SIZE_V1_EMPTY: u64 = 252;
const PY_SIZE_V0_EMPTY: u64 = 250;
const PY_SIZE_V1_REAL: u64 = 223252;
const PY_SIZE_V1_ONE_OUT: u64 = 300;

// ---------------------------------------------------------- KIP-9 storage mass

/// Storage mass is the dimension a wallet is most likely to ignore until a
/// transaction is mysteriously rejected, because it depends on the AMOUNTS,
/// not the bytes, and it is dominated by the smallest output. These cases
/// cover both formula paths (relaxed harmonic and arithmetic) and a script
/// large enough to push a UTXO past one 100-byte storage unit, where
/// plurality enters squared.
#[test]
fn storage_mass_matches_python() {
    const C: u64 = 100_000_000 * 10_000;
    let cells = |v: &[(u64, u64)]| -> Vec<UtxoCell> {
        v.iter()
            .map(|&(spk_len, amount)| {
                let plurality = (63 + spk_len as usize).div_ceil(100) as u64;
                UtxoCell::new(plurality, amount)
            })
            .collect()
    };
    let cases: [(&str, &[(u64, u64)], &[(u64, u64)], u64); 6] = [
        ("one_in_two_out", &[(35, 5000000000)], &[(34, 3000000000), (34, 1900000000)], 659),
        ("one_in_many_dust", &[(35, 5000000000)], &[(34, 1000), (34, 1000), (34, 1000), (34, 1000), (34, 1000), (34, 4990000000)], 5000000000),
        ("three_in_two_out", &[(34, 1000000000), (34, 2000000000), (34, 3000000000)], &[(34, 2900000000), (34, 3000000000)], 0),
        ("two_in_two_out", &[(34, 1000000000), (34, 2000000000)], &[(34, 1400000000), (34, 1500000000)], 0),
        ("big_spk_plurality", &[(200, 5000000000)], &[(200, 4900000000)], 36),
        ("consolidation", &[(34, 100000000), (34, 100000000), (34, 100000000), (34, 100000000)], &[(34, 390000000)], 0),
    ];
    for (name, ins, outs, want) in cases {
        let got = calc_storage_mass(false, cells(ins).into_iter(), cells(outs).into_iter(), C)
            .expect("storage mass should be computable");
        println!("{name}: rust={got} py={want}");
        assert_eq!(got, want, "storage mass diverged for {name}");
    }
}

/// The compute and transient masses of the REAL anchor spend, against the
/// consensus mass calculator. This is where the missing 2-byte spk version in
/// the script-public-key mass would show up.
#[test]
fn non_contextual_masses_match_python() {
    let outpoint = TransactionOutpoint::new(TransactionId::from_bytes([0u8; 32]), 0);
    let input = TransactionInput::new_with_compute_budget(outpoint, vec![0u8; 223_162], 0, 2500);
    let outs = vec![
        TransactionOutput::new(3_000_000_000, ScriptPublicKey::from_vec(0, vec![0u8; 34])),
        TransactionOutput::new(1_900_000_000, ScriptPublicKey::from_vec(0, vec![0u8; 34])),
    ];
    let tx = Transaction::new(1, vec![input], outs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let calc = MassCalculator::new(1, 10, 100_000_000 * 10_000);
    let m = calc.calc_non_contextual_masses(&tx);
    println!(
        "rust compute={} transient={} | py compute=474134 transient=893656",
        m.compute_mass, m.transient_mass
    );
    assert_eq!(m.compute_mass, 474134, "compute mass diverged");
    assert_eq!(m.transient_mass, 893656, "transient mass diverged");
}
