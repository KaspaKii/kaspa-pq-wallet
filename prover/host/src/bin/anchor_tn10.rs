// anchor_tn10: assemble the Kaspa KIP-16 tag-0x21 redeem script from an
// exported succinct proof, ready to anchor on testnet-10.
//
// This is OFFLINE: it reads the eight proof fields a benchmark run leaves in
// proof-export/<scheme>/, builds the tag-0x21 (`OpZkPrecompile`) redeem script,
// and prints it plus the required sigOpCount. The actual lock/spend on TN10
// (your own funded wallet + node) is the final step: see SETUP.md.
//
//   1. run a benchmark in real mode first (drops proof-export/<scheme>/):
//        cargo run --release --bin bench_mldsa
//   2. build the redeem script:
//        cargo run --release --bin anchor_tn10 -- proof-export/mldsa

use host::anchor::{build_pq_anchor_redeem, sigop_count_for_pq_verify};
use host::read_tag021_fields;
use std::env;

fn main() {
    let dir = match env::args().nth(1) {
        Some(d) => d,
        None => {
            eprintln!("usage: anchor_tn10 <proof-export/SCHEME>");
            eprintln!("  e.g. cargo run --release --bin anchor_tn10 -- proof-export/mldsa");
            std::process::exit(2);
        }
    };

    let fields = read_tag021_fields(&dir);
    let redeem = build_pq_anchor_redeem(&fields).expect("build tag-0x21 redeem script");

    println!("KIP-16 tag-0x21 redeem script  (from {dir})");
    println!("  seal:          {} bytes", fields.seal.len());
    println!("  redeem script: {} bytes", redeem.len());
    println!(
        "  sigOpCount:    {} (required for the ~25M-unit tag-0x21 spend)",
        sigop_count_for_pq_verify()
    );
    println!();
    println!("redeem_script_hex:");
    println!("{}", hex::encode(&redeem));
    println!();
    println!("To anchor on Kaspa testnet-10 (your OWN funded TN10 wallet + node), see SETUP.md:");
    println!("  1. Lock a small TKAS UTXO to the P2SH of this redeem script (pay-to-script-hash).");
    println!(
        "  2. Spend that UTXO, providing the redeem script, with sigOpCount = {}; the spend is",
        sigop_count_for_pq_verify()
    );
    println!("     invoked via OpZkPrecompile (0xa6), NOT OP_0. On success the tx is accepted.");
    println!("  Engine: rusty-kaspa v2.0.0 (90dbf07). Proof: RISC Zero 3.0.5. Testnet-10 only.");
}
