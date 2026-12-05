# Setup & full replication guide

Two stages, independent:

- **Stage A, proving benchmark** (the main event): measure how fast the rig
  proves each PQ signature verification. **No testnet, wallet, or funds needed.**
- **Stage B, on-chain replication (optional):** take a real succinct proof all
  the way to a Kaspa **testnet-10** transaction accepted by the consensus KIP-16
  verifier. Needs a TN10 node + a self-funded testnet wallet.

---

## Stage A: the GPU proving benchmark

### 1. Install the RISC Zero toolchain (pinned 3.0.5)

```sh
curl -L https://risczero.com/install | bash
rzup install            # installs r0vm + the guest (riscv32im) toolchain
```

Also need **Rust stable** with `rust-src` (declared in `rust-toolchain.toml`, so
`rustup` picks it up automatically).

> **Keep RISC Zero at 3.0.5.** It is required for Stage B (the Kaspa engine's
> in-consensus verifier accepts exactly this proof version), and keeps benchmark
> numbers comparable. Do not bump it.

### 2. Build

```sh
cargo build --release                 # CPU (or Metal on Apple Silicon)
cargo build --release --features cuda # NVIDIA CUDA
```

### 3. Run: real mode (this is the benchmark)

```sh
cargo run --release --features cuda --bin bench_mldsa
cargo run --release --features cuda --bin bench_slhdsa
cargo run --release --features cuda --bin bench_falcon
```

Each prints the composite STARK time and the succinct compression time. (Drop
`--features cuda` for CPU/Metal. `RISC0_DEV_MODE=1` gives an instant logic check
that is **not** a real proof: use it once to confirm the pipeline runs, then
benchmark in real mode.)

### 4. Report

Please include the hardware and both timings per scheme:

```
Rig: <GPU model x count>, <VRAM>, <driver/CUDA version>, <CPU>, <RAM>
RISC Zero: 3.0.5   |   prover: <local / bonsai>   |   mode: real (not dev)

| Scheme                    | composite STARK | succinct compress | total |
|---------------------------|-----------------|-------------------|-------|
| ML-DSA-44 (FIPS-204)      |            ? s   |             ? s   |  ? s  |
| SLH-DSA-128s (FIPS-205)   |            ? s   |             ? s   |  ? s  |
| FN-DSA/Falcon-512 (206)   |            ? s   |             ? s   |  ? s  |
```

---

## Stage B: on-chain replication on Kaspa testnet-10 (optional)

This proves the succinct STARK is actually accepted on-chain by the KIP-16
`OpZkPrecompile` (tag `0x21`) opcode, not just locally verifiable.

### Which network & versions

- **Network: Kaspa testnet-10 (TN10).** That is where the Toccata KIP-16 ZK
  opcode is live. **Testnet only: do not use mainnet** (no real value should be
  at risk, and testnet coins are free).
- **Engine: `rusty-kaspa` tag `v2.1.0` (commit `01b532e8`)**, the Toccata release
  whose in-consensus verifier accepts a **RISC Zero 3.0.5** succinct proof. If
  you change either version the tx will be rejected (control-id / verifier
  mismatch).

### Prerequisites

1. A **TN10 node**: either run your own:
   ```sh
   kaspad --testnet --netsuffix=10 --utxoindex
   ```
   (wRPC on testnet-10 needs `--rpclisten-borsh=127.0.0.1:17210` or `--rpclisten-json=127.0.0.1:18210`, as in `docs/RUNBOOK-TN10.md`), or use a public testnet-10 RPC/API endpoint.
2. A **fresh testnet-10 wallet** you generate yourself (e.g. `kaspa-wallet` or
   the Kaspa SDK), funded from the **TN10 faucet**. **Never reuse a wallet from
   anyone else.** Keep the signing key local (pass it to any tooling via an env
   var, never hard-code or commit it).

### Step 1: produce a real proof + its on-chain fields

Run any benchmark in **real mode** (not dev). It leaves the eight KIP-16 tag-0x21
fields under `proof-export/<scheme>/`:

```sh
cargo run --release --features cuda --bin bench_mldsa
# -> proof-export/mldsa/{claim,control_index,control_digests,seal,journal,image,control_id,hashfn}.hex
```

### Step 2: assemble the tag-0x21 redeem script

```sh
cargo run --release --bin anchor_tn10 -- proof-export/mldsa
```

This prints the KIP-16 tag-0x21 redeem script (hex) and the required
`sigOpCount` (255). The redeem script is the eight fields pushed in engine order,
then the tag byte `0x21`, then `OpZkPrecompile` (`0xa6`):

```
<claim> <control_index> <control_digests> <seal> <journal> <image_id> <control_id> <hashfn> <0x21> OP_ZK_PRECOMPILE
```

- `journal` is `sha256(journal_bytes)` (already pre-hashed in the export).
- `hashfn` is Poseidon2 (`1`), emitted as a 1-byte data push (not numeric `OP_1`).

### Step 3: lock and spend on TN10

Build the two transactions with your Kaspa tooling and submit them via your
node's RPC:

1. **Lock:** send a small TKAS amount to the **P2SH of the redeem script**
   (pay-to-script-hash). Compute the P2SH `ScriptPublicKey` / testnet address
   from the redeem script with `kaspa-txscript` (`pay_to_script_hash_script`) +
   `kaspa-addresses`, both pinned to `v2.1.0`.
2. **Spend:** build a transaction spending that UTXO, providing the redeem
   script in the input, with **`sigOpCount = 255`** on that input (the ~25M
   script-unit budget the RISC Zero verification needs). The spend is invoked via
   `OpZkPrecompile` (`0xa6`), not `OP_0`. Submit it; on success the consensus
   verifier accepts and the transaction confirms: record the txid.

**Maintained tooling.** The redeem-script builder here is vendored verbatim from
the MIT-licensed `kcp-pq-anchor` crate in
`github.com/KaspaKii/Portrait` (`compliance-patterns/crates/kcp-pq-anchor`). That
repo is the maintained home for the tag-0x21 anchor tooling (script builder,
`journal_spec`, `sigop`): use it for the P2SH + submit plumbing rather than
re-implementing.

### Safety notes

- **Testnet-10 only. Never mainnet.** Fresh, self-generated wallet; keys stay
  local (env var, never committed).
- Testnet evidence is **perishable**: testnets reset by design, so txids may not
  resolve later. That is expected; it does not invalidate a benchmark.
- Nothing in this bundle broadcasts anything. Every transaction is built and
  submitted by you, on your node, with your wallet.
