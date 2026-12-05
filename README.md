# kaspa-pq-wallet

A quantum-resistant treasury vault for Kaspa, by KiiLabs. Spending authority
is a K-of-N quorum of ML-DSA-44 (FIPS 204) signatures, proved inside a RISC
Zero zkVM and verified on chain by Kaspa's KIP-16 zk precompile. On the main
spend path no signature and no ML-DSA public key appears in the transaction.

> **Testnet only. No warranty. No insurance.**
> Do not use this with anything of value.

> **The zk spend path is not sound today.** A RISC Zero advisory affects the
> verifier that v1 Path A and the v2 unvault rely on. See `SECURITY.md`.

## Status and limits

Read this before anything else.

- The zk spend path (v1 Path A, v2 UNVAULT) is not sound. RISC Zero advisory
  GHSA-g6qg-9j8p-7j87 (11 November 2026) lets a prover make a receipt assert
  any journal; this code pins `risc0-zkvm` 3.0.5, which is affected, and Kaspa
  has said its tag-0x21 verifier is unsound until a future hard fork. So those
  branches can be satisfied without the quorum (modelled; no forged spend was
  attempted). For a v2 vault that includes the delay and the veto: a forged
  unvault can pay out at once. The recovery and veto paths themselves are
  hash-preimage scripts and are not affected. Details in `SECURITY.md`.
- Everything on chain was done on Kaspa testnet-10, with throwaway keys.
  Testnets reset, so on-chain evidence is perishable.
- The security and red-team records in `docs/` are the project's own
  adversarial self-review. They are published so that a reader can check
  them, not as an assurance.
- No real key ceremony has been performed. `docs/KEY-CEREMONY.md` is a
  procedure that has not yet been followed with real keys.
- There is no ML-DSA hardware signer. Hardware key support is an adapter
  interface and a software mock.
- Spending on the zk path depends on Kaspa's verifier keeping its semantics.
  No stability commitment has been obtained from Kaspa core developers. This is
  a monitored risk; the timelocked recovery path is the hedge against it.
- The guest image IDs have been reproduced by cold Docker builds on one
  machine (measured). No second machine has reproduced them yet.
- Token spends (journal layout 3) have been proved in RISC Zero dev mode only,
  which is not a real proof. No token spend has been made on testnet-10.
- The proving tools in `prover/` use test keys held on the proving machine.
  They are testnet tooling, not a production signer.
- Fee bumping by transaction replacement (`--replace`) has not been exercised
  on testnet-10.
- Two engine-conformance fixture generators do not work with a proof from a
  current v2 vault (measured; `docs/TESTING.md`).
- The code has a mainnet switch (`mainnet_enabled`), off by default. Do not
  enable it. `docs/RUNBOOK-PRODUCTION.md` and `docs/KEY-CEREMONY.md` describe
  a possible future mainnet use and are not to be followed with real value.
- Some fields of the example policy pack (`tiers`, `windows`, `vertical` in
  `policies/energy-desk-default.json`) are not read by the code (asserted from
  a code search).
- This is not a hosted service. Nobody holds your keys or can recover them.
- This project is not affiliated with or endorsed by the Kaspa core
  developers or RISC Zero. Their names identify the software it works with.
- Commit hashes cited in the documents refer to the private development
  history, which is not part of this repository.

## What "quantum-resistant" covers, and what it does not

Quantum-resistant here means that no step of a vault spend relies on an
elliptic curve signature. It rests on assumptions, none of which this project
has proved (asserted):

- ML-DSA-44, as standardised in FIPS 204, checked inside the zkVM.
- RISC Zero succinct receipts, which are hash-based (STARK) proofs. Their
  soundness is a conjectured security level. The zkVM, its verifier and the
  Kaspa precompile are part of the trust base.
- The Kaspa hash functions that vault addresses, recovery preimages and veto
  preimages commit to.

It does not cover the ordinary funding wallet, which uses secp256k1 (BIP340)
keys, and it does not cover the host machine, the node connection or Kaspa
consensus itself. Money sent out of a vault is only as quantum-resistant as
the address it is sent to, and that includes a pinned recovery destination or
a cold address you choose.

## The two designs

**v1, the two-path vault.** Path A is a zk spend authorised by the quorum.
Path B is a timelocked hash-preimage recovery that needs no proof and no zk
toolchain. For vaults created by this code, Path B is bound to a pinned
destination and a fee cap (`docs/PATH-B-OUTPUT-BINDING.md`).

**v2, the two-phase vault.** UNVAULT moves funds into a staging script. After a
tier-determined delay, COMPLETE pays the destinations committed at unvault
time. Before completion, M of N vetoers can send the staged funds to a
pre-committed cold script. A vetoer cannot redirect the funds, but can force
them to cold storage, at a cost bounded by the fee cap. The tier policy binds
amount thresholds to quorum size and delay, and the guest computes the amount
and selects the tier itself. A timelocked, bound RECOVER path remains
(`docs/V2-ARCHITECTURE.md`, `docs/STAGING-BINDING.md`).

## Demonstrated on testnet-10 (measured)

Transaction ids are in `docs/ANCHOR-TN10-RESULT.md` and
`results/2026-10-30-tn10-rehearsal/`.

- A v1 vault spent with a real 2-of-3 receipt, verified by the consensus
  precompile.
- A v2 unvault, delay and completion, and a second cycle stopped by a veto.
- Recovery rejected before its horizon and accepted after it.
- The bound v1 recovery, and bound veto and completion under the current v2
  guest: redirected and over-cap transactions rejected, honest ones accepted.
  The bound v2 RECOVER branch has been tested against the engine, not on
  testnet-10.

## What it costs

| Figure | Value | Basis |
|---|---|---|
| Compute mass of a zk spend | about 474,000 grams of a 500,000 per-block limit | measured on testnet-10 |
| Throughput ceiling | about one such spend per block, network-wide | modelled from the mass limit |
| Minimum relay fee of a zk spend | about 0.47 KAS | modelled from the node's fee rule |
| Proving time, with compression | about 20 to 25 minutes on an Apple M1 Max, longer under load | measured |
| Transaction size of a zk spend | about 224 KB | modelled |

These are properties of the design, and anyone evaluating it should hear them
early.

## Layout

| Path | What it is | Licence |
|---|---|---|
| `wallet/` | The wallet: Python core, scripts, conformance tests, reviewed guest sources | Apache-2.0 |
| `prover/` | The RISC Zero workspace that builds the guests and produces proofs | MIT |
| `docs/` | Design, threat model, self-review registers, runbooks, evidence | Apache-2.0 |
| `results/` | Logs and public chain records behind the claims | Apache-2.0 |
| `spikes/` | Experiments with hash-based signatures verified directly in script. Not part of the wallet | Apache-2.0 |
| `policies/` | An example policy pack | Apache-2.0 |

Each vault guest exists twice, as the reviewed copy under `wallet/` and the
built copy under `prover/methods/`. `wallet/test_guest_sync.py` fails if they
differ.

## Build and test

### Wallet (Python)

Python 3.10 or later. The core uses the standard library only. `coincurve`
(faster signing) and `websockets` (talking to a node) are optional.

    python3 -m unittest discover -t . -s wallet -p "test_*.py"

or `make test`. Some tests write scratch output into `tn10-live-prep/`, which
is ignored by git.

### Engine conformance (rusty-kaspa)

The conformance suites run this project's script bytes through rusty-kaspa's
own `TxScriptEngine` and mass functions. They need a checkout of rusty-kaspa
at v2.1.0 (commit `01b532e8`) and a Rust toolchain:

    make conformance RK=/path/to/rusty-kaspa

Recorded result: 68 of 68 tests in 10 targets on v2.1.0 (measured on 3
November 2026, log in `results/2026-11-03-wc-rt-68-69/`). That run was made on
the development tree before this release was curated.

### Zk guests and host tools

Needs Rust, `rzup` with RISC Zero 3.0.5, and Docker. The two vault guests are
built inside the pinned image `risczero/risc0-guest-builder:r0.1.91.1`:

    cd prover
    cargo build --release --locked -p host --bins

The image ID of each guest is part of every vault address. The expected values
are recorded in `wallet/guest-wallet/IMAGE_ID.txt` (v1, `842c9e10...`) and
`wallet/v2/GUEST_V2_IMAGE_ID.txt` (v2, `68072960...`). To compare what your
build produced, as lower-case hex:

    PQ_REPRO_NONCE=$(date +%s) cargo build --release --locked -p methods
    python3 - <<'EOF'
    import glob, re, struct
    for path in glob.glob("target/release/build/methods-*/out/methods.rs"):
        text = open(path).read()
        for name, words in re.findall(r"(PQ_WALLET_GUEST(?:_V2)?_ID): \[u32; 8\] = \[([0-9, ]+)\]", text):
            print(name, struct.pack("<8I", *map(int, words.split(","))).hex())
    EOF

If your IDs differ from the records, stop: addresses derived from your build
would not be the ones this source describes. Please report it.

## Using it, on testnet-10 only

It needs a testnet-10 node with the JSON websocket interface open:

    kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-json=127.0.0.1:18210

    ./pq status                     the node, the balance, every vault and its state
    ./pq new                        create the funding wallet
    ./pq receive                    the address to fund
    ./pq send <address> <amount>    an ordinary spend

A v1 vault spends in one step:

    ./pq vault new --name treasury
    ./pq vault fund treasury 30
    ./pq vault spend treasury 20 --to <address>
    ./pq vault recover treasury --to <address>      # past the horizon, no proof

For a bound vault, recovery pays only the destination fixed when the vault was
created (`--recovery-to`).

A v2 vault spends in two:

    ./pq vault new --v2 --name corp --cold <cold address>
    ./pq vault fund corp 12
    ./pq vault propose corp --to <address>:10.9
    ./pq vault unvault corp                        # the proof, over 20 minutes
    ./pq vault veto corp                           # stop it: everything to cold
    ./pq vault complete corp                       # once the delay has elapsed

`./pq drill` re-derives vault addresses, checks recovery and veto preimages
against their commitments, rebuilds share sets and reports which vaults have
passed their recovery horizon. A freshly created vault holds its recovery and
veto secrets in one place, so the K-of-N thresholds are not real until those
secrets are distributed. `status` and `drill` say so until they are.

## Documentation

Start with `docs/INDEX.md`.

## Reporting a vulnerability

Please report privately, not in a public issue. See [SECURITY.md](SECURITY.md).

## Licence

The wallet is licensed under Apache-2.0 (see [LICENSE](LICENSE) and
[NOTICE](NOTICE)). The prover in `prover/` is licensed under the MIT licence
(see [prover/LICENSE](prover/LICENSE)). Third-party dependencies keep their own
licences. See [PROVENANCE.md](PROVENANCE.md).

Copyright 2026 KiiLabs.
