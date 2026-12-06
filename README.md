# kaspa-pq-wallet

A quantum-resistant treasury vault for Kaspa, by KiiLabs. Spending authority
is a K-of-N quorum of ML-DSA-44 (FIPS 204) signatures, proved inside a RISC
Zero zkVM and verified on chain by Kaspa's KIP-16 zk precompile. On the main
spend path no signature and no ML-DSA public key appears in the transaction.

Beside it, as an alternative and not an upgrade, a second vault verifies a
K-of-N quorum of SLH-DSA-SHA2-128s (FIPS 205) signatures directly in Kaspa
script, with no zkVM. **SLH-DSA-SHA2-128s is NIST security category 1**;
ML-DSA-44 is category 2.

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
- One KCC-20 token spend (journal layout 3) from a token vault was accepted
  on testnet-10 on 6 December 2026 with a real receipt, its outputs found in
  the node's UTXO set (measured; the run record is not part of this
  repository). It rides the zk spend path, so the first item above applies
  to it: a testnet demonstration, not a safe token vault. Only the legacy
  four-field KCC-20 shape is spent end to end, and only whole UTXOs.
- The proving tools in `prover/` make and use test keys. By default they hold
  them on the proving machine. The offline signers (`sign_proposal sign` for
  v1, `sign_proposal sign-v2` for v2, `wallet.slh.signer` for SLH-DSA) keep
  them off it, but as plain files on the signer, and there is no supported
  ceremony key generation. This is testnet tooling, not a production signer.
- The SLH-DSA vault's signer signs with OpenSSL's SLH-DSA (3.5 or later)
  when present, else with a Python reference that is not constant-time.
  Either way the key is a file on the signer's disk, so it refuses any
  network but testnet-10. No hardware signer has been tested with it. Its
  spend passes through the policy gate (hours, device session, value cap,
  velocity); the gate's review hash is the zk pipeline's and is skipped, as
  its signers sign the digest recomputed from the outputs shown. K is 1 or
  2, or 3 with `--allow-k3`.
- Fee bumping by transaction replacement (`--replace`) has not been exercised
  on testnet-10.
- Two engine-conformance fixture generators do not work with a proof from a
  current v2 vault (measured; `docs/TESTING.md`).
- The code has a mainnet switch (`mainnet_enabled`), off by default. Do not
  enable it. `docs/RUNBOOK-PRODUCTION.md` and `docs/KEY-CEREMONY.md` describe
  a possible future mainnet use and are not to be followed with real value.
- Some fields of the example policy pack (`tiers`, `vertical` and
  `windows.freeze_daa_note` in `policies/energy-desk-default.json`) are not
  read by the code (asserted from a code search). The allowed UTC hours and
  the velocity limit bind `pq vault spend` only, not `pq send` or the v2 vault
  commands.
- This is not a hosted service. Nobody holds your keys or can recover them.
- This project is not affiliated with or endorsed by the Kaspa core
  developers or RISC Zero. Their names identify the software it works with.
- Commit hashes cited in the documents refer to the private development
  history, which is not part of this repository. Some documents also cite
  testnet-10 run records that are not part of it; they say so where they do.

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
- For the SLH-DSA vault instead of the first two: SLH-DSA-SHA2-128s, as
  standardised in FIPS 205, whose security rests on SHA-256. NIST security
  category 1.

It does not cover the ordinary funding wallet, which uses secp256k1 (BIP340)
keys, and it does not cover the host machine, the node connection or Kaspa
consensus itself. Money sent out of a vault is only as quantum-resistant as
the address it is sent to, and that includes a pinned recovery destination or
a cold address you choose.

## The designs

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

**v2 offline signing.** A v2 unvault can be signed on machines with no
network. `pq vault sign-request` writes the request; `sign_proposal sign-v2`
rebuilds the staging script from the destinations it displays, refuses a
request whose staging output does not commit to them, and signs; `pq vault
unvault --sigs` proves from the collected signature files and refuses a set
the guest would refuse before the proof starts. No guest, image ID or vault
address changed. It does not make the zk path sound
(`docs/V2-OFFLINE-SIGNER.md`).

**The SLH-DSA vault, an alternative.** K-of-N SLH-DSA-SHA2-128s signatures,
NIST security category 1, verified in Kaspa script over the same v1 journal,
with no zkVM and no precompile. It keeps the bound Path B, takes exactly one
input and caps the spend fee in script. Signers sign offline and check the
vault, policy hash and outputs themselves before signing. Only the v1 shape
exists; there is no SLH-DSA v2. The zk design stays the design of record
(`docs/SLH-DSA-VAULT.md`).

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

Two runs on 5 December 2026, on kaspad 2.0.1, whose records are not part of
this repository:

- The v2 offline signer: a vault made from offline key hashes, two offline
  signatures, a one-signature set refused before proving, then UNVAULT and
  COMPLETE accepted. Given the advisory above, the UNVAULT shows function
  only.
- The SLH-DSA vault: an honest 2-of-3 spend from two offline signature
  files, a 3-of-3 spend at its fee cap and a bound recovery after the horizon
  accepted, and 12 of 12 expected refusals refused by the node.

## What it costs

| Figure | Value | Basis |
|---|---|---|
| Compute mass of a zk spend | about 474,000 grams of a 500,000 per-block limit | measured on testnet-10 |
| Throughput ceiling | about one such spend per block, network-wide | modelled from the mass limit |
| Minimum relay fee of a zk spend | about 0.47 KAS | modelled from the node's fee rule |
| Proving time, with compression | about 20 to 25 minutes on an Apple M1 Max, longer under load | measured |
| Transaction size of a zk spend | about 224 KB | modelled |
| SLH-DSA 2-of-3 spend | compute mass 191,439 grams; transient mass 663,996 of 1,000,000; signature script 165,745 bytes | measured in the engine on v2.1.0 |
| SLH-DSA signing time, Python reference | about 1.75 s per signature on an idle Apple M1 Max | measured |
| SLH-DSA signing time, OpenSSL 4.1.1 | about 0.1 s per signature on an Apple M1 Max under load | measured |

These are properties of the design, and anyone evaluating it should hear them
early.

## Layout

| Path | What it is | Licence |
|---|---|---|
| `wallet/` | The wallet: Python core, scripts, conformance tests, reviewed guest sources | Apache-2.0 |
| `prover/` | The RISC Zero workspace that builds the guests and produces proofs | MIT |
| `docs/` | Design, threat model, self-review registers, runbooks, evidence | Apache-2.0 |
| `results/` | Logs and public chain records behind the claims | Apache-2.0 |
| `spikes/` | Experiments with hash-based signatures verified directly in script. Not part of the wallet; the SLH-DSA vault in `wallet/slh/` grew from one | Apache-2.0 |
| `policies/` | An example policy pack | Apache-2.0 |

Each vault guest exists twice, as the reviewed copy under `wallet/` and the
built copy under `prover/methods/`. `wallet/test_guest_sync.py` fails if they
differ.

## Build and test

### Wallet (Python)

Python 3.10 or later. The core and the tests use the standard library only.
`websockets` is needed by every command that talks to a node; without it
those commands stop with that instruction. `cryptography` is recommended:

    pip install websockets cryptography

- `cryptography` (recommended, not required) lets `pq backup` seal with
  AES-256-GCM. Without it backups use the standard-library fallback cipher,
  `hmac-sha256-ctr` (encrypt-then-MAC), and the backup tests that need
  AES-GCM are skipped. Each backup records its cipher, and a fallback backup
  still opens where `cryptography` is installed.
- `coincurve` (optional) makes and signs the funding wallet's secp256k1 keys
  with libsecp256k1, which is constant time. Without it a pure-Python
  fallback that is not constant time is used; `pq new` prints which. It may
  have no wheel yet for the newest Python.

`docs/PLATFORM.md` lists the other optional packages.

    python3 -m unittest discover -t . -s wallet -p "test_*.py"

or `make test`, which uses `.venv/bin/python3` when it exists. On a Python
without `hashlib.scrypt` the tests of scrypt-sealed backups are skipped.
Some tests write scratch output into `tn10-live-prep/`, which
is ignored by git.

### Engine conformance (rusty-kaspa)

The conformance suites run this project's script bytes through rusty-kaspa's
own `TxScriptEngine` and mass functions. They need a checkout of rusty-kaspa
at v2.1.0 (commit `01b532e8`) and a Rust toolchain:

    make conformance RK=/path/to/rusty-kaspa

Recorded result: 68 of 68 tests in 10 targets on v2.1.0 (measured on 3
November 2026, log in `results/2026-11-03-wc-rt-68-69/`). With the SLH-DSA
vault suite added: 78 of 78 in 11 targets (measured on 5 December 2026; that
log is not part of this repository). Both runs were made on the development
tree before this release was curated.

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

The host tests run hedged signatures and the v2 offline signer's requests
through the real guests in the RISC Zero executor, with throwaway keys made in
memory:

    cargo test --release -p host

## Using it, on testnet-10 only

It needs a testnet-10 node with the JSON websocket interface open:

    kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-json=127.0.0.1:18210

The policy names the network `testnet-10`, and that is the only testnet name
the gate accepts: `testnet` is refused.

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

To sign a v2 unvault offline instead, make the vault from the key hashes an
offline `sign_proposal keygen` wrote, and collect the signatures:

    ./pq vault new --v2 --name corp --pk-hashes pk_hashes.json --cold <cold address>
    ./pq vault sign-request corp                   # the file the signers sign
    sign_proposal sign-v2 <request.json> <index> <keydir> <sig.json> <policy hash>
    ./pq vault unvault corp --sigs <sig.json> <sig.json>

An SLH-DSA vault, with one key made per signer on its own offline machine:

    python3 -m wallet.slh.signer keygen <keydir>   # offline, per signer (OpenSSL if 3.5+)
    ./pq vault new --slh-dsa --name alt --pubkeys pk0.json pk1.json pk2.json -k 2
    ./pq vault fund alt 10
    ./pq vault propose alt --to <address>:5
    python3 -m wallet.slh.signer sign <request.json> <keydir> <sig.json> \
        --expect-policy <hash> --expect-vault <vault address>   # offline
    ./pq vault spend alt --sigs sig0.json sig2.json

`./pq drill` re-derives vault addresses, checks recovery and veto preimages
against their commitments, rebuilds share sets and reports which vaults have
passed their recovery horizon. A freshly created vault holds its recovery and
veto secrets in one place, so the K-of-N thresholds are not real until those
secrets are distributed. `status` and `drill` say so until they are.

### Backup, restore and custody

A vault's descriptor, `wallet/tn10/keys/<name>.testnet-only.json` (or under
`PQ_HOME`), holds its recovery and veto secrets. The commands below ran in a
testnet-10 run on 6 December 2026, shown here with the example vault names
above (that run's record is not part of this repository). The password is
read from a file you make (mode 0600), never from the command line:

    ./pq backup wallet/tn10/keys/treasury.testnet-only.json \
        --out <backup folder>/treasury.pqb --password-file <password file>
    ./pq unbackup <backup folder>/treasury.pqb \
        --out <restore folder>/treasury.testnet-only.json --password-file <password file>
    PQ_HOME=<restore folder> ./pq drill            # needs the node

Do not rely on a restored descriptor until `pq drill` passes on it. Neither
command replaces an existing `--out` file unless given `--overwrite`.

Split a v1 recovery secret into shares, one per holder, and check them
against the descriptor; a v2 descriptor splits into one file per recovery
holder and vetoer, with thresholds taken from the vault:

    python3 -m wallet.tn10.custody split \
        --descriptor wallet/tn10/keys/treasury.testnet-only.json \
        --m 2 --n 3 --out wallet/tn10/keys/shares-treasury
    python3 -m wallet.tn10.custody verify \
        --descriptor wallet/tn10/keys/treasury.testnet-only.json \
        --shares wallet/tn10/keys/shares-treasury
    python3 -m wallet.tn10.custody split \
        --descriptor wallet/tn10/keys/corp.testnet-only.json --out <holders folder>
    python3 -m wallet.tn10.custody verify \
        --descriptor wallet/tn10/keys/corp.testnet-only.json --shares <holders folder>

`pq drill` finds a v1 share set kept in a folder of the key folder and
rebuilds it. `custody rebuild --shares <files> --into <descriptor>` writes a
rebuilt secret back. `docs/OPERATIONS.md` says what a restore needs besides
the keys, and `docs/KEY-CEREMONY.md` how the secrets are meant to be held.

## Changes since the first public release

New: the v2 offline signer and the SLH-DSA vault, described above. Fixes, all
to testnet tooling, with no change to a guest, an image ID or a vault address:

- `pq vault spend` names the network `testnet-10` to the gate. Before, it
  named `testnet`, which the gate refuses, so every spend stopped there.
- `pq vault spend` reads the shipped policy from beside the code, whatever the
  working directory, and refuses before proving if the named policy is
  missing.
- `pq vault spend` checks the device session before the proof as well as at
  the gate, and `pq auth unlock` now lasts an hour by default. On macOS the
  session is bound to the boot session instead of the UTC day, which ended
  every session at midnight UTC.
- The velocity window counts spends the node accepted, and the allowed UTC
  hours are enforced before the proof and again before broadcast.
- An unvault whose proposal window has closed is refused before the proof and
  before submission. This binds the tooling only: no script enforces it.
- `pq backup` and `pq unbackup` no longer replace an existing file unless
  given `--overwrite`. `pq unbackup` creates its folder and writes the
  restored descriptor 0600.
- `pq vault recover` needs no funding wallet when the vault names its
  recovery destination.
- `custody rebuild --into` writes a rebuilt secret back into the descriptor,
  and custody covers v2 vaults: each recovery secret and veto seed in its own
  file, one per holder.
- Expected refusals print one line and exit non-zero, and the v2 prover
  refuses a short offline quorum, or an unvault fee over the policy's cap,
  before the proof starts.
- `pq vault unvault` answers to the same spend policy as `pq vault spend`:
  device session, allowed hours and value cap before the proof, the gate
  before the unvault is sent, and the velocity window counts it once the node
  accepts it. Before, a v2 unvault was checked against none of these.
- The device session file is signed with a key held in the macOS login
  Keychain (a 0600 file elsewhere), so a session file written by something
  that cannot read that key is refused. The stored PIN check is signed with
  the same key. Code already running as the operator can read the key: this
  is not a defence against malware on the machine. Sessions from before this
  change are refused; run `./pq auth unlock` once.
- A fresh clone can create a vault before its first proof: with no proof
  export, the control id recorded for the RISC Zero recursion circuit pinned
  in `prover/Cargo.lock` is used, and each spend still compares it with the
  receipt.
- Guest builds re-run only when the guest sources change.
- The offline signers sign hedged ML-DSA. Classical device keys (P0 to P2 in
  `docs/HARDWARE-KEYS.md`) may only gate a spend as a local check, never
  authorise a spend, veto or recovery.
- The device-auth tests no longer touch the operator's own session.
- The `biometric` session level now needs a real Touch ID match
  (LocalAuthentication, biometrics only). Before, it ran `bioutil -w`, which
  checks no finger, then an admin-password dialog, so a session could be
  recorded as biometric without Touch ID. The shipped policy asks for `pin`.
- `docs/OPERATIONS.md` says what a restore needs besides the keys.
- A backup sealed with scrypt, opened on a Python whose `hashlib` lacks
  scrypt (LibreSSL builds such as macOS's system Python), now says so instead
  of reporting a wrong password. `make test` uses `.venv` when it exists.
- KAS amounts on the command line are parsed exactly: a sign, `nan`, `inf`
  or a ninth decimal place is refused instead of rounded.
- An SLH-DSA vault spend refuses change back to the vault below what the
  vault's recovery can move (the recovery fee plus the smallest output KIP-9
  allows, about 0.35 KAS for a 2-of-3 vault). Before, a spend could leave a
  balance that is stranded for both paths at current fees (modelled from the
  wallet's own fees, not attempted): a signers' spend of a 2-of-3 vault has a
  relay floor of about 0.33 KAS, and the wallet adds a tenth, which leaves too
  little for a valid output.
- The SLH-DSA vault reads its recovery script version big-endian, matching
  how it is written (only version 0 is in use, so no vault was affected).
- `pq drill` no longer takes a folder of restored descriptors in the key
  folder for a v1 share set, and a failed share check prints its reason in
  one line instead of a cut-off traceback.
- `pq send` and `pq vault fund` refuse, before signing, to pay more than
  0.01 KAS of change below the 0.5 KAS dust floor as fee, unless given
  `--fold-change`. Before, it went to the fee with only a note, even under
  `-y`.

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
