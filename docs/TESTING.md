# TESTING: how to reproduce every check

Last full run 3 November 2026 (measured): Python 397 of 397, engine conformance 68 of 68 on rusty-kaspa v2.1.0 (results/2026-11-03-aud30-37-38-39/).

## 1. Wallet core: unit + property (stdlib Python, seconds)

From the repo root (the dir containing `wallet/`):

    python3 -m unittest wallet.test_pqvault wallet.test_pqvault_props -v

- Unit tests. The decisive one, `test_claim_digest_matches_committed_receipt`, recomputes the RISC Zero receipt claim from a committed real receipt fixture and finds it in the spend's unlock script.
- 9 property/fuzz tests, ~110k randomized cases: ScriptNum round-trip and minimality, push parse-back at every length boundary, journal injectivity, policy-hash canonical form.

## 2. Engine conformance: pqvault scripts through the real rusty-kaspa engine

Requires a `rusty-kaspa` checkout at the mainnet release (v2.1.0, docs/VERSIONS.md). One command stages every test, regenerates the synthetic fixtures and runs the lot; CI runs the same script (job `conformance`):

    make conformance RK=<rk> [E2E=<proof export>] [V2A=<v2 anchor export>]

Real-receipt fixtures come from the export when given, else from `wallet/conformance/fixtures/` (committed: an August v1 receipt and the v2 UNVAULT anchor). A test without its fixture is named as SKIPPED. 2026-11-03 on v2.1.0: 68 of 68 green across 10 targets.

Known limitation (measured on 30 October): `wallet/v2/gen_v2_anchor_fixture.py` and `wallet/gen_pathb_fixture.py` do not work with a proof from a current (policy version 3) v2 vault. Do not pass such an export as `V2A`. See section 5 of `results/2026-10-30-tn10-rehearsal/README.md`.

pqvault_conformance:

- t2 (+neg) in-script journal reconstruction reproduces the off-chain digest byte-exactly; a one-sompi output tamper fails.
- t3 (+3 neg) Path B recovery works; wrong preimage / premature locktime / finalized input fail.
- t4 full Path A executes cleanly into the precompile and fails exactly there on a garbage receipt.
- **t5 real 2-of-3 wallet receipt spends through Path A end to end, metered at the declared compute budget as consensus meters it.**
- t6 measures the compute budget: 25,000,000 script units = 2,500 compute-budget units.
- t7 a zero declared budget is rejected; t8 the declared budget covers the measured bound.

t1 and t1b (optional receipt fixtures) are not part of this repository: their fixture is not regenerable from it.

## 3. Real proof (host driver, ~20 min on M1 for K=2)

In the prover workspace (`prover/`):

    RISC0_DEV_MODE=1 cargo run --release --bin prove_wallet   # instant logic check
    cargo run --release --bin prove_wallet                    # real receipt -> proof-export/wallet/

The driver uses ephemeral throwaway test keys (never custody keys), builds the 161-byte binding preimage, signs with K keys, proves the K-of-N quorum in the guest, asserts the committed journal equals the host preimage, and exports the tag-0x21 fields + e2e_context.json.

## What is NOT covered by any local test

On-chain behaviour. Its evidence is in docs/ANCHOR-TN10-RESULT.md and results/.

## 4. Multi-asset / token scheme 0x03 (new)

Python:

    python3 -m unittest discover -s wallet -p 'test_*.py' -t .

Includes Final KCC-20, pins, review-hash, broadcast, backup, dual KRC-20,
compounding, pending journals, network policy, and the pre-broadcast gate.

Engine conformance runs with the rest of the suite (`make conformance`, above):
token_spend_conformance T1 reconstruction matches; T2 output tamper; T3 input
count; T4 zero covenant id; T5 covenant id mismatch; T6 token input SPK
tamper. It first ran green on 2026-10-25 (AUD-31: it had never compiled).

## 5. Pre-broadcast gate

    pq gate --meta spend.json --tx tx.json --network testnet-10

Must print every check ok before any broadcast. See docs/RUNBOOK-PRODUCTION.md.

## 6. Hardening + runbook tooling

    python3 -m unittest wallet.test_hardening wallet.test_ops -v

TN10 token runbook helper (no keys):

    python3 -m wallet.tn10.token_runbook --help
    python3 -m wallet.tn10.token_runbook build ...   # writes spend.json
    ./pq review spend.json
    ./pq gate --meta spend.json --network testnet-10

## 7. Device auth and hardware adapters

    python3 -m unittest wallet.test_hw_biometric -v

    PQ_AUTH=none ./pq auth unlock --ttl 300
    ./pq auth status
    ./pq auth lock

Hardware adapter interface: wallet/hwkey.py (soft mock needs PQ_ALLOW_SOFT_HWKEY=1).
Plan: docs/HARDWARE-KEYS.md

