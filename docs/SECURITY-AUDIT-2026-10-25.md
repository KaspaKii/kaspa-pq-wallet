# Security self-review addendum: conformance, reproducibility and prover wiring

> Self-review by the project itself.

Date: 25 October 2026
Continues: docs/SECURITY-AUDIT-2026-10-24.md (AUD-01 to AUD-28)
Scope: what running the 24 October work for real exposed. The engine
conformance suite against rusty-kaspa v2.1.0 (the mainnet release), a
reproducible rebuild of both vault guests, the host provers that feed the
guests, and the test harness itself.
Method: execution, not reading. Every FIXED row below has a test or build
that failed before the fix and passes after it.

## Register

| ID | Sev | Finding | Status |
|---|---|---|---|
| AUD-29 | **HIGH** | `prove_vault_tn10` and `prove_wallet` never wrote the journal layout byte the layout-3 guest reads first. Under the rebuilt guest every v1 KAS vault spend through `pq vault spend` would have failed to prove. Liveness, not theft: Path B was unaffected. Only `prove_proposal` had been updated. | FIXED: both write layout 1 |
| AUD-30 | **HIGH** | No host prover could produce a layout-3 (token) receipt. `binding.rs::preimage_ma` was never called, and `prove_proposal` hard-coded layout 1 and never sent the template or delivery fields. Step 5 of RUNBOOK-TN10-TOKEN could not be executed. | FIXED 3 Nov: the witness takes an optional `token_leg`, `prove_proposal` calls `preimage_ma` and writes the template and delivery fields in guest order, and `sign_proposal` signs the layout 3 preimage rather than the KAS one. Proved in dev mode end to end: the guest rebuilt the delivery SPK and its journal matched `preimage_ma` (257 bytes), and a witness whose delivery does not match `token_out_spk` is refused (`token_out_spk does not encode the authorized delivery`). Still owed then: a real (non-dev) token receipt and a TN10 token spend. Both done 6 December 2026: a real 2-of-3 layout 3 receipt from `prove_vault_tn10` with the token leg, and token spend `93d17a73d4b201f86ad99b88bc5bb80f197e146a4c9a038831c5c7f40f7a581a` accepted on testnet-10, its outputs found in the UTXO set (measured; run record `results/2026-12-06-token-tn10/`, private). The zk path it rides is unsound under GHSA-g6qg-9j8p-7j87 (`SECURITY.md`) |
| AUD-31 | **HIGH** | The scheme 0x03 engine conformance had never compiled or run. It used an API that does not exist (`Covenant`, `TransactionInput::with_covenant`), supplied one UTXO entry for two inputs, and its fixture generator crashed on the AUD-27 contract. Its probe unlock was empty, so P2SH had nothing to pop: T1 could never pass, and T2 to T5 passed vacuously. | FIXED: real v2.1.0 API, UTXO entry per input carrying the covenant id, serialized SPKs, P2SH unlock. T6 added (token input SPK tamper). 6 of 6 green |
| AUD-32 | MEDIUM | The guest `Cargo.lock` was stale against `Cargo.toml` (`blake2` missing from the root package). The local, unlocked build updated it silently, so the reviewed lockfile was not the built one. | FIXED: minimal lock update (one line; risc0-zkvm stays 3.0.5); builds are now `--locked` |
| AUD-33 | MEDIUM | The guest image ID was not reproducible. Local builds used rzup's default Rust, which moved to 1.97.0 on 14 October, so the same source no longer produced the pinned ID. | FIXED: both vault guests build in `risczero/risc0-guest-builder:r0.1.91.1`; a cold rebuild gave identical IDs (M1 Max). A second machine is still owed |
| AUD-34 | MEDIUM | The suite targeted the v2.0.0 engine API. v2.1.0 removed `EngineFlags.covenants_enabled` (nothing compiled) and runs scripts unmetered unless the caller passes a limit, so T5 no longer proved the declared compute budget sufficient and T7 failed. | FIXED: the suite applies `compute_commit.allowed_script_units()` exactly as consensus does. 47 of 47 green on v2.1.0 |
| AUD-35 | LOW | The reviewed v2 guest manifest (`wallet/v2/guest/Cargo.toml`) lacked the `blake2` dependency the built guest has used since WC-RT-59, and it had no lockfile. Nothing tied the reviewed copy of either guest to the built copy. | FIXED: synced; `wallet/test_guest_sync.py` compares all six files |
| AUD-36 | LOW | The AUD-15 depth guard relied on `RecursionError`. Python 3.15 parses 20,000-deep JSON without raising, so the guard silently lapsed. | FIXED (02751b1): explicit depth limit of 64 before parsing |
| AUD-37 | MEDIUM | Guest layout 3 rebuilds the legacy four-field KCC-20 state assuming an 8-byte little-endian push for `amount` (a SilverScript `Int`) and `01 00` for `isMinter` (a `Bool`). That was unverified against the SilverScript state encoder a legacy KCC-20 implementation uses. A mismatch fails closed: every real legacy delivery would be refused. | VERIFIED 3 Nov against the encoder that implementation calls, `silverscript-abi::encode_runtime_state_script` (silverscript-v1.0.0). One explicit data push per field; `Int` is `kaspa_txscript::serialize_i64(v, Some(8))` and `Bool` is one byte 0 or 1. ScriptNum is sign-magnitude and `struct.pack("<q")` is two's complement, and they coincide for every non-negative i64, because the sign byte ScriptNum appends is absorbed by the fixed-width zero pad and can only overflow 8 bytes at v >= 2^63. Negatives genuinely differ and `encode_legacy_state` refuses them. Pinned by test in `wallet/test_kcc20_final.py` |
| AUD-38 | LOW | `ma_journal._looks_serialized` treated any bytes starting `00 00` or `00 01` as an already-serialized SPK. A bare script beginning OP_0 OP_0 would be hashed unprefixed. Fails closed (digest mismatch), but the classification should be explicit, not inferred. | FIXED 3 Nov: `spk_serialized` always serializes and never infers; `require_spk_serialized` is the explicit assertion, and `require_vault_owned_token_in` takes `already_serialized` from the caller (the gate states it). The residual is stated in the test: the sanity check cannot distinguish a bare script that mimics the prefix, which is why the caller must state the contract |
| AUD-39 | MEDIUM | `pq vault spend` (v1 KAS) bypassed the hardened pipeline that wraps token spends: no review hash, no `pq gate`, no device session, no velocity cap. It also proves with co-located test keys. Acceptable as TN10 tooling only. | FIXED 3 Nov for the review hash and the gate: `build_spend_tx` now emits `message_to_sign`, the review text and digest and the journal preimage, prints the review, and the CLI runs `run_gate` before it submits, so the gate's device-session and velocity checks apply on the same policy as the token path. Still open and stated: the prover still uses co-located test keys, which is TN10 tooling and not a production signer |
| AUD-40 | LOW | The host binary `test_v2_guest` did not compile (undefined `dest_digest`, `veto_m`, and others), so `cargo build -p host` failed even though every prover the wallet uses builds. Predates this session. | FIXED 30 Oct, on prover `main` at de6dc53 since 3 Nov: rewritten as the policy-3 guest exerciser. `cargo build -p host --bin test_v2_guest` re-run clean on 3 Nov, and the dev-mode exerciser run is 16 of 16 (`results/2026-10-30-staging-binding/`) |

## Evidence

- Conformance on rusty-kaspa v2.1.0 (tag 01b532e8): pqvault 9/9, pqvault_v2
  12/12, sighash 6/6, tn10_anchor 5/5, token_spend 6/6, v2_anchor 6/6,
  witness_control 3/3. Real receipts proved in August under v2.0.0 still
  verify, metered, under v2.1.0. T1 and T1b were not run (fixture not
  regenerable; moved out of this suite).
- Guest image IDs, reproducible build: v1 `842c9e10…d2d89b`, v2
  `a0723f7a…1e47b5`, superseded on 30 October by `68072960…` (current full values in `wallet/guest-wallet/IMAGE_ID.txt` and
  `wallet/v2/GUEST_V2_IMAGE_ID.txt`).
- Python suite: 319 tests green on CPython 3.12 and 3.15.
- TN10, rebuilt guest, with AUD-29 fixed: vault `tn10-v03` (image ID
  `842c9e10…`, address `kaspatest:ppw2unma…sja59p50k`) funded by
  `0c32fcdf…7da753` and `3f7b135a…e93f96`. Path A spend
  `54f56dfd207396b6a39123eb35035fbe458347b3187e1933c935ea348d90b1a0`
  accepted at DAA 605,918,936 (compute mass 474,136 of 500,000; proof 22.0
  min). Path B recovery
  `b907b94bef56890bfeeeeb45fecf96f361efc125f181308d4558e821e68c2d78`
  accepted at DAA 605,919,271, past its horizon of 605,908,747. Node:
  rusty-kaspa v2.0.1, synced. The mainnet release is v2.1.0, so this is
  testnet acceptance, not mainnet-release acceptance; conformance covers
  v2.1.0.
