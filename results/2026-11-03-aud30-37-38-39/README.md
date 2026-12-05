# AUD-30, AUD-37, AUD-38 and AUD-39 closed, 3 November 2026

Owner: KiiLabs. Engine: clean `git archive v2.1.0` (01b532e8), the release on
mainnet. Python 3.13 on macOS. Prover host on the M1 Max. Testnet only.


Evidence marks: MEASURED (the run produced it), MODELLED (a mass model),
ASSERTED (reasoned).

## What landed

**AUD-30 (HIGH), a layout-3 token receipt is now provable.** `preimage_ma` in
`binding.rs` was written and never called, `prove_proposal` hard-coded journal
layout 1, and it never sent the template or delivery fields, so step 5 of
RUNBOOK-TN10-TOKEN could not be run by anything. The witness now takes an
optional `token_leg`. When present, `prove_proposal` calls `preimage_ma` and
writes the token fields in the order the guest reads them, and `sign_proposal`
signs the layout 3 preimage rather than the KAS one, so the quorum authorises
the bytes the guest actually commits. Two things are worth naming. The guest
already supported layout 3, so this was host wiring, not guest work and no
image id moves. And writing the covenant id as a fixed `[u8; 32]` where the
guest reads a `Vec<u8>` silently shifted every read after it and ran the env
out; it is written as a `Vec` now.

Proved in dev mode end to end (MEASURED, `token-prove-devmode.log`): a 2-of-3
token spend whose delivery is a legacy four-field KCC-20 state. The guest
rebuilt the delivery SPK from the template pieces and the state, and its
committed journal equalled the host `preimage_ma` output at 257 bytes. The
control (MEASURED, `token-prove-bad-delivery.log`): the same witness with the
delivery amount changed so the state no longer hashes to `token_out_spk` is
refused, `token_out_spk does not encode the authorized delivery`, exit 101.
That is MA-RT-01 doing its job rather than a decorative assert.

Still owed, and not claimed here: a real non-dev token receipt, and a TN10
token spend against a legacy KCC-20 implementation.

**AUD-37 (MEDIUM), the legacy state encoding matches that implementation's encoder.** The
guest rebuilds the four-field state assuming an 8-byte little-endian push for
`amount` and `01 00` for `isMinter`, and that was unverified. It is verified
now against what a legacy KCC-20 implementation calls, `silverscript-abi::
encode_runtime_state_script` in `silverscript-v1.0.0`. One explicit data push
per field. `Int` is `kaspa_txscript::serialize_i64(value, Some(8))`, a ScriptNum
codec, and `Bool` is one byte 0 or 1. `data_prefix(1)` is `OpData1`, so a bool
pushes as `01 00` or `01 01`, exactly as assumed.

The one place the two could differ is that ScriptNum is sign-magnitude and
`struct.pack("<q")` is two's complement. They coincide for every non-negative
i64: the sign byte ScriptNum appends when the top magnitude byte has its high
bit set is absorbed by the fixed-width zero pad, and it can only push past 8
bytes at v >= 2^63, which is outside the range `encode_legacy_state` accepts.
Negative amounts genuinely differ, and `encode_legacy_state` refuses them, so
they never reach the wire. Pinned by test in `wallet/test_kcc20_final.py`,
including the field stack byte for byte and the boundary values.

**AUD-38 (LOW), SPK classification is stated, not inferred.** `_looks_serialized`
treated any bytes starting `00 00` or `00 01` as already serialized, so a bare
script beginning OP_0 OP_0 was hashed unprefixed. `spk_serialized` now always
serializes. `require_spk_serialized` is the explicit assertion, and
`require_vault_owned_token_in` takes `already_serialized` from the caller. The
residual is named in the test rather than hidden: the sanity check cannot
distinguish a bare script that mimics the prefix, which is why the caller must
state the contract.

**AUD-39 (MEDIUM), the v1 spend is gated.** `pq vault spend` was the one spend
path with no review hash, no gate, no device session and no velocity cap, while
the token path got all four. `build_spend_tx` now emits `message_to_sign`, the
review text and digest and the journal preimage. The CLI prints the review and
runs `run_gate` before it submits, so the policy's device-session and velocity
checks apply on the same footing as the token path. Still open and stated: the
prover uses co-located test keys, which is TN10 tooling and not a production
signer.

**AUD-40 (LOW), closed with the earlier watchtower work.** `test_v2_guest` is
rebuilt as the policy-3 exerciser on prover `main` at de6dc53, and
`cargo build -p host --bin test_v2_guest` was re-run clean.

## Tests

- `python-suite.log`: 397 tests OK (MEASURED). New: the SilverScript encoding
  equivalence, the SPK classification, and two v1-gate tests.
- `engine-conformance-v2.1.0.log`: 68 of 68, 10 targets, exit 0 (MEASURED),
  re-run after the journal change in AUD-38. Nothing skipped.
- `token-prove-devmode.log`: the layout 3 receipt, journal matched (MEASURED,
  dev mode, so not a production proof).
- `token-prove-bad-delivery.log`: the mismatched delivery refused, exit 101
  (MEASURED, dev mode).

## Files

| File | What it is |
|---|---|
| `python-suite.log` | The whole wallet suite, 397 tests |
| `engine-conformance-v2.1.0.log` | 68 of 68 against a clean v2.1.0 archive |
| `token-prove-devmode.log` | A layout 3 token receipt in dev mode |
| `token-prove-bad-delivery.log` | The control: a wrong delivery refused |

Note, 5 December 2026: absolute checkout paths in `python-suite.log` were
made repository-relative after the run. Nothing else in the log changed.
