# In-script WOTS vault verification on Kaspa: spike findings

KiiLabs, 2026-10-26. Measurement spike in `spikes/wots/`, not product code.
One live testnet-10 fund-and-spend was made on 2026-10-26 (section 11);
nothing touched mainnet. Keys are throwaway: generated in memory on every
run, never written to disk, dropped when the process exits.
The one fixed vector is the public half of RFC 8554 Appendix F Test Case 2
(`kat/`); its printed test private key was never read.

**Basis of every number.** Each figure is tagged:

- **measured**: produced by rusty-kaspa v2.1.0 code in this spike, on a
  clean `git archive v2.1.0` (01b532e8). Scripts are metered exactly as
  `check_scripts_sequential` meters them (`compute_commit.allowed_script_units()`
  passed to `from_transaction_input_with_script_units_limit`), and masses come
  from the consensus `MassCalculator` with `MAINNET_PARAMS`. The log is in
  `results/conformance-v2.1.0.txt`, from a fresh run on a newly exported
  archive, built from cold.
- **measured on TN10**: the responses of a synced testnet-10 node
  (rusty-kaspa v2.0.1, 127.0.0.1:18210, JSON wRPC) to transactions this spike
  submitted, recorded in `results/tn10-live-2026-10-26.json`.
- **source**: a constant or rule read from the v2.1.0 source tree.
- **derived**: arithmetic on measured values, using a formula read from source.
- **modelled**: computed by this spike's Python engine model or by arithmetic
  on a design not built. The model's script-unit count equals the real
  engine's to the unit on every spend of every run (tests W1, M1 and L1). That
  agreement is what licenses using the model for spreads and worst cases.
- **repo**: the zk Path A baseline recorded in
  `docs/SECURITY-AUDIT-2026-10-25.md`.
  It was not re-run here.

## 1. Verdict

1. **Feasible (measured).** A P2SH vault can verify K-of-N hash-based
   signatures directly in script on v2.1.0. It needs no zkVM, no precompile
   and no new opcode. The signatures are LM-OTS, the Winternitz scheme of
   RFC 8554 and NIST SP 800-208, with n=32, w=16 and 67 chains, optionally
   under an LMS tree per signer. The signed digest is rebuilt in script from
   introspection, exactly as Path A rebuilds its journal. 16 of 16 engine
   tests pass, plus 13 of 13 Python tests.
2. **Accepted on testnet-10 (measured on TN10).** A 2-of-3 LMS vault (h=5)
   was funded with 3 TN10 KAS and spent back to the funding wallet. The node
   rejected a wrong-digit spend and a tampered-output spend with "script ran,
   but verification failed". It accepted the valid spend at the declared
   budget, reported the same compute and storage mass the model computed,
   and both outputs are in its UTXO set (section 11).
3. **Standard LMS, verified by Kaspa itself (measured).** The SHA-256
   variant reproduces RFC 8554 Appendix F Test Case 2 (LMS_SHA256_M32_H10
   over LMOTS_SHA256_N32_W4). The real v2.1.0 engine verifies that published
   signature through the vault's own signer block, at exactly the model's
   predicted 161,713 script units, and rejects it with one path bit flipped.
4. **About 12 times cheaper in block space, not 100 times (measured).** Take
   the like-for-like 2-of-3 spend with SHA-256:
   - script units fall 85 times with bare keys, 82 times with h=10 trees;
   - compute mass falls 12.9 times and 12.1 times;
   - transient mass falls 6.7 times and 6.3 times;
   - the unlock is 6.8 times and 6.4 times smaller.

   "Two orders of magnitude" holds for script units only. Compute mass is now
   about 90% transaction bytes, because the unrolled redeem travels in every
   spend. Execution is about 8% to 9% of it.
5. **No prover (measured).** Signing takes 0.3 to 0.4 ms per signature in
   pure Python on the M1 Max, and an h=10 tree of 1,024 keys generates in
   0.7 s. Path A needs 22 minutes of proving (repo).
6. **The cost moves into signer state, and LMS turns it into a counter
   (modelled, measured).**
   - With a bare one-time key, one unsafe re-sign makes about 21% of keys
     forgeable in 2^40 or fewer hash trials (modelled).
   - An LMS tree per slot (built, about 9,000 units and 1 KB per signer at
     h=10) gives each slot 1,024 fresh leaves. They are shared by every UTXO
     and every vault that embeds the tree's root. Re-signing, fee bumps,
     abandoned K-of-N sessions and second deposits stop being reuse. What
     remains is the standard stateful-signature rule: never sign twice on
     one leaf. That is a monotonic counter, specified and red-teamed in
     `SIGNER-STATE.md`; LMS hardware keeps the same counter.
7. **Hard ceiling of K = 3 (measured)** with one witness item per chain
   value. K=4 fails with `StackSizeExceeded(245, 244)` while the unlock is
   still being pushed, before the redeem runs.

## 2. What was built

| File | Purpose |
|---|---|
| `lmots.py` | Reference LM-OTS W4 and LMS (keygen, sign, verify), one-time state guards, key-reuse forgery model and bounded attack |
| `wots_script.py` | Redeem and unlock generator (bare keys or LMS trees), an RFC test-vector probe, and a metered model of the v2.1.0 engine for the opcodes used |
| `gen_wots_fixture.py` | Builds every case with fresh keys and writes the Rust fixture (public data only) |
| `wots_conformance.rs` | Engine conformance and measurement on rusty-kaspa v2.1.0 |
| `test_wots.py` | Python tests against the reference, the RFC vector and the model |
| `model.py` | Modelled spreads, worst case, LMS cost and reuse-forgery work |
| `kat/` | The public half of RFC 8554 Test Case 2, top level, and the extractor that produced it |
| `run.sh` | Archives clean v2.1.0, stages the suite, runs it |
| `tn10_live.py` | One testnet-10 fund-and-spend in one process, keys in memory only (section 11) |
| `SIGNER-STATE.md` | The signer-state spec for risk R1: leaf counter, restore and no-clone rules, K-of-N sessions |
| `results/` | The measured log, the model output and the testnet-10 record behind this document |

**Scheme (`lmots.py`).** This is LMOTS_*_N32_W4: n = 32, w = 4 bits (16-ary
chains), p = 67 (64 message digits and 3 checksum digits), ls = 4, with the
RFC 8554 tweakable hashes:

    Q        = H(I || u32(q) || 8181 || C || M)
    step j   : tmp = H(I || u32(q) || u16(i) || u8(j) || tmp)
    K        = H(I || u32(q) || 8080 || z_0 || ... || z_66)
    LMS leaf : H(I || u32(2^h + q) || 8282 || K)
    LMS node : H(I || u32(r) || 8383 || left || right)

Here I is a 16-byte key identifier, q the leaf index (0 for a bare key) and C
a 32-byte randomizer. H is SHA-256: RFC 8554 / SP 800-208
LMOTS_SHA256_N32_W4 and LMS_SHA256_M32_H*, checked against RFC 8554 Test
Case 2.

A Blake2b-256 variant, the hash the brief named, was measured up to commit
2e546c0 and then dropped (2026-10-30). Its bytes were identical, its units
about 17% higher, SP 800-208 does not list it, and no LMS implementation
uses it. Its results stay in git history.

**Digest.** M is the v0.1 161-byte journal digest. It is built by
`wallet/pqvault.py`'s `journal_reconstruction_fragment` without
modification, from the outpoint, the input amount and both outputs. The
scheme byte is spike-local (0x12; 0x11 was Blake2b), and the policy hash
(scheme, K, N, height, slot table) sits in the pk_hash field.
`ma_journal_reconstruction_fragment` builds its token journal by the same
method, with more fields. The KAS variant was used because the Path A
baseline is a KAS spend.

**Redeem.**

    OP_IF  journal -> M;  K x signer block
    OP_ELSE  Path B (pqvault.path_b_fragment, unchanged)
    OP_ENDIF OP_1

Each signer block works as follows:

- **Slot.** It reads the slot index the witness supplies and checks
  `previous slot < slot < N` with OpWithin. Slots must therefore be strictly
  increasing, so the K signers are distinct.
- **Key.** It cuts that slot's 48-byte record out of one constant table with
  OpSubstr: I || K for a bare key, I || root for an LMS tree.
- **Digits.** It computes Q, then each digit: byte i/2 of Q via OpSubstr, made
  non-negative with a 0x00 high byte, then OpDiv 16 or OpMod 16. The
  checksum is `960 - sum(digits)`, split with OpDiv and OpMod.
- **Chains.** It runs 67 chains of 15 unrolled conditional steps; step j runs
  when `digit <= j`. Each chain end is parked on the alt stack.
- **Key check.** It concatenates the chain ends as a balanced tree and
  hashes them. A bare key compares the result with K.
- **Tree check (LMS).** It reads q back out of `I || u32(q)`, checks that q
  is canonical and below 2^h, then hashes the leaf and climbs h levels with
  the path, and compares with the root. Node numbers are built big-endian
  with OpNum2Bin and OpSubstr, since script has no byte-reverse opcode. This
  supports heights up to 15.

**Unlock.** For each signer, bottom to top, the witness is
`y_66 .. y_0, C, slot`, with LMS adding the path (one 32h-byte item) at the
bottom and q (4 bytes) before the slot. Then come the selector `OP_1` and
the redeem.

## 3. Engine facts the design rests on (source)

- **Hashing is metered.** This corrects the 2026-10-26 review. Beyond pushed
  bytes, sig ops and zk precompiles, v2.1.0 charges OpBlake2b 2 units per
  input byte, and OpSHA256 and OpBlake3 1 unit per input byte, on top of the
  32-byte result push (`HashOpcodePricing`).
- **What is free.** Literal pushes cost nothing: script constants, every
  witness item and the redeem push itself. OpRoll, OpSwap, the drops and
  alt-stack moves are also free.
- **What costs.** Computed pushes cost their length: OpCat, OpSubstr,
  OpDup, OpPick, OpOver, OpTuck, OpNum2Bin, and arithmetic and introspection
  results.
- **P2SH hashes the redeem.** The script public key hashes the whole redeem
  with OpBlake2b, so every redeem byte costs 2 units on every spend.
- **Numbers need not be minimal.** Values up to 8 bytes are accepted
  (`deserialize_i64`), so a byte followed by 0x00 is already a non-negative
  number and OpDiv/OpMod split it directly. OpBin2Num, which the brief
  listed, turned out unnecessary. OpNum2Bin to a fixed width is what turns
  numbers back into bytes.
- **Disabled opcodes** are only OpLeft, OpRight, Op2Mul, Op2Div, OpLShift
  and OpRShift. OpMul, OpWithin, OpCat, OpSubstr, OpNum2Bin, the bitwise ops
  and OpBlake3 are live.
- **Limits.**
  - 244 items across both stacks.
  - 1,000,000 bytes per script and per element, and 1,000,000 ops per script.
  - At most 250,000 bytes of signature script (`max_signature_script_len`).
  - Block limits: compute 500,000, transient 1,000,000, storage 500,000.
  - 9,999 free units per input; one compute-budget unit is 10,000 units.
- **Standardness.** There is no signature-script size rule. P2SH inputs are
  capped at 15 sig ops, and this script has none.
- **Transaction IDs** exclude signature scripts and the compute budget
  (`hashing/tx.rs`), so a re-encoded witness cannot change a txid.

## 4. Measured results

One run, on 2026-10-30, with fresh keys. It ran on the clean v2.1.0 archive
exported on 2026-10-26, whose cold build plus first run took 1 min 43 s and
also passed 16 of 16 (that log, with the Blake2b rows, is
`results/conformance-v2.1.0.txt` at commit 2e546c0). Sizes and transient
mass are fixed per policy. Script units and budget depend on the signed
digest's digits, so they move from run to run; section 5 gives the spread.

| Case | Redeem B | Unlock B | Script units | Budget CBU | Compute | Transient | Storage | Relay fee floor KAS (derived) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1-of-3 | 14,301 | 16,550 | 151,673 | 15 | 19,033 | 67,212 | 3,803 | 0.0336 |
| 2-of-3 | 28,483 | 32,977 | 293,262 | 29 | 36,860 | 132,920 | 3,803 | 0.0665 |
| 3-of-3 | 42,665 | 49,404 | 460,128 | 46 | 54,987 | 198,628 | 3,803 | 0.0993 |
| 1-of-3, LMS h=5 | 14,697 | 17,113 | 147,136 | 14 | 19,496 | 69,464 | 3,803 | 0.0347 |
| 2-of-3, LMS h=5 | 29,275 | 34,103 | 303,837 | 30 | 38,086 | 137,424 | 3,803 | 0.0687 |
| 3-of-3, LMS h=5 | 43,853 | 51,093 | 449,242 | 44 | 56,476 | 205,384 | 3,803 | 0.1027 |
| 2-of-3, LMS h=10 | 29,919 | 35,069 | 305,452 | 30 | 39,052 | 141,288 | 3,803 | 0.0706 |
| RFC 8554 TC2 probe (1 signer, h=10) | 14,864 | 17,440 | 161,713 | | | | | |

Notes on the table:

- **Budget** is the smallest declared budget that covers the spend
  (`ComputeBudget::checked_covering_script_units`). Every spend passes at
  that budget and fails at one unit less (W1, W2).
- **The relay fee floor** uses the mempool formula from
  `check_transaction_standard.rs`: the larger of compute mass and transient
  mass scaled to the compute limit (transient / 2), at 100,000 sompi per
  1,000 grams. WOTS spends are transient-bound.
- **The probe** verifies RFC 8554's own message, not a vault digest, so it
  has no vault transaction to weigh.

**Against zk Path A, like for like (2-of-3, SHA-256):**

| | zk Path A (repo) | WOTS, bare keys (measured) | WOTS, LMS h=10 (measured) |
|---|---:|---:|---:|
| Script units | 25,000,000 | 293,262 (1/85) | 305,452 (1/82) |
| Compute budget | 2,500 CBU | 29 CBU | 30 CBU |
| Compute mass | 474,136 (94.8% of block) | 36,860 (7.4%) | 39,052 (7.8%) |
| Transient mass | 893,664 (89.4%) | 132,920 (13.3%) | 141,288 (14.1%) |
| Unlock | 223,164 B | 32,977 B | 35,069 B |
| Spends per block (derived) | 1 | 7 (transient-bound; compute allows 13) | 7 (compute allows 12) |
| Relay fee floor (derived) | 0.474 KAS | 0.0665 KAS | 0.0706 KAS |
| Signatures per slot (per key or per tree, shared by every UTXO using it) | not applicable | 1 | 1,024 |
| Signer work | 22 min proof | 0.3 ms per signature (Python, M1 Max) | 0.3 ms per signature; 0.7 s per tree, once |
| Trusted beyond script | RISC Zero guest, verifier, tag 0x21 | the hash function | the hash function |

The median over 100 fresh-key spends is 298,951 units for bare 2-of-3
(1/84, modelled, section 5); the measured rows above are single draws. The
dropped Blake2b variant had a median of 362,255 (1/69).

## 5. Modelled results

**Spread and worst case, bare keys,** over 100 fresh-key spends per policy
(`results/model.txt`):

| Policy | Min | Median | Max | Units per executed step | Worst case | Worst-case budget |
|---|---:|---:|---:|---:|---:|---:|
| 1-of-3 | 134,811 | 151,726 | 171,481 | 187.5 | 241,795 | 24 CBU |
| 2-of-3 | 273,550 | 298,951 | 329,836 | 187.6 | 481,875 | 48 CBU |

How the worst case is set:

- The most chain steps one valid signature can need is 990, when every
  message digit is 0. The worst case extrapolates the fitted per-step cost
  to 990 steps per signer and adds the largest fit residual (at most 123
  units).
- The fitted slope matches the per-opcode derivation of 188 units per step.
- At the worst-case budget, the 2-of-3 compute mass is 38,760 (7.8% of a
  block). With an h=10 tree the worst case is about 499,700 units, 49 CBU,
  compute mass 40,952 (8.2%), against this run's 39,052 at 30 CBU.
- Once it has signed, the signer knows its digits and declares the exact
  budget. The worst case matters only for estimating the fee before signing.

**What an LMS tree adds per signer.** These are exact model figures: the
climb run in the engine model, plus 2 units per extra redeem byte for the
P2SH hash. The h=5 and h=10 rows agree with the measured size differences in
section 4.

| Hash | Height | Leaves per slot | Climb units | Extra redeem B | Extra units | Extra witness B |
|---|---:|---:|---:|---:|---:|---:|
| SHA-256 | 5 | 32 | 3,062 | 396 | 3,874 | 167 |
| SHA-256 | 10 | 1,024 | 7,478 | 718 | 8,934 | 328 |
| SHA-256 | 15 | 32,768 | 13,504 | 1,040 | 15,604 | 488 |

At h=10 that is about 6% more units per signer (against a median of about
149,500 per signer) and 6% more transient mass per 2-of-3 spend.

**Where the bytes and units go** (per signer, bare key):

- **Redeem bytes.** A signer block is 14,182 bytes, 91% of it the 67
  unrolled chains. Each chain is 192 bytes: 15 conditional steps of 12 bytes,
  plus setup. The fixed part (journal 69 B, Path B 43 B, glue 7 B) is 119
  bytes. The unlock adds 2,245 bytes per signer.
- **Units per executed step (188).**
  - 55 to hash the 55-byte tweaked preimage, plus 32 for the result.
  - 100 to build the preimage: copy the 22-byte prefix, then two OpCat.
  - About 1 for the condition.
- **Typical 1-of-3 spend, about 152,000 units.**
  - About 95,000 for roughly 508 executed steps.
  - 28,635 for the P2SH hash of the redeem (2 x 14,301 + 33). The P2SH
    check itself uses OpBlake2b at 2 units per byte.
  - About 19,000 for the public-key hash: the balanced concatenation pushes
    14,592 (a sequential one would push 72,864), then the 2,166-byte final
    concatenation and hash cost 2,166 + 2,198.
  - About 5,000 for digit extraction and per-chain setup, and about 1,000
    for the journal and slot handling.

**Alternatives not built** (modelled, arithmetic only):

- **Blake2b** (measured, then dropped 2026-10-30). Identical bytes and
  about 17% more units at the median. It is not an SP 800-208 hash and no
  LMS implementation uses it.
- **OpBlake3** (1 unit per byte, live in v2.1.0). Units close to SHA-256,
  but it is not an SP 800-208 hash.
- **Untweaked chains** (`tmp = H(tmp)`). About 66 units and 7 bytes per step
  instead of 188 and 12, so roughly 60% of the redeem and half the units.
  It gives up the per-key, per-chain, per-step domain separation that keeps
  multi-target attacks out, and it is not LMS. Not recommended.
- **W2** (LMOTS_*_N32_W2: 133 chains of 3 steps). About 9.5 KB of redeem
  plus 4.4 KB of witness per signer, against 14.2 KB plus 2.2 KB, and about
  105,000 units for 1-of-3. But 135 witness items per signer cap K at 1
  without packing.
- **W8** (34 chains of 255 steps). About 105 KB of redeem per signer and
  about 1,000,000 units: worse on both.
- **Witness packing** (two chain values per 64-byte item, split with OpDup
  and OpSubstr). About 4,300 more units and 270 more bytes per signer. It
  halves the witness items and lifts the cap to about K = 6.
- **HSS** (two or more LMS levels, as in RFC 8554 Test Case 2 itself). Each
  extra level is one more signer-block-sized verification, about 14 KB and
  150,000 units, so a second level roughly doubles a signer's cost. h=15
  already gives 32,768 signatures per slot, across every UTXO that uses the
  tree, so it is not
  needed for a vault.

## 6. Conformance tests

All run on rusty-kaspa v2.1.0, metered as consensus meters them, over 7
spendable SHA-256 policies: 1-, 2- and 3-of-3 with bare keys, the same with
h=5 trees, and 2-of-3 with h=10 trees. Negative cases use the maximum
budget, so every failure is the script's verdict, never the meter's; the
harness rejects a meter failure as a test error. The Blake2b variant passed
the same suite before it was dropped (commit 2e546c0).

| Test | What it shows | Result (measured) |
|---|---|---|
| W1 | Valid K-of-N signatures spend at the exact covering budget; engine units equal the model's prediction | pass, all 7 |
| W2 | One budget unit less fails with `ExceededCommittedScriptUnits` | pass, all 7 |
| W3 | Wrong digit: one chain value advanced one step (the value for digit a+1, which anyone can compute from a valid signature) | rejected, all 7 |
| W4 | Flipped randomizer bit | rejected, all 7 |
| W5 | Tampered output: amount + 1 sompi; one bit of output 1's script | rejected, all 7 |
| W6 | Signature replayed on a second deposit to the same address (other outpoint) | rejected, all 7 |
| W7 | The re-signed fee bump is valid on its own: an unsafe second signature for bare keys, a fresh leaf for LMS. A reused-key forgery (two signatures on one key or one leaf, 2^14 randomizers ground for the attacker's outputs) is rejected | pass, all 7 (14 reused slots) |
| W8 | K-1 signatures | rejected, 5 policies with K >= 2 |
| W9 | One signer's signature presented K times | rejected, 5 policies |
| W10 | Slot out of range; a valid signature presented under another slot's key | rejected, all 7 |
| W11 | Path B recovers at its lock time, not one DAA score before | pass, all 8 redeems |
| W12 | K = 4 | `StackSizeExceeded(245, 244)` |
| W13 | An added fee-paying input leaves the signature valid | pass, all 7 |
| L1 | RFC 8554 Test Case 2 top-level signature verifies in the engine through the vault's signer block, at the predicted 161,713 units; one path bit flipped fails | pass |
| L2 | LMS: wrong, non-canonical or out-of-range leaf index; tampered or truncated path | rejected, all 4 LMS policies |
| M1 | Sizes, units, budget and consensus masses; every spend fits block limits and the 250,000-byte signature-script cap | table in section 4 |

The Python suite (`test_wots.py`, 13 tests) runs the same cases against the
reference and the model. It also covers the RFC checksum layout, RFC 8554
Test Case 2 in the reference, the LMS leaf counter running out, and the
reference's refusal to sign twice on one key.

## 7. The one-time-key reuse hazard

**Why it is fatal.**

- A signature reveals, for each chain, the value at position a_i. Anyone can
  hash forward from there, never backward. The checksum makes any other
  message need at least one position lower than revealed, which is what
  stops a forgery from one signature (modelled: 2^-256 per trial, the
  same-digits bound).
- Two signatures on two different Q values under one key (one LMS leaf)
  reveal the lower of the two positions on each chain.
- The attacker controls the randomizer C in its own witness. It can
  therefore try randomizers for its own transaction at one hash each, until
  every digit lands at or above that floor. Nothing in the transaction
  changes between trials.

**How much work a forgery takes** (modelled). Per grinding trial, the success
probability is computed exactly for each sample under a random-oracle model of
Q: 2,000 random sets per row, `results/model.txt`.

| Leaked signatures per key | Min work | 1st percentile | 10th percentile | Median | Keys at or below 2^40 | Keys at or below 2^64 |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2^256 | 2^256 | 2^256 | 2^256 | 0% | 0% |
| 2 | 2^27.9 | 2^31.7 | 2^36.5 | 2^61.5 | 21% | 59% |
| 3 | 2^15.4 | 2^19.4 | 2^23.0 | 2^31.3 | 88% | 100% |
| 4 | 2^11.6 | 2^13.8 | 2^16.4 | 2^20.7 | 100% | 100% |
| 8 | 2^5.1 | 2^5.7 | 2^7.0 | 2^8.7 | 100% | 100% |

2^40 hashes is minutes of GPU time. Grover's algorithm square-roots the
grinding, so the median two-signature key at 2^61.5 classical falls to about
2^31 quantum iterations. Rows are Monte Carlo over random sets, so they move
by a few tenths between runs; earlier runs gave 21% to 22% at or below 2^40
for two signatures.

**What W7 shows** (measured).

- In the 2026-10-30 run, the 2^14-trial attack failed on all 14 reused
  slots: 6 bare keys and 8 LMS leaves. Its best attempts reached 55 to 62 of
  the 67 chains.
- The exact per-trial success probability for those 14 particular keys
  ranged from 2^-37.6 to 2^-75.3 (modelled per key). In the 2026-10-26 run
  the weakest of 22 was 2^-29.0, which would fall to about 2^29 hashes,
  seconds of GPU time.
- So W7 shows the script rejects a forgery that misses chains. It does not
  show that reuse is survivable.

**Two ways to hold the state.** The hazard is the same, but the design
changes how often it arises.

- **Bare one-time keys.** Every second signature on a key is reuse. That
  includes re-signing the same digest with a fresh randomizer, a fee bump,
  a restarted K-of-N session, and spending a second deposit made to the
  same address.
- **An LMS tree per slot.** Each new signature takes the next leaf, so none
  of those cases is reuse: W7's fee-bump re-sign on a fresh leaf is valid and
  leaks nothing usable. Reuse now means only signing twice on one leaf. That
  happens through rollback (restoring a backup taken before the last
  signature), cloning (two devices holding one tree), or a crash between
  signing and advancing the counter.

**The attack window.** It runs from the moment the second signature on a key
or leaf is visible until the UTXO is spent.

- In a healthy flow that is seconds, at 10 blocks per second.
- A signature that leaks while the UTXO stays unspent keeps the window open
  indefinitely, for example a coordinator that holds signatures.

**Signer state rules** (what a signer must enforce; the LMS form first):

1. **One leaf, one signature, forever.** Advance the leaf counter durably
   (write-ahead, synced) before releasing a signature. A leaf with an
   interrupted record counts as used. With bare keys, the same applies to
   the whole key, and on any retry for the same digest the signer returns
   the stored bytes instead of re-signing.
2. **Derive C deterministically** from the leaf and the digest. This is a
   second line of defence: a crash between signing and recording then cannot
   produce a different Q for the same M. It does nothing for a different M.
3. **Raise fees with a fee input, not a signature.** M binds only the vault
   input and the two outputs, so an added input leaves every signature valid
   (W13, measured). The bumped transaction conflicts with the original on the
   vault input, as replace-by-fee requires; mempool replace-by-fee policy
   itself was not tested here. With LMS a re-sign on a fresh leaf is also
   safe (W7), at the cost of one leaf.
4. **Fix the digest before anyone signs.** Every K-of-N signer checks the
   whole spend, including the next vault address. With LMS an abandoned
   session costs each signer one leaf. With bare keys it freezes the UTXO
   until the same M completes or Path B matures.
5. **Manage tree exhaustion.** An h=10 slot signs 1,024 times. Rolling into
   a vault with fresh roots resets it, and the wallet must roll before a
   slot runs out. With bare keys every signing slot rotates on every spend,
   so each signer's next public key must exist before the session.
6. **Second deposits.** With LMS a second deposit to a vault address is
   spent with a fresh leaf, so it is safe. With bare keys it needs a second
   signature from each key. Either never show an address twice, or recover
   a stray deposit through Path B.
7. **No cloning, no rollback.** Generate a tree once, in one place, and
   never copy its private state. A signer restored from backup treats every
   leaf up to the highest one it might ever have issued as used. SP 800-208
   requires stateful hash-based signing inside a hardware module that does
   not export private keys (stated from SP 800-208, not re-read for this
   spike). LMS hardware keeps exactly this counter.

## 8. Open risks

Red-teamed across technical, operational, regulatory and dependency risk.

**CRITICAL**

- **R1. Key or leaf reuse is a practical forgery (section 7). Open,
  narrowed.** The protection moves out of proof soundness, which consensus
  checks under zk, and into state the wallet keeps. With LMS that state is
  one monotonic counter per slot, the standard burden of stateful
  hash-based signatures. It must survive crashes, backups, restores and
  devices.
  - **The spec.** `SIGNER-STATE.md` v1.0 (2026-10-30) sets out what a
    signer must do. It had a separate adversarial review by the project: 27 findings, 3
    CRITICAL, 7 HIGH, 11 MEDIUM and 6 LOW. Every CRITICAL and HIGH finding is
    resolved in the spec or open there.
  - **Its open items.** O1: an indexer of spend witnesses is needed for the
    external high-water mark. O2: no HSM tested. O3 and O4: risks R15 and
    R16 below. O5: the stateless alternative, R17.
  - **Still CRITICAL.** It stays CRITICAL until a build carries the spec's
    tests, and it must be in the threat model and the review scope before
    anything is built.

**HIGH**

- **R2. The SHA-256 variant had no known-answer test. CLOSED (measured).**
  It reproduces RFC 8554 Appendix F Test Case 2, LMS_SHA256_M32_H10 over
  LMOTS_SHA256_N32_W4, in the reference, and the v2.1.0 engine verifies the
  same published signature in script (L1). The second level of that test
  case (W8, h=5) is outside this spike's parameter set and was not checked.
- **R3. Hardware signing. PARTLY RESOLVED.**
  - Done: the script verifies standard single-tree LMS signatures, so a
    signer that emits RFC 8554 LMS signatures over the 32-byte M is
    compatible in format.
  - Open: no HSM or hardware token was tested. The script verifies one LMS
    level, not HSS: a device that only emits multi-level HSS signatures
    would need a second level in script (section 5). Hardware
    no-export rules make backup a ceremony, with Path B as the fallback.
- **R4. One-shot liveness in K-of-N. RESOLVED by LMS (measured).** A
  re-sign on a fresh leaf spends (W7). With bare keys the risk remains as
  described in section 7.

**MEDIUM**

- **R5. K <= 3 is a hard cap (measured).** It holds with LMS too: 3-of-3 at
  h=5 peaks at 220 of 244 items (modelled). Witness packing lifts it to about
  6 (modelled, not built).
- **R6. Mass is now bytes.** A 2-of-3 spend uses 13.3% (bare) to 14.1%
  (h=10) of a block's transient mass, so 7 fit in a block (derived), with a
  relay fee floor of about 0.07 KAS. That is fine for a vault, but the
  redeem grows linearly in K and is paid on every spend.
- **R7. The consensus dependence changes shape.** The vendor dependency and
  the tag-0x21 stability dependency go away. In their place the vault depends
  on two things staying put:
  - v2.1.0 script semantics: OpCat, OpSubstr, OpDiv, OpMod, OpWithin,
    OpNum2Bin, non-minimal numbers and introspection;
  - script pricing.

  A funded P2SH redeem cannot be edited. Headroom is large: the biggest
  unlock is 51 KB against a 250 KB cap, and the worst-case 2-of-3 uses about
  8% of block compute. Path B stays the hedge. A matching stability request to Kaspa core would be needed if the
  design were adopted.
- **R8. The Blake2b variant was non-standard. CLOSED 2026-10-30:** dropped
  from the code. SHA-256 is the only hash; its measurements are the ones in
  this document.
- **R9. The engine model is narrow.** It is exact for the opcodes this
  script uses and was validated on these spends. It is not a general engine.
- **R10. Tree exhaustion and keygen.** An h=10 tree generates in 0.7 s in
  Python and signs 1,024 times; h=15 is about 32 times that, roughly 23 s
  in Python (modelled). The wallet must track remaining leaves per slot and
  roll the vault before any slot runs out.

**LOW**

- **R11. The bounded forgery test is probabilistic by design.** If a
  2^14-trial grind ever succeeds, the generator aborts with "reuse forgery
  SUCCEEDED". That would be a true demonstration, not a flaky test, and it
  is very rare.
- **R12. The witness is only partly canonicalised.** The LMS leaf index is
  checked for canonical bytes and range. Slot numbers and the randomizer
  length are not. That cannot change a txid (source) or a verdict.
- **R13. Unallocated scheme byte.** The spike-local journal scheme byte 0x12
  (0x11 was Blake2b) is not allocated anywhere.
- **R14. Inherited from Path A.** The spend must have exactly two outputs,
  and extra inputs are not bound. That is what makes W13 work, and it means
  anyone may add an input. For a single vault spend that only adds fee; R16
  is the case where it costs money.

**Added by the signer-state red team, 2026-10-30** (reasoned, not measured):

- **R15. HIGH: Path B is not a safe backstop. CLOSED later on 2026-10-30 for new
  vaults (WC-RT-65, `docs/PATH-B-OUTPUT-BINDING.md`); the text below is the
  finding as raised.** It checks the lock time and
  a 32-byte preimage and binds no outputs (`pqvault.path_b_fragment`). A
  recovery spend publishes the preimage in the mempool, and anyone can
  replace it with a spend to themselves. DAA-score horizons also shorten if
  blocks per second rise. This affects the main vault's Path B, not only
  this design. The fix belongs in the redeem: bind the recovery output's
  script and amount.
- **R16. MEDIUM: identically shaped spends can be merged. Closed for v1 Path A
  of new vaults (WC-RT-70); this spike's script is unchanged.** Each M binds its
  own outpoint, its own amount and the two outputs. Two vault UTXOs signed
  for the same two outputs can therefore be spent in one transaction by a
  miner, turning the second input's whole value into fee. Path A's journal
  has the same property. Signer-side mitigation is in `SIGNER-STATE.md`
  section 4; the redeem-level fix, binding the input count or every
  outpoint, is open.
- **R17. MEDIUM: the stateless alternative. Since modelled and measured in
  `spikes/slhdsa/`; the text below is the finding as raised.**
  SLH-DSA (FIPS 205) needs no signer state at all. Rough arithmetic for
  SLH-DSA-SHA2-128s: about 2,100 hashes per verification, a 50 to 60 KB
  redeem per signer, witness packing required, perhaps 4 to 8 times this
  design's mass, still well under Path A. Model it before risk R1 is accepted.

## 9. Suggested next steps (not done here)

1. The stateless alternative (R17) has since been measured in `spikes/slhdsa/`.
2. **Decide R1**, with `SIGNER-STATE.md` as the
   statement of what accepting R1 means. The choice: wallet-kept LMS leaf
   state, for a spend path about 12 times cheaper in block space with no
   prover, or zk Path A as the primary path.
3. Path B's unbound outputs (R15) have since been bound in the main vault.
4. If proceeding with LMS:
   - standardise on an LMS tree per slot, h=10 or h=15;
   - test one real LMS-capable HSM or token against the L1 probe, signing a
     vault digest M;
   - repeat the testnet run on a v2.1.0 node (section 11 ran on v2.0.1), at
     h=10 and at 3-of-3, which is the stack-limit edge;
   - agree script stability with Kaspa core.

## 10. Reproduce

```bash
python3 -m unittest discover -s spikes/wots -p 'test_*.py'
```

```bash
spikes/wots/run.sh
```

```bash
python3 spikes/wots/model.py 100
```

The testnet-10 run (needs the project `.venv` for `websockets`, a synced
testnet-10 node on 127.0.0.1:18210, and a funded `./pq` wallet):

```bash
.venv/bin/python3 spikes/wots/tn10_live.py --record spikes/wots/results/tn10-live.json
```

`run.sh` with no argument archives `v2.1.0` from `$RUSTY_KASPA` (default
`$HOME/rusty-kaspa`) into a fresh temporary directory. Pass an existing clean
archive to reuse its build cache. Each run generates new throwaway keys and a
new fixture inside that tree, and writes nothing to this repository.

`kat/rfc8554-tc2-top.json` was produced by:

```bash
python3 -I spikes/wots/kat/extract_rfc8554_tc2.py rfc8554.txt
```

The input is the RFC text from rfc-editor.org. The extractor reads only the
public key and the top-level signature.

## 11. Live testnet-10 run (measured on TN10)

Made on 2026-10-26 by `tn10_live.py`, in one process, keys in memory only.

**Setup.**
- **Node:** rusty-kaspa v2.0.1 on 127.0.0.1:18210 (JSON wRPC), `isSynced:
  true`, `networkId: testnet-10`, UTXO index on, virtual DAA score
  606,526,007 at the start.
- **Release gap:** the mainnet release is v2.1.0, so this is testnet
  acceptance on v2.0.1. Read from source, v2.0.1 meters these opcodes the
  same way once Toccata is active: same hash pricing, same push metering,
  OpNum2Bin live, numbers not required to be minimal.
- **Policy:** SHA-256, 2-of-3, an h=5 LMS tree per slot. Slots 0 and 2
  signed, each on its leaf 0.
- **State:** the trees were generated in memory and dropped after signing.
  The Path B preimage was never stored.

| Step | Result |
|---|---|
| Vault address | `kaspatest:pzurt9nlw42pygz96jj65mazanvjyv75w0vakl6wg3tshpz4q2r9wkp2l6v95` (redeem 29,277 B) |
| Funding, `./pq send <vault> 3 -y` | `b6ed022a2dd5cf853b392c46f2f2ca7dcf2449fa27e60d9589973ebbae4e3b2b`, vault UTXO index 0, 300,000,000 sompi, block DAA score 606,526,025 |
| Spend as built | Unlock 34,105 B. Model script units 303,884, so a declared budget of 30 CBU. Size 34,357, compute 38,077, transient 137,428, storage 11,863. Fee 7,559,000 sompi: the 6,871,400 relay floor (transient-bound) plus 10%. Outputs 192,441,000 and 100,000,000 sompi, both to the funding wallet |
| Wrong digit (budget 60) | Rejected: `Rejected transaction 2fd7f292b959536ba1ae0f24c0d5e1d7aeef58b55b858e1316e7fe2caf4cd8c3: failed to verify the signature script: script ran, but verification failed` |
| Output 0 one sompi lower (budget 60) | Rejected: `Rejected transaction 5dfcbe74d78035c466b3c440f3e915a2e6d699724387eb9869b24037b0d0a0a0: failed to verify the signature script: script ran, but verification failed` |
| Valid spend (budget 30) | Accepted: `2fd7f292b959536ba1ae0f24c0d5e1d7aeef58b55b858e1316e7fe2caf4cd8c3` |
| `getMempoolEntry` | fee 7,559,000; `verboseData.computeMass` 38,077; transaction `mass` 11,863 (the storage mass) |
| `getUtxosByAddresses`, funding wallet | `2fd7f292…:0` 192,441,000 and `2fd7f292…:1` 100,000,000 sompi, block DAA score 606,526,043 |
| `getUtxosByAddresses`, vault | 0 UTXOs after the spend |

What the run shows:

- **The masses agree.** The node's compute mass (38,077) and storage mass
  (11,863) equal the spike's figures to the gram. The node does not report
  transient mass; by the consensus formula it is 4 x size, 137,428. The
  same mirror reproduces M1's engine-measured masses for the M1 shape
  exactly.
- **The declared budget held.** The node accepted the spend at 30 CBU, so
  its v2.0.1 engine stayed within the 309,999 script units that budget
  allows. The exact units the node used are not exposed over RPC.
- **No size or standardness limit stood in the way.** The 250,000-byte
  signature-script cap applies after Toccata. v2.0.1's 100,000 standard-mass
  cap is lifted once Toccata is active (source), and the node accepted a
  transient mass of 137,428.
- **A failed witness does not burn the txid.** The wrong-digit spend and
  the valid spend share the transaction id `2fd7f292…`, because transaction
  ids exclude signature scripts and the compute budget (section 3). The
  rejected attempt therefore did not block the valid one. The
  tampered-output spend changes an output, so its id differs.
- **No leaf was reused.** Both tampered attempts carried the same leaf-0
  signatures as the valid spend: one byte-for-byte, one with a chain value
  anyone could derive from them. So the attempts revealed nothing new.
- **Timing.** The spend's outputs entered the UTXO set 18 DAA scores after
  the funding block, about two seconds at 10 blocks per second.

Testnet evidence is perishable: testnet-10 can be reset. These ids and DAA
scores are the record of this run.
