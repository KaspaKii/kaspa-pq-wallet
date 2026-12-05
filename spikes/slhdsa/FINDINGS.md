# In-script SLH-DSA vault verification on Kaspa: spike findings

KiiLabs, 2026-10-30. Measurement spike in `spikes/slhdsa/`, not product code.
One live testnet-10 fund-and-spend was made on 2026-10-30 (section 12);
nothing touched mainnet. Keys are throwaway: generated in memory on every
run, never written to disk, dropped when the process exits.
The fixed vectors are public NIST ACVP sigVer cases (`kat/`); a sigVer
vector carries no private key.

This answers open item O5 of `spikes/wots/SIGNER-STATE.md` and the R17 note
on the vault design decision: can a stateless hash-based signature, SLH-DSA (FIPS 205),
replace one-time leaf state in an in-script vault, and at what cost?

**Basis of every number.** Each figure is tagged, as in `spikes/wots/`:

- **measured**: produced by rusty-kaspa v2.1.0 code in this spike, on a
  clean `git archive v2.1.0` (01b532e8), metered exactly as
  `check_scripts_sequential` meters it
  (`compute_commit.allowed_script_units()` passed to
  `from_transaction_input_with_script_units_limit`), with masses from the
  consensus `MassCalculator` and `MAINNET_PARAMS`. The log is
  `results/conformance-v2.1.0.txt`.
- **measured on TN10**: the responses of a synced testnet-10 node
  (rusty-kaspa v2.0.1, 127.0.0.1:18210, JSON wRPC) to transactions this spike
  submitted, recorded in `results/tn10-live-2026-10-30.json`.
- **measured locally**: Python timings on the M1 Max, not engine figures.
- **source**: a constant or rule read from the v2.1.0 source tree.
- **derived**: arithmetic on measured values, using a formula read from source.
- **modelled**: computed by this spike's Python engine model or by arithmetic
  on a design not built. The model's script-unit count equals the real
  engine's to the unit on every spend, every NIST vector and every
  differential probe of the run (tests S1, A1, D1, M1).
- **repo**: the zk Path A and in-script LMS baselines, recorded in
  `spikes/wots/FINDINGS.md` section 4 and
  `docs/SECURITY-AUDIT-2026-10-25.md`. Not re-run here.
- **asserted**: taken from FIPS 205 or another document and not checked here.

## 1. Verdict

1. **Feasible (measured).** A P2SH vault can verify K-of-N
   SLH-DSA-SHA2-128s signatures directly in script on v2.1.0, for K up to 3.
   It needs no zkVM, no precompile, no new opcode, and no signer state. The
   signed message is the unchanged v0.1 journal digest, rebuilt from
   introspection as Path A rebuilds it, under the FIPS 205 pure interface
   with an empty context. 12 of 12 engine tests pass, plus 9 of 9 Python
   tests.
2. **Standard, verified by Kaspa itself (measured).** The Python reference
   agrees with all 56 NIST ACVP sigVer cases for SLH-DSA-SHA2-128s and -128f
   (pure and internal interfaces). The v2.1.0 engine runs NIST's own
   SHA2-128s vectors through the vault's signer block: it verifies the 4
   NIST marks as passing, at the model's predicted units, and rejects the 7
   full-length vectors NIST marks as failing. On random, invalid signatures
   the script computes exactly the reference's hypertree root (12 in the
   engine, 200 more in the model).
3. **Cheaper than Path A, dearer than LMS (measured).** Like-for-like 2-of-3:
   - compute mass 190,345 (38.1% of a block): 1/2.5 of Path A, 4.8 times LMS;
   - transient mass 663,660 (66.4%): 1/1.35 of Path A, 4.7 times LMS;
   - script units 2,373,531: 1/10.5 of Path A, 7.3 times LMS;
   - unlock 165,662 B: 0.74 of Path A, 4.7 times LMS.

   It is transient-bound, like LMS: one 2-of-3 spend per block, the same as
   Path A (derived). The earlier estimate of 4 to 8 times LMS holds at the
   low end; its 50 to 60 KB redeem per signer was low: the 1-of-3 redeem
   is 74,920 B, of which 74,796 B is the signer block.
4. **No signer state (measured, and by construction).** The same keys
   re-sign a fee-bumped spend and both signatures are valid on their own
   transactions (S7). There is no leaf counter, so spike risk R1 (one-time
   leaf reuse, CRITICAL for LMS) does not exist here. Keys can be backed up,
   restored and copied to a second device without any rollback hazard.
5. **Hard ceiling of K = 3, and K = 3 is at the edge (measured, modelled).**
   3-of-3 fits with 1,572 B to spare under the 250,000-byte signature-script
   cap and 5,276 grams under the 1,000,000 transient limit (measured), and
   its transient mass is above Path A's. K = 4 fails three limits at once:
   331,322 B of unlock, 1,326,300 transient, and a stack peak of 260 of 244
   items (modelled).
6. **The work moves to the signer, not to a prover (measured locally).**
   Signing takes 1.75 s per signature in pure Python on an idle M1 Max
   (3.5 s under load), key generation 0.2 s and verification 2 ms. Path A
   needs a 22-minute proof (repo); LMS signs in under 1 ms (repo).
7. **Accepted on testnet-10 (measured on TN10).** A 2-of-3 vault was funded
   with 1 TN10 KAS and spent back to the funding wallet. The node rejected a
   wrong-digit spend and a tampered-output spend with "script ran, but
   verification failed", accepted the valid 165,916-byte spend at its
   declared budget, reported the compute and storage mass the model
   computed, and both outputs are in its UTXO set (section 12). The node is
   v2.0.1, so this is testnet acceptance, not mainnet-release evidence.
8. **Security category 1 only (asserted, source).** SLH-DSA-SHA2-128s is
   NIST category 1 (FIPS 205 table 2). Path A uses ML-DSA-44, category 2
   (`docs/SECURITY.md`), with ML-DSA-65 as a zero-on-chain-cost option. The
   SLH-DSA sets above category 1 use SHA-512 for H_msg, H and T_l (FIPS 205
   section 11.2.2), and v2.1.0 script has no SHA-512 opcode (source), so
   in-script SLH-DSA cannot follow.

## 2. What was built

| File | Purpose |
|---|---|
| `estimate.py` | The pre-build arithmetic model (step 1), kept unchanged so section 5 can set it against the measurements |
| `slhdsa.py` | Reference SLH-DSA for SHA2-128s and SHA2-128f: keygen, sign (hedged or deterministic), verify, pure and internal interfaces |
| `slh_script.py` | Redeem and unlock generator with a symbolic-stack assembler, a NIST-vector probe, a differential probe, and the WOTS spike's engine model plus OpRot |
| `gen_slh_fixture.py` | Builds every case with fresh keys and writes the Rust fixture (public data only) |
| `slh_conformance.rs` | Engine conformance and measurement on rusty-kaspa v2.1.0 |
| `test_slhdsa.py` | Python tests against NIST, the reference and the model |
| `model.py` | Modelled unit spread and worst case, byte breakdown, K = 4 limits, differential run |
| `kat/` | 12 NIST ACVP SLH-DSA-SHA2-128s sigVer cases (public values; 4 passing, 8 failing, one of them a wrong-length signature) and the extractor that selected them |
| `run.sh` | Archives clean v2.1.0, stages the suite, runs it |
| `tn10_live.py` | One testnet-10 fund-and-spend in one process, keys in memory only (section 12) |
| `results/` | The measured log, the model output, the pre-build estimate and the testnet-10 record |

`spikes/wots/` is reused, not changed: its engine model
(`wots_script.Engine`), its balanced alt-stack concatenation, its slot logic,
its spend shape (`gen_wots_fixture`), and `wallet/pqvault.py`'s
`journal_reconstruction_fragment` and `path_b_fragment` unchanged.

**Scheme.** SLH-DSA-SHA2-128s (FIPS 205 table 2): n = 16, h = 63, d = 7,
h' = 9, a = 12, k = 14, lg_w = 4, m = 30. A signature is 7,856 bytes, a
public key 32 (PK.seed || PK.root). Every F, H and T_l is

    Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || input))

with the 22-byte compressed address ADRSc. A verification computes 2 hashes
for H_msg, 182 for FORS (14 trees, a leaf and 12 levels each) and T_k, then
per hypertree layer a WOTS+ public key (35 chains, about 267 chain steps on
average, then T_len) and 9 XMSS levels: about 2,120 SHA-256 calls on average
(modelled).

**Redeem.**

    OP_IF  journal -> M;  M' = 00 00 || M;  K x signer block
    OP_ELSE  Path B (pqvault.path_b_fragment, unchanged)
    OP_ENDIF OP_1

Each signer block does the following:

- **Slot and key.** It checks `previous slot < slot < N` exactly as the WOTS
  spike does, so the K signers are distinct, and cuts the slot's 32-byte
  public key out of one constant table.
- **Digest.** It computes H_msg in script, then keeps md (21 bytes),
  idx_tree as a 54-bit script number, and idx_leaf as a 9-bit number. v2.1.0
  numbers are 64-bit with checked overflow (source), so the tree index fits.
- **Addresses.** ADRSc fields are big-endian and script numbers are
  little-endian, with no byte-reverse opcode. Tree addresses are built with
  OpNum2Bin and per-byte OpSubstr, and indices with the cheapest encoding for
  their static range (one byte when below 128, two when below 32,768).
- **FORS.** 14 indices of 12 bits from md, each tree's leaf and 12 levels,
  the order of each pair set by the low bit of the index, roots parked on
  the alt stack, then T_k.
- **Hypertree.** For each of 7 layers: 32 message digits and 3 checksum
  digits by OpDiv and OpMod; 35 chains of 15 unrolled conditional steps,
  where step j runs when `digit <= j`; T_len over the 35 chain ends, joined
  as a balanced tree from the alt stack; then 9 levels to the layer root. The
  top root is compared with PK.root.

**Witness per signer**, bottom to top: for layers 6 to 0, the 9-value
authentication path (144 B) and the WOTS+ signature as 5 items of 7 values
(112 B each); for trees 13 to 0, sk || authentication path (208 B); R; the
slot. That is 58 items and 7,969 bytes. A value is read with OpPick (or
OpRoll on its last use) and OpSubstr. The generator tracks both stacks
symbolically, so every pick and roll depth is computed rather than counted,
and its peak item count equals the engine model's on every spend.

## 3. Engine facts the design rests on (source)

The WOTS spike's list (`spikes/wots/FINDINGS.md` section 3) applies
unchanged: hashing is metered (OpSHA256 1 unit per input byte), literal
pushes are free, computed pushes cost their length, the P2SH hash costs 2
units per redeem byte, numbers need not be minimal. What this design adds:

- **SHA-256 is the only FIPS hash with an opcode.** Besides OpSHA256
  (0xa8) there are only the Blake2b and Blake3 opcodes, keyed and unkeyed;
  there is no SHA-512 and no SHAKE. That rules out every SLH-DSA set above
  category 1 and every SHAKE variant.
- **No midstate.** OpSHA256 hashes a whole stack item, so the 64-byte
  PK.seed block is hashed again in every F, H and T_l call: 102 bytes per
  chain step instead of the 38 a native implementation compresses.
- **64-bit arithmetic.** OpAdd, OpSub, OpMul, OpDiv and OpMod take and return
  i64 with checked overflow.
- **OpRot is free.** It rotates the top three items without pushing bytes,
  like OpSwap (`rot_items`).
- **Mempool size limits are the block limits.** `check_transaction_limits.rs`
  rejects only compute or transient mass above the block limit, and
  standardness adds the relay fee floor. There is no smaller standard-size
  cap for a transaction this large.
- **Limits** (unchanged from the WOTS spike): 244 stack items, 1,000,000
  bytes per element, 250,000 bytes of signature script, block limits of
  500,000 compute, 1,000,000 transient and 500,000 storage.

## 4. Measured results

One run on a newly exported v2.1.0 archive, with fresh keys. Sizes and
transient mass are fixed per policy. Script units, budget and compute mass
depend on the signatures' digits, so they move from run to run; section 5
gives the spread.

| Case | Redeem B | Unlock B | Script units | Budget CBU | Compute | Transient | Storage | Relay fee floor KAS (derived) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1-of-3 | 74,920 | 82,896 | 1,200,450 | 120 | 95,879 | 332,596 | 3,803 | 0.1663 |
| 2-of-3 | 149,716 | 165,662 | 2,373,531 | 237 | 190,345 | 663,660 | 3,803 | 0.3318 |
| 3-of-3 | 224,512 | 248,428 | 3,718,563 | 371 | 286,511 | 994,724 | 3,803 | 0.4974 |

Notes on the table:

- **Budget** is the smallest declared budget that covers the spend. Every
  spend passes at that budget and fails at one unit less (S1, S2).
- **The relay fee floor** is the mempool formula from
  `check_transaction_standard.rs`: the larger of compute mass and transient
  mass scaled to the compute limit (transient / 2), at 100,000 sompi per
  1,000 grams. All three spends are transient-bound, so the floor depends on
  bytes only.
- **Headroom** (measured): 1-of-3 leaves 167,104 B of signature script and
  667,404 transient; 2-of-3 leaves 84,338 B and 336,340; 3-of-3 leaves 1,572
  B and 5,276.
- **Spends per block** (derived, transient-bound): 3 for 1-of-3, 1 for
  2-of-3, 1 for 3-of-3.

**Against zk Path A and in-script LMS, like for like (2-of-3):**

| | zk Path A (repo) | LMS h=10, SHA-256 (repo) | SLH-DSA-SHA2-128s (measured) |
|---|---:|---:|---:|
| Script units | 25,000,000 | 325,119 | 2,373,531 |
| Compute budget | 2,500 CBU | 32 CBU | 237 CBU |
| Compute mass | 474,136 (94.8%) | 39,252 (7.9%) | 190,345 (38.1%) |
| Transient mass | 893,664 (89.4%) | 141,288 (14.1%) | 663,660 (66.4%) |
| Unlock | 223,164 B | 35,069 B | 165,662 B |
| Spends per block (derived) | 1 | 7 | 1 |
| Relay fee floor (derived) | 0.474 KAS | 0.0706 KAS | 0.3318 KAS |
| Signer state | none | one leaf counter per slot (R1, CRITICAL) | none |
| Signatures per key | unbounded | 1,024 per slot per vault UTXO | 2^64 (asserted, FIPS 205) |
| Signer work | 22 min proof | 0.3 ms per signature (Python) | 1.75 s per signature (Python, measured locally) |
| Trusted beyond script | RISC Zero guest, verifier, tag 0x21 | SHA-256 | SHA-256 |
| NIST category | 2 (ML-DSA-44; 3 available) | SP 800-208 set, n = 32 | 1, and no higher in script |
| K ceiling | 8 (policy limit) | 3 (stack) | 3 (size), K = 3 at the edge |

LMS compute mass moves with its digits too: the WOTS spike's runs span about
37,000 to 39,300 at 2-of-3, so the ratio to LMS is 4.8 to 5.1 in compute and
4.7 in transient (fixed per policy).

## 5. Modelled results

**The pre-build estimate held** (`results/estimate-prebuild.txt`, written
before any script existed, against section 4):

| 2-of-3 | Estimated before build | Measured | Error |
|---|---:|---:|---:|
| Redeem | 150,270 B | 149,716 B | +0.4% |
| Unlock | 166,216 B | 165,662 B | +0.3% |
| Compute mass | 191,899 | 190,345 | +0.8% |
| Transient mass | 665,876 | 663,660 | +0.3% |
| 3-of-3 signature script | 249,259 B, "ok" | 248,428 B | +0.3% |

**Spread and worst case** (`results/model.txt`, 200 random-witness runs of
the 1-of-3 vault; a random signature runs the whole verification and fails
only at the final PK.root comparison, so its unit count equals a valid
spend's with the same digits):

- Executed chain steps per signature: 1,665 to 2,100 (median 1,860); at most
  3,570 when every digit is zero.
- Units per signer = 286,659 + 423.5 per executed step, with the largest fit
  residual 165. On a freshly signed 2-of-3 spend the formula is 172 units
  off out of 2,583,483, inside twice that residual.
- Worst case at 3,570 steps per signer: 1-of-3 1.95 million units (195 CBU,
  compute 103,379, 20.7% of a block); 2-of-3 3.90 million (389 CBU, compute
  205,545, 41.1%); 3-of-3 5.85 million (584 CBU, compute 307,811, 61.6%).
  Transient mass does not change. Once it has signed, a signer knows its
  digits and declares the exact budget; the worst case matters only for
  estimating a fee before signing.

**Where the bytes go** (one signer block, 74,796 B, exact for this generator):

| Part | Bytes | Share |
|---|---:|---:|
| WOTS+ chains and T_len, 7 layers | 62,690 | 83.8% |
| FORS, 14 trees of 12 levels, and T_k | 8,724 | 11.7% |
| XMSS climbs, 7 x 9 levels | 2,714 | 3.6% |
| Layer addresses, layers 1 to 6 | 292 | 0.4% |
| Slot, table, H_msg, digest split | 376 | 0.5% |

A WOTS+ chain costs 256 B, of which 225 B is 15 conditional steps of 15 B
each. A signature has 245 chains (7 layers of 35) against LM-OTS's 67; a
P2SH redeem cannot loop, so each is unrolled once per signer, and the whole
redeem travels in every spend. That, not hashing, is why this costs 4.7
times LMS. Execution is
about 12% of compute mass at 2-of-3 (237 CBU of 190,345 grams); the rest is
bytes.

**K = 4** (`results/model.txt`): redeem 299,436 B, unlock 331,322 B against
the 250,000-byte cap, transient 1,326,300 against 1,000,000, and a stack peak
of 260 against 244. Three limits fail, so K = 4 is out with this layout and
any layout that keeps the full verifier per signer.

**Alternatives not built** (modelled, arithmetic only):

- **SLH-DSA-SHA2-128f** (d = 22, h' = 3, k = 33, a = 6). Twenty-two WOTS+
  layers instead of 7: about 22 x 8,960 = 197,000 B of chains per signer,
  roughly 213,000 B of redeem with FORS and the climbs, and a 17,088-byte
  witness. 1-of-N would just fit (about 230 KB of unlock, 920,000
  transient); 2-of-N would not. Not viable for K-of-N.
- **Categories 3 and 5** need SHA-512 (section 3). A SHA-512 opcode would be
  a consensus change. With it, SLH-DSA-SHA2-192s (n = 24, d = 7) would have
  51 chains per layer against 35, roughly 105 KB of redeem per signer and a
  16,224-byte signature, so 2-of-3 would land near the 250,000-byte cap,
  where 3-of-3 is today.
- **Fewer redeem bytes.** Section 4's 3-of-3 headroom is 1,572 B. Candidate
  savings per signer: splitting each FORS item in two so every offset fits a
  one-byte push (about 140 B); fewer values per witness item where the stack
  allows (about 3.5 B per value moved to its own item, a few hundred bytes at
  most at K = 2 and almost nothing at K = 3, since one value per item would
  need 267 items per signer); dropping the conditional on chain steps that a
  digit's range makes certain (done for the top checksum digit only). None
  changes the conclusion: the chains are the floor, about 63 KB per signer.
- **A shared verifier across signers.** Not possible: script has no loops
  and P2SH no Merkelised branches, so each of the K signatures needs its own
  copy of the verifier, and a redeem that offered SLH-DSA beside an LMS or
  Path A branch would pay for both on every spend.
- **A parameter set with a lower signature limit.** A set designed for far
  fewer than 2^64 signatures per key could use fewer layers and so fewer
  chains. None is in FIPS 205 and none was checked here.

## 6. Conformance tests

All run on rusty-kaspa v2.1.0, metered as consensus meters them, over three
spendable policies (1-, 2- and 3-of-3), 11 NIST vectors and 12 differential
probes. Negative cases use the maximum budget, so every failure is the
script's verdict, never the meter's; the harness rejects a meter failure as
a test error.

| Test | What it shows | Result (measured) |
|---|---|---|
| S1 | Valid K-of-N signatures spend at the exact covering budget; engine units equal the model's prediction | pass, all 3 |
| S2 | One budget unit less fails with `ExceededCommittedScriptUnits` | pass, all 3 |
| S3 | Tampered signature: a layer-0 WOTS+ chain value advanced one step (computable by anyone from a valid signature), a flipped R bit, a flipped FORS authentication bit, a flipped top-layer authentication bit, a witness item one byte short | rejected, all 3 |
| S4 | Tampered output: amount + 1 sompi; one bit of output 1's script | rejected, all 3 |
| S5 | Signature replayed on a second deposit to the same address | rejected, all 3 |
| S6 | Slot out of range; a valid signature under another slot's key; K-1 signatures; one signer twice | rejected, all applicable |
| S7 | The same keys re-sign the fee-bumped spend: valid on the bumped transaction, the first signature still valid on the first, and not on the bumped one | pass, 1-of-3 and 2-of-3 |
| S8 | Path B recovers at its lock time, not one DAA score before | pass, all 3 |
| S9 | An added fee-paying input leaves the signatures valid | pass, all 3 |
| A1 | NIST ACVP SLH-DSA-SHA2-128s sigVer: the 4 passing vectors verify in the engine at the predicted units; the 7 failing full-length vectors are rejected | pass |
| D1 | 12 random, invalid signatures: the script's computed hypertree root equals the Python reference's, at the predicted units; one expected-root bit flipped fails | pass |
| M1 | Sizes, units, budget and consensus masses; every spend fits the block limits and the 250,000-byte signature-script cap | table in section 4 |

The Python suite (`test_slhdsa.py`, 9 tests) checks the reference against
the stored NIST vectors, statelessness (one key signs two messages and one
message twice, all valid), deterministic signing, the script against NIST
and the reference in the engine model, the budget edge, Path B and the
witness layout.

## 7. What statelessness changes

**R1 does not arise.** An SLH-DSA key signs any number of messages up to its
2^64 design limit (asserted, FIPS 205) with no state to keep. Each of the
LMS hazards in `spikes/wots/FINDINGS.md` section 7 and the rules of
`spikes/wots/SIGNER-STATE.md` falls away:

- **Re-signing is normal.** A fee bump, a restarted K-of-N session or a
  second deposit is just another signature (S7).
- **Backup is a copy.** The private key is SK.seed, SK.prf and PK.seed (48
  bytes). Restoring an old backup, or holding the key on two devices, cannot
  cause a forgery. The single-writer rule, the write-ahead counter, the
  external mark and the rollback rules of the signer-state spec are not
  needed.
- **Crashes are harmless.** A signer that dies mid-signature signs again.
- **Randomness is not load-bearing.** Hedged signing draws a fresh addrnd;
  if the RNG fails, the result degrades to the deterministic variant, which
  FIPS 205 also allows (asserted).

**What stays.** Fees can still be raised with an added input instead of a
re-sign (S9). The digest still binds only the vault input and the two
outputs (inherited from Path A, R12 below). And signing is slow: seconds per
signature in Python, and unmeasured on any hardware signer.

## 8. Open risks

Red-teamed across technical, operational, commercial, regulatory and
dependency risk. No finding is CRITICAL; each HIGH is resolved here or
flagged as an open question for that decision.

**HIGH**

- **R1. Security category 1, and no route above it in script. OPEN
  question.** Path A runs ML-DSA-44 (category 2) and can move to
  ML-DSA-65 (category 3) at no on-chain cost; the repo's own reviews flag
  category 3 for nine-figure treasuries (`docs/SECURITY.md`). In-script SLH-DSA is capped at
  category 1 until Kaspa gains a SHA-512 opcode. Category 1 is approved for
  general use and rests only on SHA-256; whether that meets the vault's
  target customers' policy is a decision, not a measurement.
- **R2. 3-of-3 sits on two limits. RESOLVED by restricting the design to
  K <= 2.** 3-of-3 leaves 1,572 B of signature script and 5,276 transient
  grams (measured). A redeem cannot be edited once funded: any tightening of
  the cap or of transient pricing, or a longer journal (the token journal of
  `ma_journal_reconstruction_fragment` is longer), would leave a 3-of-3
  vault spendable only through Path B. 2-of-3 keeps 84,338 B and 336,340
  grams of headroom. Recommend K <= 2 for SLH-DSA vaults and treat 3-of-3 as
  out of scope.
- **R3. Hardware signing is untested. OPEN.** No HSM or token was tried.
  SLH-DSA-128s is the slow-signing FIPS 205 set: a signature costs about 2
  million hash calls, which takes seconds in Python here and could take far
  longer on a small device (not measured). Which hardware signers support
  FIPS 205 was not checked.
- **R4. The verifier is an unreviewed spike. OPEN, normal for a spike.** Its
  correctness evidence is the NIST vectors (in the engine), the differential
  probes, and fresh signatures. The Python reference is
  not constant-time and must never sign for value; a product signer needs a
  reviewed FIPS 205 implementation.

**MEDIUM**

- **R5. Block space.** A 2-of-3 spend takes 66% of one block's transient
  mass, so one fits per block, with a relay fee floor of about 0.33 KAS
  (derived). That is below Path A's 0.474 KAS and about 4.7 times LMS's
  0.0706 KAS. At 10 blocks per second this is a fee question, not a
  liveness one, but a spend competes for most of a block.
- **R6. The consensus dependence widens.** As with LMS (`spikes/wots/`
  R7), the vault depends on v2.1.0 script semantics (OpCat, OpSubstr, OpDiv,
  OpMod, OpMul, OpWithin, OpNum2Bin, non-minimal numbers, introspection) and
  pricing. It also depends on the 250,000-byte signature-script cap and the
  transient limit, both of which 3-of-3 nearly touches (R2). Path B stays
  the hedge. A stability request to Kaspa core would need to name the
  cap too.
- **R7. No branch sharing.** P2SH has no Merkelised branches, so a redeem
  that offered SLH-DSA beside an LMS or Path A branch would pay for both
  branches' bytes on every spend. A choice per vault, not a combination, is
  the practical design.
- **R8. Signing latency in K-of-N sessions.** Seconds per signature per
  signer in Python (measured locally). Not a security issue, but a session
  of K hardware signers could take minutes (not measured).

**LOW**

- **R9. Witness items are length-checked only from below.** A short item
  fails (S3, measured), but an item with extra trailing bytes passes, since
  the script reads fixed offsets. That cannot change a verdict or a
  transaction id (txids exclude signature scripts, source); it lets a relay
  pad a witness, making the transaction heavier. The LMS spike has the same
  property (its R12).
- **R10. Unallocated scheme byte.** The spike-local journal scheme byte
  0x13 is not allocated anywhere.
- **R11. The engine model is narrow.** It is exact for the opcodes these
  scripts use and was validated on these spends, vectors and probes.
- **R12. Inherited from Path A.** The spend must have exactly two outputs,
  and extra inputs are not bound. That is what makes S9 work, and it means
  anyone may add an input, which can only add fee.
- **R13. Empty context.** The vault signs under the pure interface with an
  empty context string. A context naming the vault scheme would separate
  these signatures from any other use of the same key at no on-chain cost;
  the journal digest already carries the scheme byte and policy hash.

## 9. How this changes the design decision

The question was: keep zk ML-DSA (Path A) or adopt in-script LMS, which is about 12
times cheaper but makes one-time leaf state (R1, CRITICAL) the core
security dependency. This spike adds a third answer that is stateless like
Path A and needs no prover and no zk trust, like LMS:

| 2-of-3 | zk Path A | in-script LMS h=10 | in-script SLH-DSA-128s |
|---|---:|---:|---:|
| Compute mass | 474,136 | 39,252 | 190,345 |
| Transient mass | 893,664 | 141,288 | 663,660 |
| Signer state | none | leaf counter, R1 CRITICAL | none |
| Prover | 22 min | none | none |
| Trust beyond script | RISC Zero, tag 0x21 | SHA-256 | SHA-256 |
| NIST category | 2 (3 available) | SP 800-208, n = 32 | 1, no higher |
| K | up to 8 | up to 3 | up to 2 recommended, 3 at the edge |

What follows from the measurements:

- **R1 no longer has to be accepted to leave the zk path.** For K <= 2,
  in-script SLH-DSA is cheaper than Path A on every mass dimension
  measured, needs no prover and keeps no state. Its cost against LMS is
  about 4.7 to 4.8 times the block space, in return for removing the one
  CRITICAL risk of the LMS design and its signer-state specification.
- **Relay and mining do not block it.** A testnet-10 node (v2.0.1)
  accepted the 166 KB 2-of-3 spend at the model's masses and it was mined
  within a minute (section 12).
  Acceptance by a v2.1.0 node is still open.
- **What it does not replace.** Path A keeps three things SLH-DSA in script
  cannot offer: K above 3, a category above 1, and the smaller fee per
  signer at K = 3. LMS keeps the lowest fee by far, for signers whose
  hardware already keeps a monotonic counter.
- **Suggested default (not decided here).** Treat
  in-script SLH-DSA-SHA2-128s, K <= 2, as the stateless primary candidate,
  conditional on R1 above (category 1 acceptable) and R3 (a hardware signer
  exists). Keep Path A for policies that need K >= 3 or category 2 and above.
  Keep LMS only if fee level outweighs the signer-state burden for a
  specific customer. Until that is decided, zk Path A stays the design of
  record.

## 10. Suggested next steps (not done here)

1. **Decide R1 and K:** is category 1 acceptable for the
   target vaults, and is K <= 2 enough?
2. **Find and test one FIPS 205 hardware signer** against the A1 probe,
   signing a vault digest M; measure its signing time.
3. **Repeat the testnet run on a v2.1.0 node** (section 12 ran on v2.0.1),
   and at 3-of-3, which is the size edge.
4. **If K = 3 matters,** apply the byte savings of section 5 and re-measure
   the headroom before any 3-of-3 vault is funded.

## 11. Reproduce

```bash
python3 -m unittest discover -s spikes/slhdsa -p 'test_*.py'
```

```bash
spikes/slhdsa/run.sh
```

```bash
python3 spikes/slhdsa/model.py 200
```

```bash
python3 spikes/slhdsa/estimate.py
```

The testnet-10 run (needs the project `.venv` for `websockets`, a synced
testnet-10 node on 127.0.0.1:18210, and the main checkout's funded `./pq`
wallet, which the script finds through git):

```bash
.venv/bin/python3 spikes/slhdsa/tn10_live.py --record spikes/slhdsa/results/tn10-live.json
```

`run.sh` with no argument archives `v2.1.0` from `$RUSTY_KASPA` (default
`$HOME/rusty-kaspa`) into a fresh temporary directory. Pass an existing clean
archive to reuse its build cache. Each run generates new throwaway keys and a
new fixture inside that tree, and writes nothing to this repository.

`kat/acvp-sha2-128s-sigver.json` was produced from NIST's
`usnistgov/ACVP-Server` repository, `gen-val/json-files/SLH-DSA-sigVer-FIPS205/`
at commit 112690e8 (`prompt.json` sha256 4e7beb12..., `expectedResults.json`
sha256 259f5e2a...):

```bash
python3 -I spikes/slhdsa/kat/extract_acvp_sigver.py prompt.json expectedResults.json > spikes/slhdsa/kat/acvp-sha2-128s-sigver.json
```

It keeps both SHA2-128s groups (pure and internal), every passing case and
the failing cases with messages up to 1,200 bytes. The 56-case check of
section 1 ran against the full downloaded files.

## 12. Live testnet-10 run (measured on TN10)

Made on 2026-10-30 by `tn10_live.py`, in one process, keys in memory only,
as a testnet-only run.

**Setup.**
- **Node:** rusty-kaspa v2.0.1 on 127.0.0.1:18210 (JSON wRPC), `isSynced:
  true`, `networkId: testnet-10`, UTXO index on, virtual DAA score
  610,346,463 at the start.
- **Release gap:** the mainnet release is v2.1.0, so this is testnet
  acceptance on v2.0.1. Read from the v2.0.1 source: on testnet-10 Toccata
  activated at DAA score 467,579,632, which sets the 250,000-byte
  signature-script cap and the 1,000,000 transient limit and lifts the
  100,000 pre-Toccata standard-mass cap. Numbers are 8 bytes, OpNum2Bin takes
  sizes up to 8, OpMul is checked i64, OpRot is a rotation, OpSHA256 is
  priced as in v2.1.0, and the wRPC server accepts messages up to 128 MB.
- **Policy:** SLH-DSA-SHA2-128s, 2-of-3, slots 0 and 2 signed. Path B lock
  time DAA 611,210,463 (start plus 864,000); its preimage was never stored.
- **Funding amount:** 1 TN10 KAS. Before funding, the spend's relay floor
  was priced at 0.3318 KAS, transient-bound (modelled). 1 KAS leaves two
  outputs of 0.335 and 0.3 KAS, whose storage mass (53,185) stays far below
  the fee mass (331,832), so storage never sets the fee.
- **Funding path:** the main checkout's `./pq send`, as in the LMS run. It
  loads and signs with the funding key itself; the script never reads it.

| Step | Result |
|---|---|
| Vault address | `kaspatest:ppevvyf09rtkfytewfumal2khyht7aq57r92zg4t8g5ujugukayvwzdfp6ns2` (redeem 149,718 B) |
| Funding, `./pq send <vault> 1 -y` | `0facfaab4ddbe156e8823d5e9b4f91462fd966db2f2e33e6e158fe832d67cd0e`, vault UTXO index 0, 100,000,000 sompi, block DAA score 610,346,642, fee 0.01 KAS |
| Spend as built | Unlock 165,664 B. Model script units 2,468,897, so a declared budget of 246 CBU. Size 165,916, compute 191,236, transient 663,664, storage 53,185 (modelled). Fee 36,502,000 sompi: the 33,183,200 relay floor (transient-bound) plus 10%. Outputs 33,498,000 and 30,000,000 sompi, both to the funding wallet |
| Wrong digit (budget 400) | Rejected: `Rejected transaction 6e89b5ed754ea708837b7f250a173724bbeca72cf78162eb0ebfce1f409c9679: failed to verify the signature script: script ran, but verification failed` |
| Output 0 one sompi lower (budget 400) | Rejected: `Rejected transaction b0daf37247064e41fc83d01ecc287d45201f70052049a79a728e4892c04f23ec: failed to verify the signature script: script ran, but verification failed` |
| Valid spend (budget 246) | Accepted: `6e89b5ed754ea708837b7f250a173724bbeca72cf78162eb0ebfce1f409c9679` |
| `getMempoolEntry` | fee 36,502,000; `verboseData.computeMass` 191,236; transaction `mass` 53,185 (the storage mass) |
| `getUtxosByAddresses`, funding wallet | `6e89b5ed…:0` 33,498,000 and `6e89b5ed…:1` 30,000,000 sompi, block DAA score 610,347,226; the funding transaction's change `0facfaab…:1` at 610,346,642 |
| `getUtxosByAddresses`, vault | 0 UTXOs after the spend |
| `getMempoolEntry`, a minute later | not found: the spend had left the mempool for a block |

What the run shows:

- **A 166 KB vault spend is accepted and mined.** A 165,916-byte transaction with
  a 165,664-byte signature script and 663,664 transient mass went from
  submit to the UTXO set. No size, standardness or transport limit stood in
  the way on v2.0.1. It is the largest spend any of this project's testnet
  runs has carried: 4.8 times the LMS run's 34,357 bytes.
- **The masses agree.** The node's compute mass (191,236) and storage mass
  (53,185) equal the spike's figures to the gram. The node does not report
  transient mass; by the consensus formula it is 4 x size, 663,664.
- **Against the c4e6c61 engine figures (section 4).** Unlock 165,664 B
  against 165,662: the Path B lock time, a larger DAA number, is 2 bytes
  longer. Transient 663,664 against 663,660. Compute 191,236 against 190,345:
  this run's digits needed 9 more budget units (2,468,897 units against
  2,373,531), and the outputs are both 34-byte P2PK here where the fixture
  had one 35-byte P2SH, 1 byte and 10 grams less. Fee 0.36502 KAS against the
  0.3318 KAS floor of section 4 (derived).
- **The declared budget held.** The node accepted the spend at 246 CBU, so
  its v2.0.1 engine stayed within the 2,469,999 script units that budget
  allows. The exact units the node used are not exposed over RPC.
- **A failed witness does not burn the txid.** As in the LMS run, the
  wrong-digit spend and the valid spend share the transaction id
  `6e89b5ed…`, because transaction ids exclude signature scripts.
- **No state was kept.** Nothing about either signature was recorded before
  or after signing; the keys were dropped at exit.
- **Timing.** The spend's outputs entered the UTXO set 584 DAA scores after
  the funding block, about a minute at 10 blocks per second, most of it
  signing. The two signatures took 53.7 s while other processes held the
  machine at a load average near 90 (measured locally), against 1.75 s each
  on an idle machine (section 1).

Testnet evidence is perishable: testnet-10 can be reset. These ids and DAA
scores are the record of this run.
