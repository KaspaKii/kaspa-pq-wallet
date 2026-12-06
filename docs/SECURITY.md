# SECURITY.md: PQ Vault Threat Model and Verification Status

Version: v1.0-rc1 (2 August 2026), updated through 3 November 2026
Owner: KiiLabs
Scope: the self-custody post-quantum Kaspa vault (kaspa-pq-wallet): wallet core (pqvault.py), the K-of-N spend guest (guest-wallet), and the two-path redeem scripts.

This document is the opening brief for a security review. It states what the system claims, what it assumes, and for each security property whether it is proven-by-test, proven-by-source, or still owed.

## 1. Assets

- A1: funds held in a vault UTXO (institutional treasury scale assumed).
- A2: the N-key ML-DSA-44 policy (its private keys, held offline by separate officers).
- A3: the Path B recovery preimage. On a bound vault (every vault created from 30 October 2026, WC-RT-65) it authorizes one thing after the timelock: moving the vault UTXO to the recovery destination pinned in the redeem script, less a fee capped in the same script. It is not a bearer instrument there. On a legacy unbound vault it is a bearer instrument after the timelock, and broadcasting it hands it to every node that relays the transaction (section 6).

## 2. Adversaries

- ADV-classical: a well-resourced classical attacker (today).
- ADV-quantum: a future adversary with a cryptographically relevant quantum computer (CRQC) running Shor and Grover.
- ADV-prover: a compromised proving machine (local or an outsourced GPU service).
- ADV-insider: a minority subset of the N policy officers (fewer than K).
- ADV-chain: an attacker who can reorder/censor at the mempool/relay layer but not break consensus.

## 3. Trust base (explicit, non-negotiable)

The vault inherits the security of, and is only as sound as:

- T1: RISC Zero STARK soundness (proof cannot be forged) at the pinned version. Receipts are quantum-resistant (hash-based, tag 0x21), deliberately not Groth16.
- T2: the rusty-kaspa in-consensus tag-0x21 verifier (KIP-16), at the exact release running on the network.
- T3: ML-DSA-44 (FIPS 204), NIST security category 2.
- T4: SHA-256 (journal, pk hashing, Path B) and BLAKE2b-256 (P2SH) preimage/collision resistance.
- T5: the RustCrypto ml-dsa crate's constant-time correctness.

A break in any of T1-T5 is out of scope for the vault design and is the reason the trust base is enumerated: a reviewer should weight these, and Path B (Section 6) is the explicit hedge against T1/T2 drift.

## 4. Trust boundaries and data flow

1. By design, offline signers hold A2 (the testnet tooling keeps test keys on the proving machine, except for a v2 unvault signed offline, `docs/V2-OFFLINE-SIGNER.md`) and produce ML-DSA signatures over the 161-byte binding preimage. Only (index, pk, signature) leave a signer, all public-equivalent.
2. The proving coordinator (ADV-prover surface) assembles the witness and produces a succinct receipt. It never holds A2's private keys and cannot forge (T1).
3. The chain verifier (T2) checks the receipt and, via the redeem script, that the receipt's journal binds exactly this spend.
4. The wallet core (pqvault.py) assembles scripts; it is off-chain and not consensus-critical, but a bug here can brick a spend (availability) or, if it mis-binds, weaken the guarantee.

## 5. Core security property and how it is enforced

**Property P (what-you-authorize-is-what-executes):** a receipt authorizes exactly one spend context: (scheme, policy, outpoint, both outputs, input amount), and nothing else.

Enforcement chain:

- The guest verifies K distinct ML-DSA signatures over the 161-byte preimage and commits that preimage as the journal.
- The on-chain redeem script (Path A) RECONSTRUCTS the preimage from KIP-10 introspection opcodes (OpOutpointTxId, OpTxInputAmount, OpTxOutputSpk/Amount, plus baked-in constants), hashes it, and feeds the digest to OpZkPrecompile.
- OpZkPrecompile (via compute_assert_claim) binds image_id + journal digest to the proof. If the tx's outpoint or outputs differ from what the signers authorized, the reconstructed digest differs and the proof fails.
- The spender supplies only the four prover fields (claim, control_index, control_digests, seal); none of them can alter the binding.

## 6. Path B: recovery as a T1/T2 hedge

Path B is a timelocked (absolute DAA) SHA-256 hash-preimage spend. It contains NO zk machinery, so a verifier regression (T2 drift) or a proving-stack failure degrades Path A to a delay bounded by the recovery horizon, not a loss, provided the recovery secret is intact (asserted): funds remain recoverable via Path B after the horizon. The recovery preimage is per-roll (fresh each vault roll) and, for institutions, Shamir-split. This is the single most important design decision for institutional risk acceptance.

**The mempool race (WC-RT-65, found 30 October 2026).** Until then Path B checked the lock time and the preimage and nothing about the spending transaction. A recovery puts the preimage in the mempool, and from that moment any node that relays it, and any miner, can spend the same outpoint to itself. The hedge worked only against an adversary who was not watching. A preimage leaked before the horizon (a Shamir quorum compromised, a backup copied) was a claim on the whole vault at the horizon.

**The binding.** Every vault created from 30 October has a bound Path B: after the preimage check the script requires exactly one input, exactly one output, that output paying the recovery destination pinned in the redeem script, and at most `recovery_max_fee` (default 1 KAS, about 550x the minimum relay fee for the transaction under v2.1.0, modelled; the headroom is large because the cap is fixed for the UTXO's life and the default minimum relay fee has risen 100x between releases, recorded as measured in `docs/PATH-B-OUTPUT-BINDING.md`) left as fee. A broadcast preimage can therefore only move the vault where its owner already said, and a leaked one can only force that move early. What remains: anyone who sees the preimage can raise the fee up to the cap, so the cap is the cost of a recovery; one recovery transaction per vault UTXO; the destination must stay controllable, so it should be a K-of-N P2SH script that does not depend on zk. A bare public key is refused at creation unless explicitly allowed, because the redeem publishes it at the vault's first spend by either path, and so is any non-standard destination, which would never relay. Tokens held by a bound vault leave through Path A only (`docs/MULTI-ASSET.md`). The binding uses KIP-10 introspection and arithmetic only, no covenant or zk opcode, so the hedge does not inherit the newer consensus surface it hedges. The v2 RECOVER branch has the same exposure and the same fix. The v2 staging VETO branch had a related gap, closed with a guest change and rehearsed on TN10 (WC-RT-66, section 8b). Design and red-team record: `docs/PATH-B-OUTPUT-BINDING.md`.

**Funded vaults stay legacy.** The binding is part of the redeem script and so of the address. A vault funded before 30 October keeps its unbound Path B, byte for byte, so it stays spendable; `pq drill` and `vault_params show` mark it UNBOUND, and the remedy is to roll it through Path A into a bound vault before its horizon.

**Horizon margin.** The horizon is an absolute DAA score, which advances with blocks per second. A network change from 10 BPS to a higher rate brings every horizon forward in wall-clock time by the same factor. On a bound vault that lets the preimage holders force the move to the pinned destination early, which is a governance question rather than a theft. Size horizons against the highest rate plausible before the next roll. The v2 COMPLETE delay is a relative DAA count, so the same change shortens every tier's veto window, and tier delays need the same margin. A millisecond timestamp lock time (500,000,000,000 and above) does not depend on BPS; the script accepts one (engine test pb5), but node-side finality against past median time has not been rehearsed.

## 7. Verification status matrix

In this table PROVEN means demonstrated by the test, run or transaction named,
for the cases it covers. It is not a formal proof. TESTED means exercised by unit tests or in RISC Zero dev
mode, which is not a real proof.

| # | Property | Status | Evidence |
|---|---|---|---|
| P-bind | Journal binds the exact spend, byte-for-byte | PROVEN (engine test) | conformance t2 + real receipt e2e: in-script reconstruction == off-chain digest on the real engine |
| P-real | A real succinct receipt verifies through the real tag-0x21 precompile | PROVEN (engine test) | conformance t1 (in-tree) + real wallet receipt e2e |
| P-tamper | Any output/outpoint tamper fails the spend | PROVEN (engine test) | conformance t2-negative (one-sompi redirect fails) |
| P-quorum | K distinct sigs required; no double-count; no key-inflation | TESTED (guest logic + dev-mode + tests) | strictly-increasing indices, pk-vs-policy check, sorted-unique keys; host↔guest journal equality asserted |
| P-pathB | Recovery works, and only with right preimage, after horizon, non-finalized input | PROVEN (engine test) | conformance t3 (+3 negatives) |
| P-pathA-structure | Path A executes cleanly into the precompile (push-only, element sizes, clean stack) | PROVEN (engine test) | conformance t4 |
| P-endian | spk serialization matches the engine (SpkEncoding, big-endian version) | PROVEN (engine test) + FIXED | WC-RT-21 |
| P-cltv | Kaspa CLTV pops its operand (no stray drop) | PROVEN (engine test) + FIXED | WC-RT-22 (Path B was unspendable before) |
| P-cleanstack | OpZkPrecompile pushes true; no trailing truthy | PROVEN (engine test) + FIXED | WC-RT-23 |
| P-budget | Compute budget correctly sized for a zk spend | MEASURED = 2,500 CBU | conformance t6: get_zk_script_units_upper_bound = 25,000,000 script units = 250,000 grams on the real Path A script |
| P-e2e | Real 2-of-3 receipt spends through Path A against the real engine | PROVEN (engine test) | conformance t5 (this closes P-bind + P-real + P-quorum on a genuine receipt, locally) |
| P-relay | Near-ceiling txs relay on TN10 | PROVEN (on-chain) | 474,094 of 500,000 compute grams and 893,656 of 1,000,000 transient relayed and confirmed normally |
| P-onchain | A real vault spend confirms on TN10 end to end | PROVEN (on-chain) | v1 spend `af7bd62c…9dfeb787` at DAA 535,739,164; no signature in the transaction |
| P-staging-bound | v2: VETO pays cold with a capped fee on one input; COMPLETE takes one input; a row's veto secrets veto only that staging; the unvault publishes the staging script; v1 Path A takes one input | PROVEN (engine test); VETO and COMPLETE on-chain on TN10, 30 to 31 October (veto 681aef23..., completion 179fd13a...) | staging_bound_conformance sc1, sc2, sv1, sv2, su1, su2, pa; pathb_bound_receipts pr3 (the real receipt merges into the legacy shape and not the new one) |
| P-v3-policy | The v2 guest builds the staging script only from the policy's veto table, cold and caps, and refuses an over-cap unvault or completion fee | TESTED (guest execution, dev mode); real-receipt UNVAULTs on TN10 (4133a13e..., 5bc85fb2...) | prover `test_v2_guest`, run against staging scripts computed by `wallet/v2/scripts.py` |
| P-pathB-bound | A revealed recovery preimage pays only the pinned destination, on one input and one output, with the fee capped; v1 Path B and v2 RECOVER | PROVEN (engine test); v1 Path B on-chain on TN10 30 October (22badaf9...); v2 RECOVER engine only | pathb_bound_conformance pb1 to pb3, pv1, pv2 on v2.1.0; pb4 and pv3 measure the legacy shapes still spending and being redirectable; pathb_bound_receipts pr1 and pr2 spend the real receipts through bound redeems (WC-RT-65) |
| P-pathB-live | Legacy unbound Path B recovery works on a live network, and not before its horizon | PROVEN (on-chain) | the identical transaction rejected twice as not-finalized, accepted at DAA 535,760,313 (`04a920b2…d031edc4`) |
| P-v2-cycle | The two-phase corporate vault completes on-chain: unvault, delay, complete to the committed destinations (August script shapes) | PROVEN (on-chain) | UNVAULT `98c1ac29…d1f9aadd`, COMPLETE `cea78416…d26d0a59`; a completion 39 blocks early was rejected |
| P-v2-tier | The guest picks the tier from the amount itself, so a coordinator cannot buy a cheaper quorum | PROVEN (guest logic + on-chain run) | guest computes total_in and required K; dev-mode negative (2-of-5 rejected for a top-tier amount) |
| P-control-id | A change to the consensus ALLOWED_CONTROL_ROOT does not strand funded vaults | MITIGATED + engine-verified | control_id moved to the witness (WC-RT-26); W1 verifies, W2 rejects an invented control_id |
| P-mass | The wallet refuses to build a transaction that cannot be relayed or mined | PROVEN (conformance) | compute, transient and KIP-9 storage mass all pinned byte-exact against consensus; `gate_spend` refuses on any breach |

## 8. Residual risks accepted (see the WALLET-CORE register)

- ADV-prover can leak A2 public keys and one signed preimage: no funds loss, no forgery; a privacy loss and a long-horizon ADV-quantum-at-rest consideration. Outsourced proving is therefore a liveness/latency product only (SC-2).
- ADV-quantum-at-rest: once a spend reveals the policy pks (in the witness to the prover, not on-chain), those pks are exposed to a future CRQC only for the window before the funds move. On-chain, only commitments appear.
- T3 category-2 margin: ML-DSA-65 (category 3) is a drop-in policy option for large treasuries at zero on-chain cost; benching owed.

## 8b. Design-level findings and their status

The first two came out of the 5 August guest review. The first is closed; the second
is a standing operating rule.

**The tier's staging delay: closed (WC-RT-59).** The guest rebuilds the staging
script from the tier's delay and refuses unless the output is its P2SH.

**Tiering is per-transaction, over the inputs the caller supplies.** The v2 vault
script takes exactly one input (WC-RT-58), but each vault UTXO is
independently spendable at whatever tier its own amount selects. A vault
holding many separate UTXOs can therefore be drained tier-by-tier: forty
10,000 KAS UTXOs at a 2-signature tier move 400,000 KAS that the ladder says
needs five signatures. A vault holding one UTXO is unaffected. The operational
rule that follows is that a v2 vault should be kept consolidated, and a
deposit-taking vault is fragmented by construction, so it needs a sweep step
before the ladder means what it says. This is now in docs/OPERATIONS.md.

**The v2 veto did not protect against the party it exists to stop (WC-RT-66, 67, 71, 72, 73; found 30 October 2026; fixed, merged 3 November and rehearsed on TN10).** Five gaps, each enough on its own:

- the staging VETO bound the cold script but not the amount, so a broadcast veto could be stripped to dust by RBF;
- COMPLETE could merge two identical stagings;
- one veto's preimages vetoed every later staging;
- the guest took the veto set and the cold script as declared inputs, so K signing keys could choose their own;
- the unvault published only the staging script's hash, so a vetoer not shown the proposal could not build a veto at all.

The unvault fee and the completion fee were also uncapped, so K keys could pay the vault to miners with no delay at all. Policy version 3 commits the veto quorum, a per-staging veto table, cold and two fee caps, and the rebuilt v2 guest enforces them. The bound staging script caps the veto fee and takes one input, and the unvault publishes the staging script. Design and red-team record: `docs/STAGING-BINDING.md`. The watchtower detects an attacker's unvault since 3 November (WC-RT-74). Every v2 address changed, and v2 stays not for value.

## 9. What a reviewer should attack first

1. The guest quorum logic (guest-wallet/src/main.rs): index monotonicity, pk-vs-policy binding, the preimage construction vs pqvault.py. This is the highest-value target.
2. The journal reconstruction fragment in pqvault.py vs the guest vs the engine (three independent implementations that must agree; the e2e test is the cross-check).
3. Path B timelock/preimage edge cases against the exact mainnet engine release.
4. The trust base assumptions T1-T5, especially the pinned RISC Zero and rusty-kaspa versions vs whatever runs on mainnet at deployment.

## 10. Non-negotiables for production

The full list of open items is in the README, under Status and limits. The
ones below cannot be closed by engineering alone.

**Done.** TN10 end-to-end, for v1 and for the v2 two-phase vault, with Path B
rehearsed on a live network (see `docs/ANCHOR-TN10-RESULT.md`).

**Still open:**

1. **Verifier stability: a monitored risk, with no answer from Kaspa core.** WC-RT-26 reduced this from "a control-root change strands every funded vault" to "a control-root change costs a re-proof", which makes it survivable rather than fatal, but the answer is still needed to size recovery horizons honestly.
2. **A real offline key ceremony.** Every key this project has used is a throwaway generated on a networked machine, and is labelled as such. Nothing here has ever guarded anything of value.

**Standing constraints.** Quantum-resistant, never quantum-proof. Keys never
co-located. Per-roll recovery secrets, backed up before funding, because the
descriptor holds the only copy of the Path B preimage. The prover is never a
custodian.

**A number to keep saying out loud.** One post-quantum spend consumes about
95% of a block's compute limit, so the ceiling is roughly one per block
network-wide. That is a property of the design's cost, not of this
implementation, and anyone evaluating this for production should hear it early
rather than discover it later.
