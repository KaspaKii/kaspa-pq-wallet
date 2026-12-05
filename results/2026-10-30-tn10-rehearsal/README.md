# TN10 rehearsal of the bound vaults, 30 to 31 October 2026

Owner: KiiLabs. Node: rusty-kaspa v2.0.1, testnet-10, wRPC JSON. Engine runs: clean `git archive v2.1.0` (01b532e8).
Wallet worktree at 0efdfd1, prover worktree at de6dc53. Testnet only.

Evidence marks: MEASURED (the node answered, or the node reported the figure), MODELLED (the wallet's mass model), ASSERTED (reasoned).
Public data only: txids, masses, fees, sizes and the node's own error text. No key, seed, secret or preimage is in this folder.

## Result in one table

Every transaction below was checked against the node's UTXO set (`getUtxosByAddresses`) as well as the submit response.
An accepted transaction's spent outpoint left its address and its new outpoint appeared. A rejected transaction's outpoint stayed unspent.

| Step | Case | Expected | Result | Txid or node text |
|---|---|---|---|---|
| 2 | v1 bound Path B: third-party redirect, 0.01 KAS fee | rejected | REJECTED | `failed to verify the signature script: script ran, but verification failed` |
| 2 | v1 bound Path B: pinned destination, fee = cap + 1 sompi | rejected | REJECTED | same text |
| 2 | v1 bound Path B: pinned destination, fee = cap (1 KAS) | accepted | ACCEPTED | `22badaf91ae483c2ae8aa0056deadec2cb2faa4b27ccea4966ba27d7ff866dde` |
| 3 | v1 Path A, real 2-of-3 receipt, one input | accepted | ACCEPTED | `b506906e5fe45564cf5716185f906d5cae5a97772e187766eff4db8dab6625cd` |
| 3 | v1 Path A merged two inputs, attempt 1 | rejected | REJECTED, wrong reason | `transaction compute mass of 947482 is larger than max allowed size of 500000` (see section 3) |
| 3 | v1 Path A attribution pair, one input / two inputs, no proof | rejected | REJECTED, different errors | `opcode requires at least 1 but stack has only 0` / `script ran, but verification failed` |
| 3 | v1 Path A merged two inputs, real receipt, retest | rejected | REJECTED | `script ran, but verification failed`; control, the same receipt on one input, ACCEPTED `8208873e96ec7314727c49bb6ca4f3c9cba171fe6c1e28ae07141dd49d523884` |
| 4 | v2 UNVAULT 1, real proof | accepted | ACCEPTED | `4133a13ea71a3935cab796f9b057e989bc967ac09d31f6736820f43b9d8ec5a7` |
| 4 | v2 stripped veto on staging 1, cold gets 0.0199 KAS | rejected | REJECTED | `script ran, but verification failed` |
| 4 | v2 bound veto on staging 1 | accepted | ACCEPTED | `681aef236f363e7efa95d6158bb970514f937d7fb637b49ae9d84e228f3d92f4` |
| 4 | v2 UNVAULT 2, real proof (second veto-table row) | accepted | ACCEPTED | `5bc85fb259579ae333a7cb9523c9d7d8c634f300d63b96cf3cdaed20d290843b` |
| 4 | extra: veto fee = staging cap + 1 sompi, staging 2 | rejected | REJECTED | same text |
| 4 | extra: veto paying cold 0.1 KAS (standard mass), staging 2 | rejected | REJECTED | same text |
| 4 | extra: veto of staging 2 with row 0's published secrets | rejected | REJECTED | same text |
| 4 | v2 two-input COMPLETE (second input a 0.5 KAS UTXO at the staging address) | rejected | REJECTED | same text |
| 4 | v2 COMPLETE, one input, with that extra UTXO still at the address | accepted | ACCEPTED | `179fd13a42beab8c68f82d0b3555f1d9823c86a16d8f4cfc357eca3b4a5d5afb` |
| 1 | Real v2 receipt through the bound redeem on engine v2.1.0 | pass | PASS | `v2_anchor_conformance` 6 of 6 (section 1) |

One caveat applies to every rejection: the node's text for a failed `OpVerify` or `OpEqualVerify` is the same whichever check failed.
Each rejection is attributed to its check by a control that differs only in the thing under test.
Path B: the honest recovery at the cap uses the same preimage, lock time and structure. Veto: the bound veto uses the same secrets.
COMPLETE: the single-input completion of the same staging. Merged Path A: the attribution pair and the retest.

## 1. The real v2 receipt (step 1)

Deviation from the test plan, stated first. The plan said to prove with the exerciser `test_v2_guest` on throwaway in-memory keys.
The exerciser proves each vector and checks the receipt against the image id, but it writes no export, and the anchor fixture generator needs a vault descriptor, a proposal and a proof export (`claim`, `seal`, `control_*`, `v2_context.json`).
So the real receipt here comes from `prove_vault_v2_tn10` on the actual UNVAULT of a TN10 vault, which is the established anchor route.
Its policy keys are the prover's persisted TN10 keys in the worktree's gitignored store, not in-memory ones.
The exerciser was not run in non-dev mode. Its dev-mode run (16 of 16) is in `results/2026-10-30-staging-binding/`.

- Guest: v2 image id `6807296071f45127f4f47bf856d81918082ad8f9aca23c939674815197894ca3`, embedded by this worktree's cold build; v1 id `842c9e10...d89b` also unchanged (both printed by the prover in policy mode).
- Receipts: succinct, seal 222,668 B. Signature script of the UNVAULT 223,709 B, transaction 223,910 B (MODELLED size, matches the node's committed figures below).
- Proving time, 2-of-5 tier 0, same circuit three times (MEASURED, M1 Max):

| Proof | Composite | Succinct compression | Wall clock | Machine load |
|---|---|---|---|---|
| v2 staging 1 | 2,287.6 s | 170.1 s | 2,457.9 s | other jobs on the machine, load average about 130 to 145 |
| v2 staging 2 | 971.5 s | 173.5 s | 1,145.2 s | lighter |
| v1 2-of-3 (Path A) | 976.1 s | 170.9 s | 1,147.2 s | lighter |

  The 25 October figure was 1,046 s plus 206 s. The 2.3x spread on the first proof is machine contention, not the guest.
- Engine, clean v2.1.0 archive, `wallet/conformance/run.sh`: 68 of 68 (`logs/engine-baseline-v2.1.0.log`).
- Engine, new real receipt: the generated fixture is `fixture_v2_anchor_policy3.rs` (vault script 354 B, unlock 223,709 B). `v2_anchor_conformance` passes 6 of 6 on v2.1.0: b1 the real UNVAULT verifies through the bound policy-3 vault script, b2 to b6 (wrong staging script, altered staging amount, before valid_from, extra output, invented control id) are refused (`logs/engine-new-anchor-v2.1.0.log`).
- That log also shows `pathb_bound_receipts_conformance` pr2 failing. That is the generator, not the engine. See section 5, item 2.
- The control id in the pinned descriptors was taken from `docs/ANCHOR-TN10-RESULT.md`, because `pq vault new` reads it from a proof export and a fresh worktree has none. Both real proofs then matched it (the UNVAULT builder refuses a mismatch).

## 2. v1 bound Path B (step 2)

Vault: `kaspatest:ppavjjm7yfa5gzry4s79skazt04d8ejnkqz02wrvm89ynffu0ue9z8vx0h3el`, 3 KAS, funded by `490bf1b7cf30a9567588f32a590e2048120d3f868f43f5b1a36d83b901e44842`.
Horizon DAA 610,491,599; the three submissions were at DAA 610,491,606. Pinned destination: the throwaway funding wallet (a bare key, accepted for the rehearsal). Fee cap 1 KAS (100,000,000 sompi).
Record: `step2-pathb.json`.

- Redirect: a P2SH of a hash nobody holds, 0.01 KAS fee. Rejected, outpoint unspent.
- Cap + 1: fee 100,000,001 sompi to the pinned destination. Rejected, outpoint unspent.
- Honest at the cap: output 2 KAS, fee 100,000,000. Accepted and confirmed in 1.5 s. MODELLED mass 1,818 compute, 1,832 transient, 1,667 storage, minimum relay fee 181,800 sompi, so the 1 KAS fee is about 550x the floor. The node's mass figure was not captured for this one (the capture was added afterwards).
- The recovery tool and the unlock are the wallet's own; only the two refused shapes were built by hand, from the same pieces.

## 3. v1 Path A at the new address (step 3)

Vault: `kaspatest:pqmrc74m3chm3lhua3myy7cx4tafqetc93n2sczj53dwnmnc9nt4ks4x42u2e` (redeem 222 B, single-input Path A, bound Path B).

- Honest spend: input 5 KAS, 2 KAS to the funding wallet, 2 KAS change, fee 1 KAS. Accepted, confirmed in the UTXO set, the vault's other UTXO untouched. MEASURED by the node: compute mass 474,200 (equals the model), committed mass 8,000. MODELLED: transient 893,920, size 223,480 B, minimum relay fee 47,420,000 sompi, so the fee is about 2.1x the floor. Record `step3-pathA-attempt1.json`, case 2.
- Merged spend, attempt 1: the plan expected input 0's single-input check to reject it. The node rejected it earlier and for a different reason: `transaction compute mass of 947482 is larger than max allowed size of 500000`. The second input carried a full 223 KB Path A unlock with a zk compute budget, so compute mass doubled (the wallet's own gate predicted 947,482 and also over-limit transient mass). No script ran, so this says nothing about the single-input check. The plan's premise, that input 1 needs no proof of its own, holds for the script but not for mass: input 1's witness must be small.
- Attribution pair (`step3-merged-junk.json`, no proof): a witness of only the selector and the redeem script, compute budget 10 per input, so mass is not an issue. One input fails later, `opcode requires at least 1 but stack has only 0`: the count check passed and the script then ran out of data. Two inputs fail with `script ran, but verification failed`: the first operation, `OpTxInputCount 1 OpNumEqualVerify`, failed. A second input moves the failure to the count check.
- Retest with a real receipt: A second proof for a new 5 KAS vault UTXO (composite 1,317.3 s, succinct 202.3 s). The merged transaction has the real receipt on input 0, the outputs the receipt authorizes, and the 2 KAS vault UTXO as input 1 with the small witness; its value goes to fee (3 KAS in all). The node rejected it with `script ran, but verification failed`, a script error, so its mass was inside the limits and both scripts ran. The control is the same receipt and the same outputs on one input: accepted, txid above, MEASURED compute mass 474,200, committed mass 8,000, the 2 KAS UTXO untouched. The only difference between the rejected and the accepted transaction is the second input. (The record `step3-merged-real.json` shows a local model refusal at 726,479 compute for the merged shape. That is the script's model call applying the budget to both inputs; the node's behaviour, a script error and not a mass error, is the measurement. Record `step3-merged-real.json`.)

## 4. v2 at the new address (step 4)

Vault: `kaspatest:pzsc5u2zfhvme5c3ym4g2s4jjj07sws6daheda2kj27yrsp3ld5xzwmkkylgl` (policy version 3, vault script 354 B, tier 0 is 2 signatures with a 600 DAA delay, unvault fee cap 10 KAS, veto and completion cap 1 KAS, cold = the funding wallet). Funded with two UTXOs: 5.5 KAS `edd1fb2c...` and 5 KAS `a7dd3155...`.

- Staging 1 (veto row 0, 4.5 KAS staged, destination 4.4 KAS). UNVAULT accepted. MEASURED: compute mass 474,280 (model equal), committed mass 404. Fee 1 KAS against a modelled floor of 0.474 KAS.
  - Stripped veto: valid veto secrets, one output to cold of 1,991,148 sompi (0.0199 KAS, the smallest amount the local mass gate allows), the remaining 4.48 KAS as fee. Rejected. MODELLED storage mass 500,000. It would not have been standard mass, so the extra cases below were added on staging 2.
  - Bound veto: 4.49 KAS to cold, fee 0.01 KAS. Accepted. MEASURED: compute mass 1,909, committed mass 5. The veto secrets of row 0 are public after this.
- Staging 2 (veto row 1, 4 KAS staged, destination 3.9 KAS). UNVAULT accepted, MEASURED compute mass 474,280, committed mass 500. It was submitted about 10.8 hours after the proposal's `valid_until`, and the node and script accepted it. That is the documented design (`docs/V2-ARCHITECTURE.md`: `valid_until` is bound into the journal and cannot be enforced in script).
  - Extra, fee = staging cap + 1 sompi: rejected. Extra, 0.1 KAS to cold (MODELLED storage mass 97,500, inside the standard limit): rejected. Extra, row 0's published secrets on staging 2 (WC-RT-67): rejected.
  - Two-input COMPLETE: inputs the 4 KAS staging UTXO and a 0.5 KAS UTXO sent to the same staging address (`fdf6756d39c3b1ae456a3c576900b080fa955952b263adfd1fdb82c197a832d1`), outputs the committed destination, lock time past both delays, MODELLED mass 5,170 compute, 3,240 transient, 0 storage (inside every limit, so the rejection is the script). Rejected, both outpoints unspent.
  - Honest COMPLETE: one input, 3.9 KAS to the destination, fee 0.1 KAS. Accepted after the 600 DAA delay (born 610,999,673, lock time 611,000,273). MEASURED: compute mass 1,838, committed mass 64. The 0.5 KAS UTXO was still at the staging address afterwards.

## 5. What did not behave as expected

1. The merged Path A attempt 1 was rejected for mass, not for the check (section 3). Resolved by the attribution pair and the retest, not by changing any node setting.
2. `wallet/v2/gen_v2_anchor_fixture.py` cannot produce a fixture for a policy-3 vault: it calls `unlock_vault_unvault_for` without the staging redeem and the vault script refuses (`this vault script needs the staging redeem in the witness`). `scripts/gen_v2_anchor_fixture_p3.py` is the same file with that one argument added (the expression `wallet/v2/tn10.py` uses). The fixture it makes carries a 223,709 B unlock, equal to the broadcast signature script. `wallet/conformance/run.sh` also cannot take a descriptor or proposal for it, so the new anchor was run by hand: copy the fixture into the engine tests directory, then run the test.
3. `wallet/gen_pathb_fixture.py` assumes the old v2 vault script and fails on a policy-3 anchor (`v2 redeem does not split at 123 as this shape should`). It left the previous receipts fixture in place, so `pathb_bound_receipts_conformance` pr2 then failed with `ZkIntegrity("Verification failed")` against the new anchor. That is a stale-fixture artifact. A policy-3 vault script already contains the bound RECOVER branch, so pr2's job needs a different construction (an engine test that runs RECOVER on the real bound redeem).
4. `pq vault new` needs a proof export to read the control id, so a fresh worktree cannot pin a vault before its first proof. A documented constant was used (section 1).
5. `python -m wallet.tn10.fund` at its default fee (0.01 KAS) is refused by the local gate for a 0.5 KAS output (storage mass prices it at 20,025 g). A 0.03 KAS fee was used.
6. After a long machine sleep the node reported `isSynced: false` for about 15 minutes and the next UNVAULT's UTXO confirmation took 68 to 69 s instead of 1.5 s. Nothing was changed on the node.
7. The in-run mass capture hit the 8 MB wRPC frame limit on one 223 KB transaction; the s2 UNVAULT figure was read afterwards with a larger limit (`node_reported_late`).
8. Every rejected script check gives the same node text, so the node does not say which check failed. All the attributions above rest on controls, as the caveat under the table says.

## 6. Files

- Records, one JSON per step: `step2-pathb.json`, `step3-pathA-attempt1.json`, `step3-merged-junk.json`, `step3-merged-real.json`, `step3-prove-honest.json`, `step3-prove-retest.json`, `step4-s1-*.json`, `step4-s2-*.json`.
- `fixture_v2_anchor_policy3.rs`: the new real v2 anchor fixture (public chain data).
- `logs/`: prover build, the filtered proof logs, the two engine runs.
- `scripts/`: the helpers and one script per step, so every case can be rebuilt. They read the pinned descriptors in the gitignored store and print or record no secret.
- Funding transactions: main wallet to rehearsal wallet `bcb450fef068c5cf44fdb92a82ab122a0acfd2754ee2a7aeb5b19d722d485c01`; v1 Path A vault `a29991d1...`, `2b80db77...`, `3472d071...`; v2 vault `edd1fb2c8371800f7b421c4a0168ded7f4d8de63f098c101112b208a1e9e0e5d`, `a7dd31559779475631a59eeed922c9e367bed97274baac383f8010b27f4f667b`.
