# Path B output binding (WC-RT-65)

Date: 30 October 2026. Owner: KiiLabs. Engine: rusty-kaspa v2.1.0 (01b532e8), the mainnet release.
Status: v1 Path B and v2 RECOVER bound for every new vault. v2 staging VETO and COMPLETE (WC-RT-66) were closed with a later v2 guest change (docs/STAGING-BINDING.md). Testnet only.
Process: draft, separate adversarial red team run by the project (16 findings: 1 CRITICAL, 5 HIGH, 6 MEDIUM, 4 LOW), resolution, this final. The red-team record is section 8.

Evidence marks: MEASURED (engine test, unit test or source read), MODELLED (computed from the wallet's mass model), ASSERTED (reasoned, not demonstrated).

## 1. The problem

The v1 recovery branch was:

    <lock> OpCheckLockTimeVerify
    OpSize 32 OpEqualVerify OpSHA256 <recovery_hash> OpEqualVerify
    OP_1

Nothing about the spending transaction was checked. Once the lock time passed, the 32-byte preimage authorized any transaction. A recovery broadcast puts the preimage in the mempool, and from then on any node that relays it can build a conflicting spend of the same outpoint paying itself. Since the v2.1.0 relay path accepts replacements at a higher feerate (`RbfPolicy::Allowed` for P2P relay), that conflicting spend wins across the network, and any miner can simply mine its own. A preimage leaked before the horizon was a claim on the whole vault at the horizon. The v2 RECOVER branch had the same shape with M preimages.

MEASURED: engine tests pb4 and pv3 spend the legacy v1 Path B and the legacy v2 RECOVER to an attacker's script with 1,000 sompi out of 12,345 KAS, the rest left as fee.

## 2. The design

### 2.1 Script

New vault parameters: `recovery_spk` (the destination, version-prefixed exactly as `OpTxOutputSpk` pushes it, the convention `StagingParams.cold_spk` already uses after WC-RT-34) and `recovery_max_fee` (sompi). When they are set, the recovery branch appends, after the preimage check (v1) or the M-of-N check (v2):

    OpTxInputCount 1 OpNumEqualVerify
    OpTxOutputCount 1 OpNumEqualVerify
    0 OpTxOutputSpk <recovery_spk> OpEqualVerify
    0 OpTxOutputAmount <recovery_max_fee> OpAdd
    OpTxInputIndex OpTxInputAmount OpGreaterThanOrEqual OpVerify

Code: `wallet/pqvault.py` `recovery_output_binding_fragment`, used by `path_b_fragment` and by `wallet/v2/scripts.py` `vault_script`. The witness is unchanged.

- **One output, pinned script.** A revealed preimage can only move the vault to the destination its owner recorded.
- **Amount relation.** `out0 + cap >= in`, and consensus already refuses `out0 > in`, so the fee is held to `[0, cap]` and everything else reaches the destination. MEASURED: `pop_items` returns the top item last, so the comparison is `(out0 + cap) >= in`; `OpAdd` is `checked_add` on i64; amounts are at most about 2.9e18, so a cap up to 2^62 cannot overflow.
- **One input.** Each input runs its own copy of the check against output 0, so without it two UTXOs at the vault address could be spent into one output covering only one of them, the other going to fee. The precedent is WC-RT-58 in the v2 vault script.
- **No covenant or zk opcode.** Path B is the hedge for zk drift (section 6 of `docs/SECURITY.md`), so it uses only KIP-10 introspection and arithmetic, the older consensus surface.

### 2.2 The fee cap

The cap is fixed for the life of the UTXO, and anyone who sees the preimage can raise the fee up to it. So the cap is the cost of a recovery, and it is also the recovery's only answer to relay policy: Path B exists for when Path A, and so rolling, is dead, and the default minimum relay fee has risen 100x before (1,000 to 100,000 sompi/kg between v1.1.0 and the Toccata releases, MEASURED by the red team across tags).

- A bound v1 recovery is 1,826 grams, so it needs a minimum relay fee of 182,600 sompi under v2.1.0 (MODELLED, `gate_spend`).
- Default cap: 1 KAS, about 550x headroom. Creation floor: 0.1 KAS, about 55x. Creation ceiling: 10 KAS.
- The bounds apply only when a vault is created (`check_new_recovery_binding`). Re-derivation accepts any cap the script can carry, so moving the bounds later cannot strand a funded descriptor.
- Minimum relay fee is node policy, not consensus. A recovery priced out by a later policy change can still be mined through a node or pool configured lower (ASSERTED).

An escalating cap (a larger cap after a second, later lock time, tested with `OpTxLockTime`) was considered and not adopted. It adds parameters to every vault for a case the 550x default already covers. It stays an option if relay policy moves again.

### 2.3 The destination

Policy at creation (`check_new_recovery_binding`, `vault_params.recovery_destination`):

- **A standard output.** Version 0, and P2PK, P2PK-ECDSA or P2SH. The v2.1.0 mempool refuses any other output class or version, so a non-standard destination would make every recovery unrelayable (MEASURED, `mining/src/mempool/check_transaction_standard.rs`).
- **No bare public key unless explicitly allowed.** The redeem is published at the vault's first spend by either path, and a P2PK destination is the key itself. A quantum adversary would have years to derive it before the recovery money arrives. A P2SH destination keeps its keys hidden until it is spent.
- **Recommended destination.** A P2SH script that does not depend on zk: a P2SH-wrapped K-of-N, or the plain-script LM-OTS K-of-N measured in `spikes/wots/`. Another PQ vault is acceptable only with its own bound Path B, since it shares the zk failure domain.
- **TN10 rehearsal default.** The TN10 `pq vault new` defaults the destination to the funding wallet (v1) or to `--cold` (v2), and accepts that bare key for the rehearsal. A bare key named explicitly needs `--allow-bare-key-recovery`.

### 2.4 Cost

- **Script size.** The v1 redeem grows from 158 to 219 bytes (+61) and the v2 vault script from 280 to 341 bytes. Both still fit a one-byte length push (MEASURED).
- **Path A.** A Path A spend carries the redeem, so it pays about +61 compute grams and +244 transient grams. Against the measured 2-of-3 spend (474,134 compute, 893,656 transient) that is 0.01% and 0.03% (MODELLED).
- **Recovery shape.** One recovery transaction per vault UTXO, and no fee input. A fee bump is a rebuilt transaction with a lower output, submitted as a replacement (`recover.py --replace`, not exercised on testnet-10); no key is needed.

## 3. v2

- **RECOVER.** Same exposure, same fix, script only. The v2 guest rebuilds the staging script but never the vault script (it cannot contain its own image id), so no new image id is needed (MEASURED, `wallet/v2/guest/main.rs`).
- **Update, later on 30 October.** WC-RT-66 and WC-RT-67 below are fixed with a v2 guest change, together with three further gaps found on the way (WC-RT-71 to 73). See `docs/STAGING-BINDING.md`. The text below is the state when this note was written.
- **VETO (staging), FIXED 30 Oct, merged 3 Nov, WC-RT-66, CRITICAL.** This branch pinned output 0 to the cold script and the output count to 1, but checked neither the amount nor the input count. Once the veto preimages were broadcast, anyone could relay a variant paying cold the storage-mass minimum (about 0.02 KAS) with the rest as fee. Under RBF it beat the honest veto, and every miner preferred it. MEASURED: v2_t4 passed with 1,000 sompi to cold out of 49,999.5 KAS staged. VETO now ends in the output binding with the policy staging fee cap, and the TN10 rehearsal refused both a stripped veto and a fee of cap plus one sompi.
  - Fix: append `recovery_output_binding_fragment(cold_spk, veto_max_fee)` to VETO.
  - This is a guest change. The guest ports the staging script byte for byte (WC-RT-59), so the image id changes, every v2 address changes, and the v2 anchor fixture needs a new real receipt.
- **COMPLETE (staging), FIXED 30 Oct, merged 3 Nov, WC-RT-66.** It bound every output's script and amount, but not the input count, and it is keyless. Two byte-identical staging UTXOs (a repeated identical payment overlapping its own window) could be completed in one transaction, by anyone, paying the destinations once; the other UTXO went to fee. COMPLETE now starts `OpTxInputCount 1`, and the TN10 rehearsal refused a two-input completion while accepting the single-input one.
- **Veto secrets reused across stagings, FIXED 30 Oct, merged 3 Nov, WC-RT-67, HIGH.** The veto hashes belonged to the vault, so after one veto the M preimages were public and anyone could veto every later staging. With WC-RT-66 open that lost each later payment to fees. With it closed, it was a permanent bounce to cold. Each staging now takes its own row of a 1,024-row veto table under a root in policy version 3, and the TN10 rehearsal refused row 0's published secrets against staging 2.
- **v2 is not for value**, like the whole repository.

## 4. Compatibility

- **Legacy shapes kept byte for byte.** `recovery_spk=None` gives the original redeem, so every funded vault re-derives its address and stays spendable, as was done for `control_id_in_witness`. Unit tests pin golden digests of the v1 (both control-id forms) and v2 redeems from the scripts before this change.
- **Every new address differs.** The binding is in the redeem, so in the address.
- **Descriptors** (`wallet/tn10/vault_params.py`, `wallet/v2/tn10.py`):
  - New keys `recovery_address`, `recovery_spk_hex` and `recovery_max_fee`.
  - Absence means legacy, by the same rule as `script_variant`: every vault funded before 30 October used that shape, and defaulting the other way would derive a different address for money that already exists.
  - Half a binding is refused rather than guessed.
  - `create` and `pin` require a destination unless `--legacy-unbound-path-b`.
- **Readers.** Proposals (`wallet/pipeline/proposal.py`), `build_spend`, `token_runbook` and the CLI read the same fields.
- **Funded legacy vaults.** `show` and `pq drill` mark them UNBOUND. The remedy is to roll each into a bound vault through Path A before its horizon. A legacy vault whose Path A is already dead has one safe recovery: hand the transaction privately to a miner rather than broadcasting it. Every funded vault today is a TN10 throwaway.
- **The recovery tools.** `wallet/tn10/recover.py` and the v2 `cmd_recover` default the destination to the pinned one. They refuse any other destination, or a fee over the cap, before the preimage is used: a transaction the script would refuse still publishes it. For a legacy vault they warn instead.

## 5. Horizon margin

- **Path B horizons.** The horizon is an absolute DAA score, and DAA score advances with blocks per second. Crescendo moved 1 to 10 BPS, and a further rise brings every horizon forward in wall-clock time by the same factor. On a bound vault that lets the preimage holders force the move to the pinned destination early. That is a governance matter, not a theft, and it is the main reason the binding matters for horizon drift. Size horizons against the highest BPS plausible before the next roll; the roll refresh already re-derives them.
- **v2 staging delays.** The COMPLETE delay is a relative DAA count from the staging UTXO's birth, so the same BPS rise shortens every tier's veto window in wall-clock time. Size tier delays with the same margin.
- **Timestamp lock times.** A millisecond timestamp lock time (500,000,000,000 and above) does not depend on BPS. The script accepts one (MEASURED, engine test pb5), but node-side finality against past median time is not exercised, and the wallet's tools create and check DAA horizons only.

## 6. Residuals accepted

- **The cap.** Up to `recovery_max_fee` per recovered UTXO goes to whoever mines it. Several UTXOs at one address each lose up to the cap once the preimage is public.
- **The destination.** A lost destination key turns Path B into a forced transfer to an address nobody controls, and once one recovery has revealed the preimage anyone can push the rest of that address's UTXOs there. Use a K-of-N destination, rotated per roll if needed, and check on every drill that it is still controlled. `pq drill` prints the pinned destination.
- **Tokens (open question).** KCC-20 positions move only in a transaction that also spends the vault UTXO (two inputs). A bound Path B allows one input, so tokens held by a bound vault can leave through Path A only. The same rule stops a preimage holder walking off with them. A token-aware bound branch for scheme-0x03 vaults is the open design; until then `docs/MULTI-ASSET.md` says Path A only, and tokens must move before Path A is in doubt.
- **Covenant tag.** An observer can attach a genesis covenant binding to the recovered output. The money still lands at the pinned script, and the tag adds no spend restriction (MEASURED, pb6 at script level, and `crypto/txscript/src/covenants.rs`).
- **Other attacker-set fields.** Payload, lane and gas, and lock time cannot change where the value goes; they only spend fee inside the cap.

## 7. Verification

- **Python.** 33 new unit tests in `wallet/test_path_b_binding.py`: script bytes, legacy golden digests, Path A and UNVAULT prefixes unchanged, validation, creation policy, descriptor and proposal plumbing, and the recovery builder's refusals. The full suite is green on a git-archive copy (section 9).
- **Engine.** On a clean `git archive v2.1.0`, `wallet/conformance/run.sh`, 60 of 60.
  - `pathb_bound_conformance` (9). pb1: the bound v1 Path B pays the pinned destination at exactly its lock time, at an ordinary fee and at the cap, metered by the budget the recovery tool declares. pb2: the same preimage to any other output fails. pb3: a fee one sompi over the cap fails, as do a second output, a second input, a wrong preimage, one block early and a finalized input. pb4: the legacy shape still spends and is redirectable. pb5: the timestamp horizon. pb6: the covenant-tag residual. pv1 to pv3: the same for v2 RECOVER.
  - `pathb_bound_receipts_conformance` (4). The real 2-of-3 v1 receipt and the real v2 UNVAULT receipt, each branch kept byte for byte beside a bound recovery branch, spend within their declared 2,500-unit budgets. Their tamper and early negatives still fail.
  - The 47 earlier tests are unchanged and pass.
- **Rehearsed on TN10, 30 to 31 October** (v1: redirect and cap plus one sompi rejected, honest recovery at the cap accepted; `results/2026-10-30-tn10-rehearsal/`). The plan written before the rehearsal (its third case was run as a plain submission at the cap: no pending transaction was replaced):
  - fund and recover a bound vault at its horizon;
  - attempt a third-party redirect, which must be rejected;
  - submit a max-fee replacement, which must be accepted;
  - submit a recovery one sompi over the cap, which must be rejected.

## 8. Red-team record

| ID | Rating | Finding | Resolution | Status |
|---|---|---|---|---|
| RT-1 | CRITICAL | v2 VETO checked no amount; under RBF anyone could relay a variant that leaves cold about 0.02 KAS and the rest as fee (draft said "a miner") | Fixed in the guest, 30 Oct, merged 3 Nov: VETO ends in the output binding with the policy staging fee cap. TN10 rehearsal refused a stripped veto and a fee of cap plus one sompi | CLOSED, WC-RT-66 |
| RT-2 | HIGH | v2 veto secrets were per vault, so after one veto every later staging could be vetoed by anyone | Fixed 30 Oct, merged 3 Nov: per-staging rows of a 1,024-row veto table under a root in policy version 3. TN10 rehearsal refused row 0's published secrets on staging 2 | CLOSED, WC-RT-67 |
| RT-3 | HIGH | v2 COMPLETE was keyless and checked no input count; anyone could merge two identical stagings | Fixed in the guest, 30 Oct, merged 3 Nov: COMPLETE starts OpTxInputCount 1. TN10 rehearsal refused a two-input COMPLETE and accepted the single-input one | CLOSED, WC-RT-66 |
| RT-4 | HIGH | A cap fixed for the UTXO's life, with no fee input and no CPFP, can be outrun by relay-policy drift while Path A is dead | Default cap raised to 1 KAS (550x), floor to 0.1 KAS (55x), bounds at creation only; private submission documented; escalating cap considered | RESOLVED, residual stated |
| RT-5 | HIGH | One input means token positions cannot leave a bound vault through Path B; `MULTI-ASSET.md` promised an exit | Documented: tokens are Path A only on a bound vault; token-aware bound branch is the open design | OPEN question, documented |
| RT-6 | HIGH | A bare-key destination is published by the first spend and exposed to a quantum adversary for years | Refused at creation unless explicitly allowed; P2SH and zk-independent destinations recommended | RESOLVED |
| RT-7 | MEDIUM | A lost destination key makes Path B a forced burn; one revealed preimage lets anyone push every UTXO at the address | K-of-N destination, drill prints it | ACCEPTED, documented |
| RT-8 | MEDIUM | A non-standard destination makes every recovery unrelayable | Standard version-0 class required at creation | RESOLVED |
| RT-9 | MEDIUM | Tooling: no fee bump (`submitTransaction` forbids replacement); local gate priced storage mass into the relay fee, which v2.1.0 does not; recover tools assume DAA horizons | `--replace` added; gate fixed 3 Nov to price the floor as the mempool does (WC-RT-69); timestamp horizons stated as unsupported by the tools | RESOLVED |
| RT-10 | MEDIUM | Signers saw a roll's new vault only as a P2SH; a compromised coordinator could roll into an unbound vault or one bound to its own destination | Fixed 3 Nov: the proposal carries `roll_target`, validate re-derives the change address and refuses a mismatch, the review shows destination, cap and horizon | CLOSED, WC-RT-68 |
| RT-11 | MEDIUM | BPS changes also shorten v2 veto windows | Added to section 5 and `docs/SECURITY.md` | RESOLVED |
| RT-12 | MEDIUM | Engine-only verification; relay, standardness, mass and RBF not exercised | Done 30 to 31 Oct, except replacement: live TN10 rehearsal of the redirect, over-cap and at-cap recovery cases and of the v2 cases, every transaction checked against the node's UTXO set, with real receipts through the bound policy-3 redeem (`results/2026-10-30-tn10-rehearsal/`) | CLOSED, except replacement |
| RT-13 | LOW | Legacy vaults with a dead Path A cannot be rolled | Private submission to a miner documented | ACCEPTED |
| RT-14 | LOW | Attacker-chosen covenant tag, payload, lane, gas, lock time | Shown harmless to the destination (pb6 and source) | ACCEPTED |
| RT-15 | LOW | Silent default cap; creation bounds enforced at re-derivation; descriptor and proposal disagreed on half a binding | Cap explicit; bounds at creation only; half a binding refused everywhere | RESOLVED |
| RT-16 | LOW | The cap is lost per UTXO | Documented (section 6) | ACCEPTED |

Checked and found sound by the red team, from source: the amount relation and its operand order, overflow, consensus refusing overpayment, the one-input rationale, the destination encoding, no fee pinning below the cap under RBF, stack hygiene and v2.1.0 element limits, legacy byte-equality, and that the v2 guest does not build the vault script.

## 9. Reproduce

```bash
git archive HEAD | tar -x -C /tmp/pqw && cd /tmp/pqw
mkdir prover && ln -s <checkout>/prover/proof-export prover/
python3 -m unittest discover -s wallet -p 'test_*.py' -t .
git -C ~/rusty-kaspa archive v2.1.0 | tar -x -C /tmp/rk
sh wallet/conformance/run.sh /tmp/rk
```

The link gives the local-export claim test its artifacts; without it that test skips. Never link `prover/keys`.
