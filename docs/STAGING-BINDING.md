# Staging, veto and merge binding (WC-RT-66 to WC-RT-74)

Date: 30 October 2026. Owner: KiiLabs. Engine: rusty-kaspa v2.1.0 (01b532e8). Sibling of `docs/PATH-B-OUTPUT-BINDING.md` (WC-RT-65), whose output binding this reuses.
Status: implemented in the wallet and the v2 guest, merged 3 November 2026, rehearsed on TN10 30 to 31 October (`results/2026-10-30-tn10-rehearsal/`). Testnet only.
Process: draft, separate adversarial red team run by the project (12 findings: 2 CRITICAL, 2 HIGH, 4 MEDIUM, 4 LOW, plus one pre-existing gap restated), resolution, this final. The red-team record is section 7.

Evidence marks: MEASURED (engine test, guest execution, unit test or source read), MODELLED, ASSERTED.

## 1. What was wrong

| ID | Rating | Finding |
|---|---|---|
| WC-RT-66 | CRITICAL | The v2 staging VETO pinned cold but not the amount or the input count. Once veto preimages were broadcast, anyone could relay a variant leaving cold about 0.02 KAS and the rest as fee, and RBF made it win. COMPLETE is keyless and did not check the input count, so two identical stagings could be completed together, paying the destinations once. |
| WC-RT-67 | HIGH | Veto hashes were per vault, so one veto published preimages that vetoed every later staging. |
| WC-RT-71 | CRITICAL | Found while designing WC-RT-67. The v2 guest took the veto set and the cold script as declared inputs, checked only for range. A party holding K signing keys, the party the delay and veto exist to stop, could unvault into a staging script with its own veto set and its own cold script. The real vetoers could not veto, and the delay protected nothing. |
| WC-RT-72 | CRITICAL | Red team S-1. A P2SH spend needs the whole redeem, and the staging redeem embeds the destinations digest. The unvault published only the staging script's hash. A vetoer not shown the proposal, which is exactly the case for an attacker's unvault, could not build a veto at all. `docs/V2-ARCHITECTURE.md` claimed "K keys compromised: veto to cold", and that claim was false. |
| WC-RT-73 | CRITICAL | Red team S-2. The guest checked only that the unvault fee was positive. With K keys an unvault could leave the storage-mass minimum in staging and give the rest to miners, skipping the delay and the veto, or steal it through a colluding pool. The completion fee was uncapped too (S-6, MEDIUM), which would pay miners to censor vetoes. |
| WC-RT-70 | MEDIUM | v1 Path A bound this input's outpoint, its amount and both outputs, and nothing else, so two vault UTXOs authorized for the same two outputs could be spent in one transaction. MEASURED: engine test pr3 spends the real 2-of-3 receipt through the legacy shape with a merged second input. |

## 2. The fixes

### 2.1 v1: one input on Path A (WC-RT-70)

- **The check.** Path A of every new vault starts `OpTxInputCount 1 OpNumEqualVerify`, controlled by `VaultParams.single_input_path_a` (descriptor `path_a_single_input`, proposal `single_input`).
- **Script only.** The journal already binds this input's outpoint, so a receipt is specific to one UTXO, and with no second input there is nothing to merge. The red team confirmed that no journal binding is needed.
- **No v1 guest change.** The v1 image id stays `842c9e10...`, so every funded v1 vault keeps proving.

### 2.2 v2 staging script (WC-RT-66)

The bound staging shape is `StagingParams(veto_max_fee=...)`, ported byte for byte in the guest:

- **COMPLETE** starts with `OpTxInputCount 1 OpNumEqualVerify`. Committing the unvault outpoint into the staging script would not have stopped a merge: two scripts that differ only in that constant both pass the same output checks.
- **VETO** ends with `recovery_output_binding_fragment(cold, staging_fee_cap)`: one input, one output paying cold, and at most the cap left as fee.

### 2.3 v2 policy version 3 (WC-RT-67, 71, 73)

The policy hash now also commits a `StagingPolicy`:

    veto_n || veto_m || table_id(32) || veto_root(32) || SHA256(cold_spk)
    || unvault_fee_cap u64 BE || staging_fee_cap u64 BE

Every field is fixed width, so the encoding is injective (WC-RT-42), and version 0x03 is distinct from 0x02. The guest recomputes the policy hash from these, so a receipt attests the veto set, cold and both caps.

- **Per-staging veto secrets.** Vetoer i holds a seed s_i. For row k of 1,024:
  - x_{i,k} = SHA256("pqvault-veto-v1" || table_id || s_i || u16_be(k)) is the secret it reveals to veto staging k;
  - V_{i,k} = SHA256(x_{i,k}) is the hash that goes into staging k's script.

  Rows become Merkle leaves (SHA256(0x00 || k || row), nodes SHA256(0x01 || l || r), depth 10). The guest verifies that the row a staging uses sits under `veto_root`. A revealed x_{i,k} vetoes nothing else. `table_id` keeps a seed reused in another vault from giving related secrets (S-7). Code: `wallet/v2/veto.py`.
- **Fee caps.** The guest refuses an unvault fee over `unvault_fee_cap` (default 10 KAS, bounds 1 to 100 KAS; an unvault is about 474k grams with a relay floor near 0.47 KAS). From the destinations it is now given, it derives the digest itself and refuses a completion fee over `staging_fee_cap` (default 1 KAS, bounds 0.1 to 10 KAS). The same cap bounds VETO in script.
- **Cold.** Must be a standard version-0 output, or no veto relays. A bare key is refused at pin unless allowed, because every unvault now publishes the staging script and the key inside it.

### 2.4 The unvault publishes the staging script (WC-RT-72)

- **The vault script.** For a policy-3 vault (`VaultParamsV2.staging_in_witness`), the UNVAULT witness carries the staging redeem. The vault script hashes it and requires `00 00 AA 20 <hash> 87` to equal output 0's script. That needs no journal change, because the guest already ties output 0 to the script it rebuilt.
- **Size.** The witness grows by the staging redeem: 295 B for three destinations and three vetoers.
- **The vetoer's side.** `wallet/v2/scripts.py` `staging_redeem_from_unvault` reads the redeem back from any unvault's signature script. `veto.find_row` finds the row from the vetoer's own seed. `python3 -m wallet.v2.tn10 veto --unvault-sigscript <hex>` builds the veto for a staging the operator was never shown.

## 3. Compatibility

- **v1.**
  - Legacy bytes are unchanged without the flag (golden digests).
  - Funded v1 vaults keep proving with the unchanged guest.
  - New v1 addresses change again: Path B binding plus single-input Path A.
- **v2.**
  - Every v2 address changes: there is a new image id, a new policy hash, and the vault script now has the reveal check.
  - Old v2 vault scripts are unchanged on chain, and their RECOVER still works.
  - In-flight legacy staging UTXOs complete and veto by script alone. The legacy staging shape is still built for them, golden-pinned.
  - An UNVAULT of an old v2 vault needs a receipt from the old guest (`a0723f7a...`), which the rebuilt prover no longer embeds. Rebuild it from prover 72c4546 if ever needed. Every funded v2 vault is a TN10 throwaway.
- **Descriptors.**
  - Policy-3 v2 descriptors record `policy_version: 3`, `veto_n`, `veto_m`, `veto_table_id_hex`, `veto_root_hex`, `unvault_fee_cap` and `staging_fee_cap`, and in TN10 only, `veto_seeds_hex`.
  - Proposals record `vault_address`, `veto_index`, `veto_hashes_hex` and `veto_path_hex`.
  - Absence means the old policy, which `show` and `pq drill` mark as LEGACY.
- **Prover.**
  - `prove_vault_v2_tn10` reads `PQ_VETO_TABLE_ID`, `PQ_VETO_ROOT`, `PQ_VETO_N`, `PQ_VETO_M`, `PQ_COLD_SPK`, `PQ_UNVAULT_FEE_CAP`, `PQ_STAGING_FEE_CAP`, `PQ_DESTS`, `PQ_VETO_INDEX`, `PQ_VETO_HASHES` and `PQ_VETO_PATH`.
  - `pq vault new --v2` makes the seeds and table id before asking the prover for the policy.

## 4. Image IDs

| Guest | Before | After | Built |
|---|---|---|---|
| v1 `PQ_WALLET_GUEST_ID` | `842c9e10cb265bdbf3f1e8e86cf2d324df7da975b9653657b92b6edc81d2d89b` | unchanged | reproduced by both cold builds below |
| v2 `PQ_WALLET_GUEST_V2_ID` | `a0723f7ad5354d38795eb7f6eb96620112f789563a84ffb1e87faffc231e47b5` | `6807296071f45127f4f47bf856d81918082ad8f9aca23c939674815197894ca3` | two cold builds |

The two cold builds ran in `risczero/risc0-guest-builder:r0.1.91.1`, `--locked`, each in a fresh target directory with its own `PQ_REPRO_NONCE`. Each took about 310 s and both gave identical IDs on the M1 Max (MEASURED, `results/2026-10-30-staging-binding/guest-repro-builds.log`). The dev-mode exerciser's separate build gave the same v2 ID. The record is `wallet/v2/GUEST_V2_IMAGE_ID.txt`. A second machine has not reproduced it.

## 5. Verification

All MEASURED. Logs in `results/2026-10-30-staging-binding/`.

- **Engine.** Clean `git archive v2.1.0`, `wallet/conformance/run.sh`: 68 of 68, nothing skipped. That is the 60 from WC-RT-65 plus:
  - `staging_bound_conformance` sc1, sc2, sv1, sv2, su1, su2, pa;
  - `pathb_bound_receipts_conformance` pr3. The real 2-of-3 receipt spends through the single-input Path A, is refused with a merged second input, and still merges into the old shape, which is the finding measured.
- **Guest.** The prover's `test_v2_guest`, rewritten (it had not compiled since WC-RT-59, AUD-40), runs the rebuilt guest in dev mode with throwaway in-memory ML-DSA keys against 16 vectors from `wallet/v2/gen_guest_vectors.py`. Its staging scripts are built by `wallet/v2/scripts.py`.
  - Four cases must pass, including fees exactly at both caps. They pass only because the guest's staging script equals the Python's byte for byte.
  - Twelve must be refused, and are: tier under-quorum, the legacy staging shape, a row under the wrong index or path, a foreign veto set, a foreign cold, a foreign staging cap, each fee one sompi over its cap, out-of-range policy caps, and a non-standard cold.
  - The Rust and Python policy v3 hashes agree on a fixed vector.
- **Host.** Every host binary compiles, `prove_vault_v2_tn10` included; see the host build log.
- **Python.** 381 of 381 on a copy of the working tree (Python 3.15), with `test_guest_sync` comparing the reviewed guests to the prover worktree's built copies. The WOTS spike's 13 of 13 also pass.
- **Done later.** TN10 rehearsal of a policy-3 vault, 30 to 31 October, with real receipts from the new v2 guest; engine anchor test 6 of 6 (`results/2026-10-30-tn10-rehearsal/`). An over-cap unvault was refused in the dev-mode exerciser, not on TN10.

## 6. Residuals and open items

- **Watchtower (WC-RT-74, HIGH, FIXED 3 Nov).** `wallet/v2/watchtower.py` now records the vault outpoint and last-seen DAA, and when the vault leaves with nothing at the configured staging address it finds the transaction that spent it (mempool by the vault address, then blocks walked back to the last sighting), reads the staging redeem from that transaction's own witness, and refuses to report unless output 0 pays exactly that redeem. It then reports the real staging address, the staging amount, and the completion DAA derived from the policy ladder for that amount, with the veto instructions. A spend that reveals no staging redeem still raises the WC-RT-51 alarm, because that one genuinely has no veto window.
- **Table integrity at setup (S-4, procedure).** The guest proves only that a row sits under the committed root. Whoever assembles the table could put their own hashes in a row. In production each vetoer publishes its column. Before funding, every vetoer and keyholder runs `veto.rows_from_columns`, `veto.root` and `veto.check_column` against its own seed, and this belongs in the key ceremony. TN10 builds the table from seeds held in one file, for rehearsal only.
- **Row reuse (S-11).** The guest cannot see history. A coordinator that reuses a row whose veto was broadcast makes that staging vetoable by anyone: a bounce to cold, never a theft. Tooling takes the next unused row from the vault's proposals, and now that the redeem is published, rows in use are visible on chain.
- **One input on VETO and COMPLETE (S-5).** There is no fee input, so a fee bump is a replacement (`--replace`) within the cap. A VETO is a few thousand grams against a 1 KAS cap, about 500 times the v2.1.0 relay floor (modelled). After the delay an attacker's COMPLETE can compete with a pending veto, but its fee is capped by the same policy and its transaction is larger, so a veto at the cap outbids it (asserted; replacement was not exercised on testnet-10).
- **Covenant tags (S-9).** Anyone can attach a genesis covenant binding to a VETO or COMPLETE output. It is harmless to a standard cold script and is documented, as for Path B.
- **Rendering for signers (S-8, WC-RT-68, FIXED 3 Nov).** Rendering for signers showed a roll's change vault as a bare P2SH. The proposal now carries the roll target's params, the change address is re-derived from them, and the review shows the shape, destination and caps.
- **Tiers per UTXO (pre-existing, `docs/SECURITY.md` 8b).** The tier is chosen per unvaulted UTXO. Keep v2 vaults consolidated.

## 7. Red-team record

| ID | Rating | Finding | Resolution | Status |
|---|---|---|---|---|
| S-1 | CRITICAL | Vetoers cannot rebuild a rogue staging's redeem, so cannot veto it | The unvault publishes the staging redeem; the vault script checks it against output 0 (su1, su2) | RESOLVED, WC-RT-72 |
| S-2 | CRITICAL | Unvault fee unbounded: K keys skip the delay by paying miners | `unvault_fee_cap` in the policy, enforced by the guest (exerciser cases) | RESOLVED, WC-RT-73 |
| S-3 | HIGH | The watchtower cannot find a rogue staging | Veto tooling from the unvault witness built; detection now reads the redeem out of the spender's own witness and reports the real staging and window | FIXED, WC-RT-74 |
| S-4 | HIGH | Table root integrity unverified at setup | Column publication and per-vetoer check, helpers in `veto.py`, ceremony step | RESOLVED by procedure |
| S-5 | MEDIUM | Single-input VETO and COMPLETE remove fee-input bumping | Cap headroom and RBF replacement (`--replace`); kept single input | ACCEPTED |
| S-6 | MEDIUM | Completion fee attacker-chosen | The guest takes the destinations, derives the digest, caps the completion fee | RESOLVED, part of WC-RT-73 |
| S-7 | MEDIUM | Seed derivation had no vault domain | `table_id` committed and in the derivation; duplicate hashes in a row refused | RESOLVED |
| S-8 | LOW | Silent v1 downgrade at roll; render showed only a P2SH | Fixed with WC-RT-68: roll_target carried, re-derived and rendered | FIXED |
| S-9 | LOW | Output covenant tags not pinned | Documented | ACCEPTED |
| S-10 | LOW | Creation bounds applied on re-derivation; bare-key cold accepted | `StagingPolicy` structural; `check_new_staging_policy` at pin with the bare-key gate | RESOLVED |
| S-11 | LOW | Row allocation fragile | Visible on chain now; reuse is a bounce, not a theft | ACCEPTED |
| S-12 | LOW | Lockstep tooling, stale V2-ARCHITECTURE text | Host, tooling, drill and docs updated together | RESOLVED |

Also checked and sound by the red team, from source:
- the script-only v1 merge fix, and the v1 guest left untouched;
- the bound VETO amount relation and its i64 safety;
- the Merkle construction: domain separation, the index inside the leaf, path bits, fixed depth and the row length checks;
- injectivity of policy v3;
- index reuse being a bounce only;
- the compatibility claims.
