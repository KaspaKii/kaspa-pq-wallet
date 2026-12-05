# v2 Architecture: Two-Phase Corporate Vault

Version: 2.0, 5 August 2026, updated for policy version 3
Owner: KiiLabs
Companion to the single-shot v1 vault (docs/WALLET-CORE_v0.1.md). Current staging, veto and policy rules: docs/STAGING-BINDING.md.

## The shape

v1 was single-shot: K signatures plus a proof equalled an instant, irreversible spend. v2 splits every spend into two on-chain phases with a mandatory delay between them, and gives an independent authority the power to stop a spend during that delay, but never to redirect it.

```
  VAULT utxo
    |
    |  UNVAULT  : K-of-N ML-DSA-44 quorum, verified in the zkVM.
    |             K is set by the TIER the amount falls into.
    |             The vault script forces output 0 to be the exact
    |             STAGING script pubkey committed in the journal.
    v
  STAGING utxo
    |                                            \
    |  COMPLETE : keyless, after D blocks          \  VETO : immediate, no delay,
    |  (D from the tier). Pays exactly the          \  M-of-N recovery secrets,
    |  destinations committed at unvault.            \ and MUST pay the committed
    v                                                 v cold-vault script pubkey.
  DESTINATIONS                                    COLD VAULT
```

Three properties this buys, and they are the point of v2:

1. **A K-key compromise is no longer an instant, silent, total loss.** It becomes a visible on-chain event with a D-block window in which it can be stopped.
2. **Vetoers can stop but cannot steal.** The veto path is hard-wired to a cold script pubkey committed at unvault time. M colluding vetoers can only push funds into the organisation's own cold storage.
3. **Completion is free and fast.** The authorization already happened at unvault, so COMPLETE needs no proof and no signature. Anyone, whether the coordinator, a watchtower or a third party, can push it through, and the funds can only go where the quorum said.

## Tiered policy

Real treasuries do not apply one control to every payment. The policy commits a **tier table**: ascending amount thresholds, each with its own required quorum size and delay.

    tier 0:  up to     10_000 KAS  ->  K=2,  delay 1 hour
    tier 1:  up to    100_000 KAS  ->  K=3,  delay 12 hours
    tier 2:  above    100_000 KAS  ->  K=5,  delay 48 hours

The tier is selected by the **input amount** (the whole value leaving the vault in the unvault). That is deliberately conservative: it over-classifies rather than under-classifies, and it is already bound in the journal so it cannot be misreported. The **guest enforces it**: the coordinator is not trusted to apply the right tier, because a compromised coordinator would simply claim the lowest one.

The delay is enforced by the staging script, and the staging script pubkey is committed in the journal, so the tier's delay is bound to the authorization too.

## Journal v2 (fixed width, injective)

    preimage = version(1)                 = 0x02
            || scheme(1)                  = 0x01 (ML-DSA-44)
            || policy_hash(32)            commits tier table + key set
            || inputs_digest(32)
            || SHA256(SN(total_in))(32)
            || outputs_digest(32)
            || SHA256(SN(valid_from_daa))(32)
            || SHA256(SN(valid_until_daa))(32)
            || context_digest(32)         SHA256(proposal_id || memo), audit trail
    = 226 bytes

    inputs_digest  = SHA256( SN(count) || for each input:
                             txid(32) || SHA256(SN(index)) || SHA256(SN(amount)) )
    outputs_digest = SHA256( SN(count) || for each output:
                             SHA256(SPK) || SHA256(SN(amount)) )
    policy_hash    = SHA256( 0x03 || 0x03 (version) || N || tier_count
                             || for each tier: max_amount u64 BE || K || delay_blocks u64 BE
                             || pk_hash_0 .. pk_hash_{N-1}        sorted, unique
                             || veto_n || veto_m || table_id(32) || veto_root(32)
                             || SHA256(cold_spk) || unvault_fee_cap u64 BE
                             || staging_fee_cap u64 BE )

Every variable-length component is hashed to fixed width and every list is length-prefixed before hashing, so the encoding stays injective: no field-boundary malleability and no list-splicing.

Changes from v1: variable-length outputs (batch payments), a validity window, an audit-trail context digest, and a policy that commits tiers.

## Validity window: honest scope

`valid_from_daa` is enforced on-chain by `OpCheckLockTimeVerify`. `valid_until_daa` is **not** directly enforceable: Kaspa script can express "not before" but not "not after". It is bound into the journal (so signers authorize it and it is auditable), enforced by the coordinator, and (this is the real protection) an expired authorization that a rogue coordinator executes anyway surfaces publicly at unvault and can be vetoed during the delay. Stated plainly rather than overclaimed.

## The staging script

Original design. Policy-version-3 vaults add a one-input rule on COMPLETE and VETO, a capped VETO fee, a per-staging veto table and guest enforcement (docs/STAGING-BINDING.md).

Built off-chain from parameters that are all declared in the proposal, so a signer can derive it independently:

    staging_params = (destinations_digest, delay_blocks, veto_M, veto_hashes[], cold_spk)

    COMPLETE branch:
        OpTxInputIndex OpTxInputDaaScore   -> the staging UTXO's creation height
        push delay_blocks  OpAdd           -> earliest completion height
        OpCheckLockTimeVerify              -> tx.lock_time >= that height
                                              (consensus: only mineable once
                                               current DAA >= tx.lock_time)
        reconstruct outputs_digest from introspection, compare to committed

    VETO branch:
        M x [ push preimage; OpSize 32 OpEqualVerify; OpSHA256; push hash; OpEqualVerify ]
        OpTxOutputCount check
        OpTxOutputSpk(0) == cold_spk       -> veto can ONLY pay cold storage

This is the mechanism that makes the delay real. `OpTxInputDaaScore` (0xc0) exposes the spent UTXO's creation height, `OpAdd` (0x93) and `OpCheckLockTimeVerify` (0xb0) do the rest: a genuine **in-script relative timelock**, verified constructible against the live opcode set before this design was chosen.

## Why the signer must derive, not trust

**Superseded for policy-version-3 vaults (30 October 2026, `docs/STAGING-BINDING.md`).** The section below describes the original design. It relied on honest signers. Against the threat the delay exists for, K compromised keys, it did not hold: the guest took the veto set and the cold script as declared inputs (WC-RT-71), and the unvault never published the staging script, so vetoers could not build a veto (WC-RT-72). The guest now builds the staging script only from the policy's committed veto table, cold and fee caps, and the unvault publishes the staging script.

The journal binds the staging script pubkey only as an output SPK. It does not, by itself, prove the staging script is well-formed. The protection is that **each signer independently derives the staging script from the proposal's declared parameters** and therefore derives the preimage it signs. If a compromised coordinator lies about the delay, the veto set, or the cold destination, the derived script pubkey differs, the derived preimage differs, and the signature it collects is useless for the transaction it wants. Trust is therefore in the signer tool, which is offline and auditable, not in the coordinator.

## Threat model deltas from v1

| Threat | v1 | v2 |
|---|---|---|
| K keys compromised | instant total loss, no alarm | visible unvault, D-block window, veto to cold. Policy-version-3 vaults only: before 30 Oct this did not hold (WC-RT-71 to 73); the watchtower detects such an unvault since 3 November (WC-RT-74) |
| Coerced signers (duress) | funds gone | stoppable during the delay |
| Compromised coordinator | can execute a stale authorization at will | authorization surfaces on-chain and is vetoable; tier and staging params are signer-derived |
| Colluding vetoers | n/a | can only push funds to the committed cold vault; cannot steal |
| Recovery secret leak | one secret; bound since 30 October to a pinned destination | M-of-N secrets required, bound to a pinned destination |
| Batch corporate payments | impossible (2 outputs) | native |
| Consolidating many deposits | one proof per UTXO | one proof per UTXO (WC-RT-58) |

## Migration

v2 changes the journal layout, the scripts, and the guest, so it produces new image IDs and new vault addresses. There is no in-place upgrade: v2 vaults are new vaults and funds are moved into them. v1 remains supported and tested.
