# Formal Spec: Binding Preimage and K-of-N Guest

Version: 1.0 (3 August 2026)
Purpose: a precise, implementation-independent specification of the two things a reviewer must check most closely: the 161-byte binding preimage and the guest's quorum verification. Three separately written implementations exist and must agree byte-for-byte (see Section 4).

Scope: the v1 guest, journal layout 3. The v2 guest and policy version 3 are specified in docs/STAGING-BINDING.md. Single-input Path A and bound Path B are enforced by script only (docs/STAGING-BINDING.md, docs/PATH-B-OUTPUT-BINDING.md).

## 1. Notation

- `SHA256(x)`: 32-byte SHA-256 digest.
- `SN(v)`: Kaspa minimal ScriptNum encoding of a non-negative integer `v` (little-endian magnitude, minimal length, trailing 0x00 sign byte iff the top byte has bit 0x80 set; `SN(0) = empty`).
- `SPK(version, script)`: ScriptPublicKey serialization = big-endian u16 `version` followed by `script` bytes (rusty-kaspa `SpkEncoding`).
- `||`: concatenation.
- All multi-byte integer fields little-endian unless stated.

## 2. Policy commitment

A policy is (K, N, {pk_hash_0, ..., pk_hash_{N-1}}) where each `pk_hash_i = SHA256(encoded_ML-DSA-44_verifying_key_i)`.

Canonical form (REQUIRED): the pk_hash list is sorted ascending and strictly unique. `1 <= K <= N <= 8`.

    policy_hash = SHA256( 0x02 || K || N || pk_hash_0 || ... || pk_hash_{N-1} )

`0x02` is the threshold-policy type tag. K and N are single bytes. Single custody is K = N = 1.

## 3. Binding preimage (exactly 161 bytes)

Given scheme byte `s` (0x01 = ML-DSA-44), policy_hash `P`, the spent outpoint (txid `T` [32 bytes], index `oi`), input amount `ia`, and exactly two outputs (spk_0, amt_0), (spk_1, amt_1):

    outputs_digest = SHA256( SHA256(SPK_0) || SHA256(SN(amt_0))
                           || SHA256(SPK_1) || SHA256(SN(amt_1)) )

    preimage = s (1)               # 0x01
             || P (32)             # policy_hash
             || T (32)             # outpoint txid
             || SHA256(SN(oi)) (32)
             || SHA256(SN(ia)) (32)
             || outputs_digest (32)

Total 161 bytes. Every variable-length component (ScriptNums, spks) is hashed to fixed width before concatenation, so the layout is injective: no field-boundary malleability (register WC-RT-01).

    journal_digest = SHA256(preimage)

### 3b. Multi-asset token-spend preimage (257 bytes, scheme 0x03)

Guest layout 3. Token spends bind the escrow SPK, delivery SPK and covenant id
(docs/MULTI-ASSET.md). The delivery SPK is P2SH(template||state), so binding it
binds owner, amount and minter flag (MA-RT-01/02).

    preimage = 0x03 (1) || P (32) || T (32)
             || SHA256(SN(oi)) (32) || SHA256(SN(ia)) (32)
             || SHA256(token_in_spk) (32)
             || SHA256(token_out_spk) (32)
             || SHA256(token_cov_id) (32)
             || outputs_digest (32)

Must agree across Python `wallet/ma_journal.py`, Rust `preimage_ma` in
`prover/host/src/binding.rs`, and guest layout 3. On-chain Path A rebuilds the
same 257 bytes from introspection (`ma_journal_reconstruction_fragment`).

The on-chain Path A script reconstructs `preimage` from KIP-10 introspection (OpOutpointTxId, OpTxInputAmount, OpTxOutputSpk/Amount/Count) plus the baked-in constants (scheme, policy_hash), hashes it, and passes `journal_digest` to OpZkPrecompile. The guest commits `preimage` as its journal. The precompile binds journal_digest + image_id to the proof.

## 4. Three implementations that MUST agree

1. Python: `wallet/pqvault.py:journal_preimage` (+ `wallet/pipeline/proposal.py:preimage_of`).
2. Rust host: `host/src/binding.rs:preimage` (used by the signer and prover).
3. zkVM guest: `wallet/guest-wallet/src/main.rs` (commits the preimage).

Cross-checks in the test suite: the signer's journal digest equals Python's (observed byte-equal in pipeline runs); the guest's committed journal equals the host preimage (asserted in prove_proposal); and conformance t2/t5 prove the on-chain script reconstructs the same digest on the real engine.

## 5. Guest quorum verification (the highest-value review target)

Inputs (private witness unless noted): K, N, the sorted pk_hash list; a list of exactly K signer tuples (index, encoded_vk, signature); and the spend-context byte strings (T, SN(oi), SN(ia), SPK_i, SN(amt_i)).

Algorithm:

1. Assert `1 <= K <= N <= 8` and the pk_hash list is sorted-unique; recompute `policy_hash`.
2. Assert exactly K signer tuples.
3. Recompute `preimage` (Section 3) from the witnessed context and `policy_hash`.
4. For each signer tuple, in the given order:
   a. Assert `index` strictly greater than the previous index (no double-count; no reuse). [register WC-RT-16]
   b. Assert `index < N`.
   c. Assert `SHA256(encoded_vk) == pk_hash[index]` (the key is the policy entry at its claimed index). [WC-RT-19]
   d. ML-DSA-44 verify `signature` over `preimage` under `vk`; abort on failure.
5. `commit(preimage)`.

Soundness properties a reviewer should confirm:

- No signature aggregation; each signature is an independent FIPS-204 verification over the full preimage, so no rogue-key class applies. [WC-RT-18]
- The verified message is the full 161-byte preimage (the spend context), not a detached digest, so a quorum authorizes the exact spend. [WC-RT-07]
- `pk_hash` is derived from the witnessed key, never taken from the host. [WC-RT-06]
- Single-claim receipts only: the guest performs no `env::verify`, so `compute_assert_claim`'s assumptions field is zero; composite/conditional receipts are rejected by the on-chain precompile. [WC-RT-08]

## 6. On-chain claim binding (RISC Zero 3.0.5)

The tag-0x21 precompile recomputes the ReceiptClaim as `pre = image_id`, `post = SystemState{pc:0, root:0}`, `exit = Halted(0)`, `input = 0`, `output = Output{journal_digest, assumptions:0}`, using `tagged_struct` (risc0-binfmt 3.0.5), and asserts it equals the receipt's claim. `wallet/pqvault.py:receipt_claim_digest` reproduces this byte-for-byte; conformance `test_claim_digest_matches_real_artifacts` checks it against real receipts.
