# Review package

Version: 1.1 (updated through 3 November 2026)
Purpose: the single entry point for a security review of this code. It states the scope, points at every artifact, and ranks what to attack first. This project is an engine-verified prototype; the open items for production are in SECURITY.md section 10 and the README.

## 1. What this system is

A self-custody, post-quantum, K-of-N threshold vault on Kaspa. Authorization is K ML-DSA-44 (FIPS-204) signatures verified inside a RISC Zero zkVM and anchored on-chain via the KIP-16 tag-0x21 opcode; signatures and public keys are private witness. A timelocked SHA-256 hash-preimage recovery path (Path B) keeps the zk toolchain off the funds-safety critical path.

## 2. Scope (in priority order)

1. The zkVM guest quorum logic. `wallet/guest-wallet/src/main.rs`. Spec: GUEST-SPEC.md Section 5. The single highest-value target: index monotonicity, pk-to-policy binding, preimage construction, single-claim property.
2. The binding preimage. Spec: GUEST-SPEC.md Sections 2-3. Three implementations must agree (Python pqvault + pipeline, Rust host binding, guest). Look for any malleability or cross-implementation divergence.
3. The two-path scripts. `wallet/pqvault.py` (redeem/unlock assembly). Verified against the real engine by `wallet/conformance/pqvault_conformance.rs` (t1-t6). Look for stack-discipline, push-only, clean-stack, and Path B timelock edge cases against the exact mainnet release.
4. The pipeline. `wallet/pipeline/*` (proposal source-of-truth, coordinator quorum checks) and `wallet/tn10/*` (spend builder with proof-matches-proposal guard). Look for any path where signed intent, proved journal, and broadcast outputs can diverge.
5. Recovery. `wallet/recovery/*` (Shamir over GF(256), per-roll derivation). Look for GF arithmetic errors, below-threshold leakage, and reuse.
6. The trust base (GUEST-SPEC.md Section 6 + SECURITY.md Section 3): RISC Zero 3.0.5 soundness, the rusty-kaspa v2.1.0 verifier, ml-dsa 0.1.1, SHA-256/BLAKE2b. Version pinning in VERSIONS.md.

## 3. Artifacts

| Artifact | Path |
|---|---|
| Threat model + verification-status matrix | docs/SECURITY.md |
| Defect register (opening brief) | docs/WALLET-CORE_v0.1.md |
| Formal binding + guest spec | docs/GUEST-SPEC.md |
| Recovery output binding | docs/PATH-B-OUTPUT-BINDING.md |
| v2 staging, veto and fee caps | docs/STAGING-BINDING.md |
| v2 guest and scripts | wallet/v2/ |
| Latest self-review register | docs/SECURITY-AUDIT-2026-10-25.md |
| Pinned versions | docs/VERSIONS.md |
| Guest source | wallet/guest-wallet/ |
| Wallet core + tests | wallet/pqvault.py, wallet/test_*.py |
| Engine conformance (real rusty-kaspa engine) | wallet/conformance/ |
| Pipeline (proposal/coordinator) | wallet/pipeline/ |
| Recovery (Shamir) | wallet/recovery/ |
| TN10 broker | wallet/tn10/ |
| Host drivers (prover, signer, binding) | prover/host/ (archival copies under wallet/host-driver/) |

## 4. How to reproduce

- Python suite (stdlib, no deps): `make test` (397 tests on the development tree, measured 3 November 2026).
- Engine conformance: see `make conformance` / TESTING.md (68 of 68 on rusty-kaspa v2.1.0, including a real 2-of-3 receipt spent via Path A end to end).
- Real proof pipeline: keygen -> proposal -> `sign_proposal` (offline signer) -> coordinator -> `prove_proposal` -> broker. Dev-mode logic check is instant; a real 2-of-3 proof is ~20 min on an M1 Max.

## 5. What is proven vs owed (do not take on trust)

Shown by test: the binding is byte-exact, and its injectivity is tested by unit and property tests; a real receipt spends via Path A against the real engine (t5); the quorum guards hold (guest + dev-mode with real signatures); Path B works with all negatives failing; the compute budget is measured (2,500 CBU, t6).

Owed: a real offline key ceremony; ML-DSA capable hardware. Verifier stability (RT-02) has no answer from Kaspa core and is held as a monitored risk. TN10 evidence: docs/ANCHOR-TN10-RESULT.md and results/.

## 6. Known limitations and non-goals

- Test keys only in all automated flows; the signer's `keygen` is explicitly throwaway. Real policy keys are generated offline (out of scope for the software).
- Pinned to RISC Zero 3.0.5 and rusty-kaspa v2.1.0; must be re-confirmed against the exact mainnet release before mainnet (VERSIONS.md).
- The guest image ID is part of every vault address; freeze it before any use with value and never rebuild the frozen guest with a different toolchain.
- KasSigner-derived code: none vendored. The Kaspa address codec was reimplemented and verified against canonical rusty-kaspa vectors (PROVENANCE.md).

## Multi-asset addendum (24 Oct 2026)

A reviewer should re-check:

1. Journal scheme 0x03 (wallet/ma_journal.py, pqvault.ma_journal_reconstruction_fragment, guest layout 3) injectivity and byte agreement across Python / Rust host / guest.
2. Final KCC-20 state encoding (wallet/kcc20.py) against kcc-0020 conformance vectors.
3. Guest blake2b delivery SPK reconstruction (AUD-08) vs Python tests in test_extras.py.
4. Review-hash binding (AUD-02): message_to_sign = pq-review-v1 || SHA256(journal) || review_digest.
5. Pre-broadcast gate (wallet/gate.py) and network policy (wallet/network.py).
6. Backup format pq-backup-v2 (wallet/backup.py) KDF, AEAD and HMAC fallback; v1 read path.
7. Register: docs/SECURITY-AUDIT-2026-10-24.md.

