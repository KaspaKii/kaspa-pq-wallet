# Pinned Versions

The vault's on-chain safety depends on the proving stack and the consensus
verifier matching exactly. These are the pinned versions; do not bump without
re-running the full conformance suite and re-pinning the guest image ID.

| Component | Pin | Why |
|---|---|---|
| RISC Zero (r0vm + guest toolchain) | 3.0.5 | The version the Toccata in-consensus tag-0x21 verifier accepts. Our receipts and the pinned verifier use 3.0.5. The host resolves r0vm through rzup by its own crate version, so a newer rzup default does not leak in. |
| Vault guest build | Docker `risczero/risc0-guest-builder:r0.1.91.1` | Pinned in `prover/methods/build.rs` for both vault guests, so the image ID is reproducible from source. risc0-build 3.0.5's default tag (r0.1.88.0) ships rustc 1.88, below the locked set's floor (ruint 1.18 needs 1.90). Builds are `--locked`. |
| rusty-kaspa (engine / verifier) | v2.1.0 (commit 01b532e8) | The release running on mainnet (kaspad 2.1.0 measured 2026-10-06). Full conformance green on 2026-11-03: 68 of 68, including August real receipts end to end, so tag-0x21 did not drift from v2.0.0. v2.1.0 removed `EngineFlags.covenants_enabled` (always on) and meters scripts only when the caller passes a limit; the suite applies the limit as consensus does. Previous pin: v2.0.0 (90dbf07). |
| ml-dsa (RustCrypto) | 0.1.1 | FIPS-204 ML-DSA-44, pure Rust, no_std-capable guest verify. |
| sha2 | 0.10 | pk hashing, journal fields, Path B (host side). |
| Guest image ID (PQ_WALLET_GUEST_ID) | see wallet/guest-wallet/IMAGE_ID.txt (v1) and wallet/v2/GUEST_V2_IMAGE_ID.txt (v2) | Changes on ANY guest source or toolchain change; re-pin and re-derive vault scripts after every guest edit; freeze before any use with value. |

## Rules

1. The receipt's RISC Zero version and the mainnet rusty-kaspa verifier version must be compatible, or spends are rejected (control-id / verifier mismatch). Confirm against the exact release running on mainnet before any mainnet activity (RT-02).
2. Re-run the full conformance suite (`make conformance RK=<checkout>`, CI job `conformance`) after any version bump; a green run against the exact mainnet release is a release gate.
3. The guest image ID is part of the vault's redeem script (Path A pushes it). Any guest change re-pins the ID and changes every vault address. Freeze the ID before any use with value and never rebuild the frozen guest with a different toolchain.

## Verifier drift (RT-02)

Receipts must verify years after they are proved. No deprecation or stability policy for tag-0x21 semantics has been obtained from Kaspa core. It is held as a monitored risk: run the conformance suite on every rusty-kaspa release. Path B (timelocked recovery) is the hedge: verifier drift degrades Path A to a delay bounded by the recovery horizon, not a loss, provided the recovery secret is intact (asserted). The standing drift tripwire is t5 and the anchor tests: real receipts proved in August 2026 under v2.0.0 still verify, metered, under v2.1.0.
