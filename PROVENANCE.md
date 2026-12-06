# Provenance

This file exists so that anyone reviewing or relicensing this work can
establish where every part of it came from. It matters more than usual here
because the codebase reimplements several things that already exist in other
projects under licences we deliberately did not want to inherit.

## Authorship and copyright

Copyright 2026 KiiLabs. Licensed under Apache-2.0.

The work was specified, directed and reviewed by the copyright holder
(asserted) and implemented from published specifications.

## Reimplementations from specifications

Four things here duplicate functionality that exists elsewhere. In each case
the algorithm is defined by a specification or by canonical consensus code,
and it was reimplemented from that definition rather than adapted from another
implementation, with the intent that this codebase's licensing is independent.
No formal two-team clean-room procedure was documented and no legal review of
that intent has been made (asserted).

**`wallet/kaspa_address.py`**: Kaspa's bech32m-style address codec. Written
from the canonical definition in rusty-kaspa's `crypto/addresses` crate
(charset, polymod generators, 5/8-bit conversion) and verified against that
crate's own published test vectors. The KasSigner project (GPL-3.0)
was consulted as a pointer to this encoding; no code from it is present
(asserted).

**`wallet/tn10/sighash.py`**: Kaspa transaction signature hashing. Written
from `consensus/core/src/hashing/sighash.rs` and pinned byte-exact against it
for both transaction versions by `wallet/conformance/sighash_conformance.rs`.

**`wallet/pqvault.py` mass and fee model**: written from
`consensus/core/src/mass/mod.rs`, including the KIP-9 storage mass formula,
and pinned against the real functions by the same conformance suite across
both formula paths.

**`wallet/tn10/keytool.py`**: secp256k1 and BIP340, standard library only, so
that a key can be generated on a machine that has never had a package manager
pointed at it. Verified byte-identical to libsecp256k1 on the BIP340 vectors
and on signature output. The library is used in preference when installed; the
pure implementation is a fallback and is not constant time, which the tool
says out loud.

## Third-party dependencies

The wallet vendors no third-party source except one compiled artifact, the
KCC-20 template described below the table. The prover's `anchor` module is
copied from the MIT-licensed `kcp-pq-anchor` crate (see `prover/README.md`). These are the projects this
software depends on or is verified against.

| Project | Role | Licence |
|---|---|---|
| rusty-kaspa | Consensus, script engine, mass model. Verified against, not vendored. | ISC |
| RISC Zero zkVM | Proving system and the consensus verifier's pinned crates | Apache-2.0 |
| SilverScript | KCC-20 template (one compiled artifact, above); the leader unlock and state encoding were checked against `silverscript-abi` | ISC |
| `ml-dsa` (Rust) | FIPS 204 ML-DSA-44 in the guest | Apache-2.0 / MIT |
| `blake2` (Rust) | blake2b-256 for the Kaspa P2SH the guest rebuilds | Apache-2.0 / MIT |
| `coincurve` (Python, optional) | libsecp256k1 bindings for signing | MIT |
| `websockets` (Python) | wRPC transport | BSD-3-Clause |

The KCC-20 template the token spend pins,
`wallet/tokens/kcc20-legacy-silverscript-v1.0.0.json`, is the SilverScript
compiler's output for its `kcc20.sil` example (silverscript v1.0.0, commit
3ed973335b59269293564805cc2c58a14595ec03), Copyright 2026 Kaspa Developers,
included under the ISC License in `wallet/tokens/LICENSE-silverscript`.

The Python wallet core has no required third-party dependencies. That is a
deliberate property, not an accident: it is what allows key generation and
recovery to happen on an airgapped machine with nothing installed.

## Standards and specifications implemented

- FIPS 204 (ML-DSA), NIST
- BIP340 (Schnorr signatures for secp256k1)
- KIP-9 (Kaspa storage mass)
- KIP-10 (Kaspa transaction introspection opcodes)
- KIP-16 (Kaspa zk precompile, tag 0x21 for RISC Zero succinct receipts)

## Test vectors and evidence

All on-chain evidence is Kaspa testnet-10 and is listed with transaction ids
in `docs/ANCHOR-TN10-RESULT.md`. Testnet evidence is perishable: testnets
reset, and every claim in that document must be re-established against the
exact release running on mainnet before any mainnet use.
