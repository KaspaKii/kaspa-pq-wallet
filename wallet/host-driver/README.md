# Host-driver sources (archival)

Archival copies, kept for reference. The sources that build, with the guests
they drive, are in the prover workspace (`prover/host/src/`). Where the two
differ, the prover workspace is current.

- binding.rs        canonical 161-byte preimage + SpendProposal schema (Rust)
- sign_proposal.rs  offline ML-DSA-44 signer + test keygen
- prove_proposal.rs prover: bind a proposal + collected signatures -> receipt
- prove_wallet.rs   original demo prover (synthetic context)
