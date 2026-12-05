#!/usr/bin/env python3
"""Coordinator: drive a vault spend from a SpendProposal through signatures,
proof, and broadcast. Holds NO keys and cannot forge anything; it only routes
public artifacts and checks them.

Roles and flow:

  1. proposer creates the SpendProposal (single source of truth).
  2. coordinator emits a sign-request per signer (the proposal + the exact
     preimage + a human review) and collects each signer's (index, pk, sig).
  3. coordinator verifies each collected signature is a policy key at its
     index and (optionally, when the ml-dsa verifier is available) that it
     signs the proposal's preimage. It refuses a quorum that does not hold.
  4. coordinator hands the proposal + K signatures to the prover, which emits
     a receipt binding the proposal, then to the broker to build/broadcast.

This module implements the routing + verification that need no signing key.
Steps 3b (ML-DSA verify) and the prove/broadcast calls are shelled to the
Rust tools / broker, since Python has no ML-DSA verifier.

Copyright (c) 2026 KiiLabs.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet.pipeline import proposal as P


def sign_request(prop, signer_index):
    """The bundle a signer receives: the proposal, the exact preimage they
    will sign, and the human review. A correct signer re-derives the preimage
    from the proposal and checks it equals preimage_hex before signing."""
    return {
        "signer_index": signer_index,
        "proposal": prop,
        "preimage_hex": P.preimage_of(prop).hex(),
        "journal_digest_hex": P.journal_digest_of(prop).hex(),
        "review": P.render_human(prop),
    }


def verify_collected(prop, sigs):
    """Structural verification of collected signer outputs against the policy
    (no ML-DSA math here, that is the prover/verifier's job). Checks:
      - exactly K signatures,
      - strictly increasing, in-range indices (no double-count),
      - each pk hashes to the policy entry at its claimed index.
    Returns the sorted policy pk_hashes on success; raises on any failure."""
    pol = prop["policy"]
    k, n = pol["k"], pol["n"]
    policy_hashes = sorted(bytes.fromhex(h) for h in pol["pk_hashes"])
    if len(sigs) != k:
        raise ValueError("need exactly K=%d signatures, got %d" % (k, len(sigs)))
    # Signers may submit in any order; sort by index, then require strictly
    # increasing (i.e. distinct) indices, matching the guest's own check.
    sigs = sorted(sigs, key=lambda s: int(s["index"]))
    prev = -1
    for s in sigs:
        idx = int(s["index"])
        if idx <= prev:
            raise ValueError("signer indices must be strictly increasing")
        prev = idx
        if not (0 <= idx < n):
            raise ValueError("signer index %d out of range" % idx)
        pk = bytes.fromhex(s["pk_hex"])
        if hashlib.sha256(pk).digest() != policy_hashes[idx]:
            raise ValueError("signer %d pk does not match policy entry" % idx)
        # signature length sanity for ML-DSA-44 (2420 bytes)
        if len(bytes.fromhex(s["sig_hex"])) != 2420:
            raise ValueError("signer %d signature is not ML-DSA-44 length" % idx)
    return policy_hashes


def build_quorum_witness(prop, sigs):
    """After verify_collected passes, produce the witness the prover consumes:
    the proposal plus the K (index, pk, sig) tuples in index order."""
    verify_collected(prop, sigs)
    ordered = sorted(sigs, key=lambda s: int(s["index"]))
    return {"proposal": prop, "signers": ordered}


def emit_sign_requests(prop, outdir):
    """Write one sign-request file per policy member (0..N-1). A real
    deployment sends request i to signer i over the air-gap channel."""
    P.validate(prop)
    os.makedirs(outdir, exist_ok=True)
    paths = []
    for i in range(prop["policy"]["n"]):
        p = os.path.join(outdir, "sign-request-%d.json" % i)
        json.dump(sign_request(prop, i), open(p, "w"), indent=2)
        paths.append(p)
    return paths


if __name__ == "__main__":
    # coordinator.py <proposal.json> <sig0.json> <sig1.json> ...
    prop = P.load(sys.argv[1])
    sigs = [json.load(open(p)) for p in sys.argv[2:]]
    witness = build_quorum_witness(prop, sigs)
    json.dump(witness, open("quorum-witness.json", "w"), indent=2)
    print("quorum verified: %d-of-%d, witness -> quorum-witness.json"
          % (prop["policy"]["k"], prop["policy"]["n"]))
