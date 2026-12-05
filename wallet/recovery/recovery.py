#!/usr/bin/env python3
"""Path B recovery secret lifecycle: per-roll derivation + hash + Shamir split.

The vault's Path B is a timelocked SHA-256 hash-preimage spend. The preimage
is a 32-byte bearer secret, rotated every vault roll (per-roll derivation from
a master recovery seed) and, for institutions, Shamir-split among directors.
Once a roll's preimage is used (or the roll is abandoned) it is burned; the
next roll uses a fresh one.

  recovery_preimage(seed, roll)  -> 32-byte Path B preimage for that roll
  recovery_hash(seed, roll)      -> SHA-256(preimage), the redeem's target
  split/combine (via shamir)     -> distribute the preimage offline

The seed itself is a high-entropy master secret held offline; it is NOT stored
with the vault software. This module never generates or persists the seed.

Copyright (c) 2026 KiiLabs.
"""
import hashlib

from wallet.recovery import shamir


def recovery_preimage(seed, roll_index):
    """Deterministic 32-byte Path B preimage for `roll_index` under `seed`.
    Domain-separated so preimages across rolls are independent."""
    if len(seed) < 16:
        raise ValueError("recovery seed too short (>= 16 bytes)")
    return hashlib.sha256(b"kaspa-pq-vault/pathB/v1" + seed
                          + roll_index.to_bytes(8, "big")).digest()


def recovery_hash(seed, roll_index):
    """SHA-256(preimage): the value baked into the redeem's Path B (matches
    pqvault VaultParams.recovery_hash)."""
    return hashlib.sha256(recovery_preimage(seed, roll_index)).digest()


def split_preimage(seed, roll_index, k, n, rng=None):
    return shamir.split(recovery_preimage(seed, roll_index), k, n, rng=rng)


def combine_preimage(shares):
    return shamir.combine(shares)
