#!/usr/bin/env python3
"""Broadcast safety: local binding digest check and sighash-all-only policy.

What is submitted must be what was reviewed and signed.
This module cannot reproduce consensus txids, so it binds a deterministic
local digest of the spend fields and refuses a submit whose binding does
not match what was reviewed and signed.

Partial sighash types leave parts of a transaction unsigned.
This module refuses anything but SIGHASH_ALL (0x01) on any co-sign path.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import hashlib
import struct

SIGHASH_ALL = 0x01
ALLOWED_SIGHASH = frozenset({SIGHASH_ALL})


class SighashRefuse(ValueError):
    code = "SIGHASH_NOT_ALL"


class BroadcastMismatch(ValueError):
    code = "TXID_MISMATCH"


def require_sighash_all(sighash_type: int):
    if int(sighash_type) not in ALLOWED_SIGHASH:
        raise SighashRefuse(
            "only SIGHASH_ALL (0x01) is allowed; got 0x%02x" % (int(sighash_type) & 0xFF))


def tx_binding_digest(tx: dict) -> str:
    """Deterministic local binding digest of the spend fields.

    Not a consensus txid. Used so a gateway cannot silently swap outputs,
    values, or scripts after review.
    """
    h = hashlib.sha256()
    h.update(b"pq-tx-bind-v1")
    h.update(struct.pack("<I", int(tx.get("version", 1))))
    ins = tx.get("inputs") or []
    h.update(struct.pack("<I", len(ins)))
    for i in ins:
        op = i.get("previousOutpoint") or {}
        tid = op.get("transactionId", "00" * 32)
        if isinstance(tid, str):
            tid = bytes.fromhex(tid)
        h.update(tid)
        h.update(struct.pack("<I", int(op.get("index", 0))))
        h.update(struct.pack("<Q", int(i.get("sequence", 0))))
    outs = tx.get("outputs") or []
    h.update(struct.pack("<I", len(outs)))
    for o in outs:
        h.update(struct.pack("<Q", int(o.get("value", 0))))
        spk = o.get("scriptPublicKey") or ""
        if isinstance(spk, str):
            spk = bytes.fromhex(spk) if spk else b""
        h.update(struct.pack("<I", len(spk)))
        h.update(spk)
        cov = o.get("covenant")
        h.update(b"\x01" if cov else b"\x00")
        if isinstance(cov, dict):
            # A covenant binding is signed and enforced, so it is bound here
            # in full: which input authorizes the output, under which id.
            h.update(struct.pack("<H", int(cov.get("authorizingInput", 0))))
            h.update(bytes.fromhex(cov.get("covenantId", "")))
    h.update(struct.pack("<Q", int(tx.get("lockTime", 0))))
    payload = tx.get("payload") or ""
    if isinstance(payload, str):
        payload = bytes.fromhex(payload) if payload else b""
    h.update(struct.pack("<I", len(payload)))
    h.update(payload)
    return h.hexdigest()


# Back-compat name
kaspa_txid = tx_binding_digest


def verify_broadcast(tx: dict, reported_txid: str,
                     expected_binding: str = None,
                     allow_divergent_consensus_id: bool = False) -> str:
    """Refuse a submit whose binding does not match the reviewed spend.

    - `expected_binding` (from the signed meta) MUST match `tx_binding_digest(tx)`
      when provided. If omitted, the function still computes the digest and
      requires a non-empty 64-hex `reported_txid`.
    - `reported_txid` is the node's consensus id. It is not recomputed here.
      When it differs from the local binding digest (expected), the caller
      must pass `allow_divergent_consensus_id=True` after a visual check.
      That flag does NOT skip the binding check.
    """
    local = tx_binding_digest(tx)
    if expected_binding is not None:
        if expected_binding.lower() != local.lower():
            raise BroadcastMismatch(
                "transaction binding does not match the reviewed spend")
    if not reported_txid:
        raise BroadcastMismatch("node returned no transaction id")
    if len(reported_txid) < 64:
        raise BroadcastMismatch("reported txid is not a 64-hex id: %r" % (reported_txid,))
    try:
        bytes.fromhex(reported_txid)
    except ValueError:
        raise BroadcastMismatch("reported txid is not hex")
    if (reported_txid.lower() != local.lower()
            and not allow_divergent_consensus_id):
        raise BroadcastMismatch(
            "reported txid differs from the local binding digest; "
            "pass allow_divergent_consensus_id=True only after visual check")
    return local
