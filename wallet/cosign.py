#!/usr/bin/env python3
"""Funding-input-only co-sign requests.

The design assumes that a signing wallet handed an input with no script may
sign it on its own, and may overwrite signatures already listed (asserted
assumption). So every input is either listed with signType All or scripted
*before* the signing call.

This module builds those requests and verifies the result. It never holds keys.

Rules:
  1. List EVERY input the wallet key will sign: signType All only (0x01).
  2. Script every input the wallet does NOT sign before the call (no fallback).
  3. Prefer bare-signature mode (no scriptHex) when the wallet returns a
     signature push we rewrap ourselves.
  4. After signing: every listed input has a signature; no listed signature
     was replaced; non-listed inputs are byte-identical.
  5. Unknown covenants: refuse unless the template is pinned.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

import json

from wallet.broadcast import SIGHASH_ALL, require_sighash_all
from wallet.pins import TemplatePins

SIGN_TYPE_ALL = "All"


class CosignRefuse(ValueError):
    code = "COSIGN_REFUSE"


def build_kastle_signtx_request(network: str, tx: dict, sign_indexes,
                                funding_only=True) -> dict:
    """Unsigned request for Kastle signTx.

    sign_indexes: iterable of input indexes the wallet key owns and must sign.
    Every index must be listed; we refuse to leave an unlisted unscripted
    input, which a signing wallet could sign on its own.
    """
    if network not in ("mainnet", "testnet-10"):
        raise CosignRefuse("unsupported network %r" % network)
    inputs = tx.get("inputs") or []
    if not inputs:
        raise CosignRefuse("transaction has no inputs")
    sign_indexes = [int(i) for i in sign_indexes]
    if not sign_indexes:
        raise CosignRefuse("no sign indexes; funding-input-only needs at least one")
    seen = set()
    for i in sign_indexes:
        if i in seen:
            raise CosignRefuse("duplicate sign index %d" % i)
        seen.add(i)
        if i < 0 or i >= len(inputs):
            raise CosignRefuse("sign index %d out of range" % i)

    # Every input must either be listed for All or already scripted.
    for idx, inp in enumerate(inputs):
        script = inp.get("signatureScript") or ""
        scripted = bool(script) and script not in ("", "00")
        if idx in seen:
            if scripted:
                # never ask a wallet to sign over a script that is already there
                raise CosignRefuse(
                    "input %d is listed for signing but already scripted "
                    "(prevents fallback overwrite)" % idx)
        else:
            if not scripted:
                raise CosignRefuse(
                    "input %d is unscripted and not listed; a signing wallet "
                    "could sign it on its own" % idx)

    options = [{"inputIndex": i, "signType": SIGN_TYPE_ALL} for i in sign_indexes]
    for o in options:
        require_sighash_all(SIGHASH_ALL)

    req = {
        "method": "signTx",
        "network": network,
        "tx": tx,
        "options": options,
        "mode": "bare",  # no scriptHex: return signature push only
        "funding_only": bool(funding_only),
        "note": "sign only listed funding inputs; covenants spend by script",
    }
    return req


def verify_sign_result(tx_before: dict, tx_after: dict, sign_indexes) -> dict:
    """After the wallet returns: no fallback rewrite, every listed input signed."""
    ins0 = tx_before.get("inputs") or []
    ins1 = tx_after.get("inputs") or []
    if len(ins0) != len(ins1):
        raise CosignRefuse("input count changed")
    sign_indexes = [int(i) for i in sign_indexes]
    listed = set(sign_indexes)
    for idx, (a, b) in enumerate(zip(ins0, ins1)):
        sa = a.get("signatureScript") or ""
        sb = b.get("signatureScript") or ""
        if idx in listed:
            if not sb:
                raise CosignRefuse("listed input %d has no signature after sign" % idx)
            if sa and sa != sb and sa not in ("", "00"):
                raise CosignRefuse(
                    "listed input %d signature was overwritten (fallback re-sign)" % idx)
        else:
            if sa != sb:
                raise CosignRefuse(
                    "unlisted input %d was modified (fallback re-sign)" % idx)
    # outputs must be identical
    if json.dumps(tx_before.get("outputs"), sort_keys=True) != json.dumps(
            tx_after.get("outputs"), sort_keys=True):
        raise CosignRefuse("outputs changed during sign")
    return {"ok": True, "signed": sorted(listed)}


def refuse_unknown_covenant(template_hash_hex: str, pins: TemplatePins,
                            shape="final"):
    """Generic covenants are refused unless pinned."""
    if not template_hash_hex:
        raise CosignRefuse("covenant template hash required")
    try:
        pins.require_pinned(shape, template_hash_hex)
    except Exception as e:
        raise CosignRefuse("unknown covenant refused: %s" % e)
