#!/usr/bin/env python3
"""UTXO compounding.

Consolidates fragmented standard KAS UTXOs into one output with a bounded
input count, local mass/fee, and no sign path (the caller signs). Never
touches covenant or token UTXOs.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

from wallet.broadcast import require_sighash_all
from wallet.pqvault import gate_spend, spk_to_bytes
from wallet.review import format_spend_review, review_digest, signed_message

MAX_COMPOUND_INPUTS = 80  # chosen bound on inputs per compound
CHANGE_FLOOR_SOMPI = 100_000_000  # 1 KAS


class CompoundRefuse(ValueError):
    code = "COMPOUND_REFUSE"


def select_compoundable(utxos, max_inputs=MAX_COMPOUND_INPUTS):
    """Largest-first, skip coinbase-immature and non-positive."""
    good = [u for u in utxos
            if int(u.get("amount", 0)) > 0 and not u.get("is_coinbase")]
    good.sort(key=lambda u: int(u["amount"]), reverse=True)
    return good[:max(int(max_inputs), 1)]


def build_compound(utxos, dest_spk: bytes, fee_sompi: int,
                   compute_budget=0, max_inputs=MAX_COMPOUND_INPUTS):
    """Self-transfer consolidating UTXOs to dest_spk.

    Ordinary key-owned inputs need no zk budget. Returns (tx, meta).
    Does not sign. Requires SIGHASH_ALL on every input.
    """
    require_sighash_all(0x01)
    picked = select_compoundable(utxos, max_inputs=max_inputs)
    if len(picked) < 2:
        raise CompoundRefuse("need at least 2 compoundable UTXOs")
    total_in = sum(int(u["amount"]) for u in picked)
    fee_sompi = int(fee_sompi)
    if fee_sompi <= 0:
        raise CompoundRefuse("fee must be positive")
    out_val = total_in - fee_sompi
    if out_val < CHANGE_FLOOR_SOMPI:
        raise CompoundRefuse(
            "compounded output %d below floor %d; add UTXOs or lower fee"
            % (out_val, CHANGE_FLOOR_SOMPI))
    inputs = [{
        "previousOutpoint": {"transactionId": u["transactionId"],
                             "index": int(u["index"])},
        "signatureScript": "",
        "sequence": 0,
        "sigOpCount": 0,
        "computeBudget": int(compute_budget),
        "verboseData": None,
    } for u in picked]
    spk_hex = spk_to_bytes(0, dest_spk).hex()
    tx = {
        "version": 1,
        "inputs": inputs,
        "outputs": [{"value": out_val, "scriptPublicKey": spk_hex,
                     "covenant": None, "verboseData": None}],
        "lockTime": 0,
        "subnetworkId": "0000000000000000000000000000000000000000",
        "gas": 0, "payload": "", "mass": 0, "verboseData": None,
    }
    masses, min_fee = gate_spend(
        1,
        [(0, 0, int(u["amount"])) for u in picked],
        [(len(dest_spk), out_val)],
        fee_sompi,
        budget_units=compute_budget)
    rtext = format_spend_review(
        vault="compound", address=dest_spk.hex(), network="local",
        amount_sompi=total_in, fee_sompi=fee_sompi,
        outputs=[{"amount": out_val, "spk": dest_spk.hex()}],
        memo="compound %d inputs" % len(picked))
    jp = bytes.fromhex("00") + dest_spk  # domain-separated stand-in
    meta = {
        "inputs": len(picked),
        "total_in": total_in,
        "out": out_val,
        "fee_sompi": fee_sompi,
        "min_relay_fee_sompi": min_fee,
        "masses": masses,
        "review_text": rtext,
        "review_digest": review_digest(rtext).hex(),
        "message_to_sign": signed_message(jp, rtext).hex(),
    }
    return tx, meta
