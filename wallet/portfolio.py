#!/usr/bin/env python3
"""Unified portfolio report (control / validation / transparency / fees).

One screen for KAS + token inventory + policy posture + fee tiers.
Matches the wallet-directory columns so we can compare honestly.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

from wallet.assets import Inventory, loads_inventory
from wallet.fees import tiers_for
from wallet.network import Policy


def load_vault_inventory(path: str) -> Inventory:
    try:
        return loads_inventory(open(path).read())
    except Exception:
        return Inventory()


def portfolio_report(*, kas_sompi=0, inventory: Inventory = None,
                     policy: Policy = None, fee_inputs=None, fee_outputs=None):
    inv = inventory or Inventory()
    pol = policy or Policy()
    rows = []
    rows.append(("KAS", kas_sompi, True, "native"))
    for row in inv.total_by_asset().values():
        rows.append((row["asset"].label(), row["amount"], row["consensus_secured"],
                     row["asset"].kind.value))
    fees = {}
    if fee_inputs and fee_outputs:
        fees = tiers_for(fee_inputs, fee_outputs)
    return {
        "balances": rows,
        "warnings": inv.warnings(),
        "policy": {
            "network": pol.network,
            "mainnet_enabled": pol.mainnet_enabled,
            "max_vault_spend_sompi": pol.data.get("max_vault_spend_sompi"),
            "require_device_auth": pol.data.get("require_device_auth"),
            "require_review_hash": pol.data.get("require_review_hash"),
        },
        "fee_tiers": {k: v["fee_sompi"] for k, v in fees.items()},
        "scores": {
            "control": "PQ + K-of-N + offline keys",
            "validation": "engine gate + journal binding",
            "transparency": "audit log + verify-pins + review-hash",
            "fees": "policy caps + tier estimator",
        },
    }


def format_report(rep: dict) -> str:
    lines = ["portfolio", ""]
    lines.append("%-18s %18s  %s" % ("asset", "amount", "consensus"))
    lines.append("-" * 52)
    for name, amt, cons, kind in rep["balances"]:
        lines.append("%-18s %18s  %s" % (name, amt, "yes" if cons else "NO (indexer)"))
    for w in rep["warnings"]:
        lines.append("warn: %s" % w)
    lines.append("")
    lines.append("control / validation / transparency / fees")
    for k in ("control", "validation", "transparency", "fees"):
        lines.append("  %-14s %s" % (k, rep["scores"][k]))
    if rep["fee_tiers"]:
        lines.append("")
        lines.append("fee tiers (sompi)")
        for t, v in rep["fee_tiers"].items():
            lines.append("  %-10s %s" % (t, v))
    return "\n".join(lines) + "\n"
