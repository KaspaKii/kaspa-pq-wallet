#!/usr/bin/env python3
"""Fee estimator (economy / normal / priority).

Uses the same mass model as gate_spend so estimates match what we will pay.

Copyright (c) 2026 KiiLabs.
"""
from __future__ import annotations

from wallet.pqvault import min_relay_fee_sompi, transaction_masses

TIERS = {
    "economy": 1.0,
    "normal": 1.5,
    "priority": 3.0,
}


class FeeError(ValueError):
    code = "FEE"


def estimate_fee(inputs, outputs, tier="normal", budget_units=0) -> dict:
    """inputs: [(sig_len, spk_len, amount), ...]
    outputs: [(spk_len, amount), ...]
    """
    if tier not in TIERS:
        raise FeeError("unknown tier %r" % tier)
    masses = transaction_masses(1, inputs, outputs, budget_units=budget_units)
    min_fee = min_relay_fee_sompi(masses["fee_mass"])
    scaled = int(min_fee * TIERS[tier])
    return {
        "tier": tier,
        "multiplier": TIERS[tier],
        "min_relay_sompi": min_fee,
        "fee_sompi": scaled,
        "masses": masses,
    }


def tiers_for(inputs, outputs, budget_units=0) -> dict:
    return {t: estimate_fee(inputs, outputs, t, budget_units) for t in TIERS}
