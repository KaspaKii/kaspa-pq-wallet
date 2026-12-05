#!/usr/bin/env python3
"""TN10 live-spend prep under KiiLabs brand (unsigned, unbroadcast).

Writes a filled checklist and policy snapshot an operator uses for the first
live Path A spend. Never holds keys.

    python3 -m wallet.tn10.prep_live --policy policies/energy-desk-default.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from wallet.brand import AUTHOR_ORG, PRODUCT_NAME
from wallet.network import Policy
from wallet.freeze_audit import freeze

OUT = "tn10-live-prep"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", default="policies/energy-desk-default.json")
    ap.add_argument("--network", default="testnet-10")
    a = ap.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    pol = Policy.load(a.policy)
    rows, missing, freeze_dir = freeze(out_dir=os.path.join(OUT, "audit-freeze"))
    plan = {
        "brand": AUTHOR_ORG,
        "product": PRODUCT_NAME,
        "network": a.network,
        "policy_file": a.policy,
        "policy_network": pol.network,
        "mainnet_enabled": pol.mainnet_enabled,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checklist": [
            "guest rebuild + record image id (VERSIONS.md)",
            "engine conformance: pqvault + token_spend_conformance",
            "pq auth unlock",
            "fund v1 vault on TN10 (owner faucet)",
            "pq vault spend / token_runbook build -> spend.json",
            "pq review spend.json",
            "K-of-N sign message_to_sign",
            "prove (dev then real)",
            "pq gate --network %s" % a.network,
            "owner broadcast + mark-done",
            "pq drill && pq status --security",
        ],
        "audit_freeze_files": len(rows),
        "audit_freeze_missing": missing,
    }
    path = os.path.join(OUT, "live-plan.json")
    with open(path, "w") as f:
        json.dump(plan, f, indent=2, sort_keys=True)
    print("wrote %s" % path)
    print("audit freeze: %d files -> %s" % (len(rows), freeze_dir))
    if missing:
        print("missing from freeze:", missing)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
