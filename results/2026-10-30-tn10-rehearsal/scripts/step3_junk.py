#!/usr/bin/env python3
"""Step 3, attribution check for the merged-spend rejection, no proof needed.

The first merged attempt (step3-pathA-attempt1.json) was refused by the node for
compute and transient mass, before any script ran: the second input carried a
full ~223 KB Path A unlock and declared a zk compute budget. That says nothing
about the single-input check. Path A's first operation is the check
(`OpTxInputCount 1 OpNumEqualVerify`), so a witness of just the selector and the
redeem script reaches it, and a small second input keeps the mass inside limits.

  J1: one input, selector + redeem only    -> passes the count check, fails later
  J2: two inputs, selector + redeem each   -> fails AT the count check

Neither can be accepted: neither carries a proof. The pair shows that the node
reaches the script and that a second input changes where it fails. The
real-proof version (step3_merged_real.py) is the direct test.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rh                                                    # noqa: E402
from rh import pv, connect, fetch_utxos                      # noqa: E402
from wallet import cli                                       # noqa: E402
from wallet.tn10.vault_params import params_from             # noqa: E402
from wallet.tn10 import sighash as sh                        # noqa: E402


def inp(u, unlock, budget):
    return {"previousOutpoint": {"transactionId": u["txid"].hex(), "index": u["index"]},
            "signatureScript": unlock.hex(), "sequence": 0, "sigOpCount": 0,
            "computeBudget": budget, "verboseData": None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vault", required=True)
    ap.add_argument("--out", default="step3-merged-junk.json")
    a = ap.parse_args()
    name, path, d = cli.find_vault(a.vault)
    redeem = pv.redeem_script(params_from(d))
    junk = bytes([pv.OP_1]) + pv.push_data(redeem)
    _, _, my_addr = cli.funding_wallet()
    from wallet.kaspa_address import address_to_script_pubkey
    o_ver, o_spk = address_to_script_pubkey(my_addr)
    ws = connect(rh.NODE)
    record = {"step": "3: merged-spend attribution (junk witness pair)", "vault": d["address"],
              "witness": "selector OP_1 + redeem only (%d B), compute budget 10 per input" % len(junk),
              "cases": []}
    try:
        us = fetch_utxos(ws, d["address"])
        if len(us) < 2:
            raise SystemExit("need two vault UTXOs, found %d" % len(us))
        u0, u1 = us[0], us[1]
        spent = [(d["address"], u["txid"].hex(), u["index"]) for u in (u0, u1)]
        out = lambda v: [{"value": v, "scriptPublicKey": sh.spk_to_rpc(o_ver, o_spk),
                          "verboseData": None, "covenant": None}]

        def tx(inputs, value):
            return {"version": 1, "inputs": inputs, "outputs": out(value), "lockTime": 0,
                    "subnetworkId": "00" * 20, "gas": 0, "payload": "", "mass": 0,
                    "verboseData": None}
        t1 = tx([inp(u0, junk, 10)], u0["amount"] - 10_000_000)
        rec = rh.submit(ws, t1, "J1. one input, selector + redeem only", "rejected")
        rec.update(rh.model_of(t1, [u0["amount"]], [len(u0["spk_script"])]))
        rh.still_unspent(ws, rec, spent)
        record["cases"].append(rec)
        t2 = tx([inp(u0, junk, 10), inp(u1, junk, 10)], u0["amount"] + u1["amount"] - 10_000_000)
        rec = rh.submit(ws, t2, "J2. two inputs, selector + redeem each", "rejected")
        rec.update(rh.model_of(t2, [u0["amount"], u1["amount"]],
                               [len(u0["spk_script"]), len(u1["spk_script"])]))
        rh.still_unspent(ws, rec, spent)
        record["cases"].append(rec)
    finally:
        ws.close()
    rh.write(a.out, record)


if __name__ == "__main__":
    main()
