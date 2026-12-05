#!/usr/bin/env python3
"""Step 3, repeat of the merged case with a second input small enough to reach the script.

The first attempt (step3_spend.py, record step3-pathA-attempt1.json) gave input 1 a
full 223 KB unlock and a zk compute budget, so the node refused it for compute and
transient mass before any script ran. Here input 1 is the second vault UTXO with a
witness of just the selector and the redeem script, and a compute budget of 10:

  1. the merged two-input spend (expect rejected): input 0 carries a real receipt
     for ITS outpoint and the outputs the receipt authorizes; input 1's value goes
     to fee. Mass stays inside the limits, so the node runs the scripts.
  2. the same receipt, one input, the honest spend (expect accepted): the control.

The merged case goes first: afterwards its outpoint no longer exists.

  python3 results/2026-10-30-tn10-rehearsal/scripts/step3_spend.py \
      --vault <name> --export <proof-export dir>

Copyright (c) 2026 KiiLabs.
"""
import argparse
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rh                                                    # noqa: E402
from rh import pv, connect, fetch_utxos, kas                 # noqa: E402
from wallet import cli                                       # noqa: E402
from wallet.tn10 import build_spend as bs                    # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vault", required=True)
    ap.add_argument("--export", required=True)
    ap.add_argument("--out", default="step3-merged-real.json")
    a = ap.parse_args()

    name, path, d = cli.find_vault(a.vault)
    params, ctx = bs.build_vault_params_from_descriptor(a.export, d)
    vault = d["address"]
    ws = connect(rh.NODE)
    record = {"step": "3: merged spend retest with a real receipt", "vault_address": vault,
              "descriptor_flags": {"path_a_single_input": d.get("path_a_single_input"),
                                   "recovery_address": d.get("recovery_address"),
                                   "recovery_max_fee": d.get("recovery_max_fee")},
              "cases": []}
    try:
        us = fetch_utxos(ws, vault)
        if len(us) < 2:
            raise SystemExit("need two UTXOs at the vault, found %d" % len(us))
        u0, u1 = us[0], us[1]
        if u0["txid"].hex() != ctx["txid_hex"] or u0["index"] != ctx["outpoint_index"]:
            raise SystemExit("the proof binds %s:%d, which is not the largest UTXO now"
                             % (ctx["txid_hex"], ctx["outpoint_index"]))
        spent0 = (vault, u0["txid"].hex(), u0["index"])
        spent1 = (vault, u1["txid"].hex(), u1["index"])
        record["utxo0"] = {"outpoint": "%s:%d" % spent0[1:], "amount_sompi": u0["amount"]}
        record["utxo1"] = {"outpoint": "%s:%d" % spent1[1:], "amount_sompi": u1["amount"]}

        honest, meta = bs.build_spend_tx(a.export, params, ctx, utxo_amount=u0["amount"])
        m = meta["masses"]
        print("honest spend: fee %d (min relay %d), sig %d B; mass size %d, compute %d, "
              "transient %d, storage %d"
              % (meta["fee_sompi"], meta["min_relay_fee_sompi"], meta["sig_script_bytes"],
                 m["size"], m["compute"], m["transient"], m["storage"]))

        # 1. merged: same outputs, a second input carrying the same unlock
        merged = copy.deepcopy(honest)
        redeem = pv.redeem_script(params)
        junk = bytes([pv.OP_1]) + pv.push_data(redeem)
        second = copy.deepcopy(honest["inputs"][0])
        second["previousOutpoint"] = {"transactionId": u1["txid"].hex(), "index": u1["index"]}
        second["signatureScript"] = junk.hex()
        second["computeBudget"] = 10
        merged["inputs"].append(second)
        fee_m = u0["amount"] + u1["amount"] - sum(o["value"] for o in merged["outputs"])
        mm = rh.masses_for(
            [(meta["sig_script_bytes"], len(u0["spk_script"]), u0["amount"]),
             (len(junk), len(u1["spk_script"]), u1["amount"])],
            [(len(bytes.fromhex(o["scriptPublicKey"][4:])), o["value"]) for o in honest["outputs"]],
            fee_m, meta["compute_budget"] + 10)
        rec = rh.submit(ws, merged, "1. merged two-input spend, real receipt on input 0, small witness on input 1",
                        "rejected")
        rec.update(fee_sompi=fee_m, **mm)
        rh.still_unspent(ws, rec, [spent0, spent1])
        record["cases"].append(rec)

        # 2. honest
        rec = rh.submit(ws, honest, "2. the same receipt, one input (control)", "accepted")
        rec.update(fee_sompi=meta["fee_sompi"],
                   model={"model": m, "model_min_fee": meta["min_relay_fee_sompi"]},
                   sig_script_bytes=meta["sig_script_bytes"], redeem_bytes=meta["redeem_bytes"],
                   compute_budget=meta["compute_budget"])
        if rec["result"] == "ACCEPTED":
            outs = [(o["scriptPublicKey"], i) for i, o in enumerate(honest["outputs"])]
            addr = cli.funding_wallet()[2]
            rh.confirm(ws, rec, [spent0], [(addr, rec["txid"], 0), (addr, rec["txid"], 1)])
            rec["second_utxo_untouched"] = rh.utxo_present(ws, vault, spent1[1], spent1[2])
        record["cases"].append(rec)
    finally:
        ws.close()
    record["all_as_expected"] = all(c["as_expected"] for c in record["cases"]) and \
        record["cases"][-1].get("confirmed_in_utxo_set", False)
    rh.write(a.out, record)


if __name__ == "__main__":
    main()
