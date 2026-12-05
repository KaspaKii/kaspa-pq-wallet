"""Shared helpers for the 30 October 2026 TN10 rehearsal.

Submit a transaction to the local node, record the node's exact answer, and
confirm an acceptance against the UTXO set (getUtxosByAddresses), not only the
submit response. Public data only: txids, masses, fees, sizes, node text.

Run from the wallet worktree root with the project venv:

    python3 results/2026-10-30-tn10-rehearsal/scripts/<script>.py ...

Copyright (c) 2026 KiiLabs.
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(OUT))
sys.path.insert(0, ROOT)

from wallet import pqvault as pv                                   # noqa: E402,F401
from wallet.tn10.broker import connect, _rpc                       # noqa: E402,F401
from wallet.tn10.fund import fetch_utxos, kas                      # noqa: E402,F401

NODE = os.environ.get("PQ_NODE", "ws://127.0.0.1:18210")
SOMPI = 100_000_000


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def daa(ws):
    return int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])


def tx_summary(tx):
    return {"inputs": [{"outpoint": "%s:%d" % (i["previousOutpoint"]["transactionId"],
                                               i["previousOutpoint"]["index"]),
                        "signature_script_bytes": len(i["signatureScript"]) // 2,
                        "compute_budget": i["computeBudget"]} for i in tx["inputs"]],
            "outputs": [{"value": o["value"]} for o in tx["outputs"]],
            "lock_time": tx["lockTime"]}


def masses_for(inputs, outputs, fee, budget):
    """The wallet's mass model (MODELLED). inputs: [(sig_script_len, spk_len,
    amount)], outputs: [(spk_len, amount)]. Never raises: a local gate refusal is
    recorded as text, since several cases here are meant to be refused."""
    try:
        m, min_fee = pv.gate_spend(1, inputs, outputs, fee, budget_units=budget)
        return {"model": m, "model_min_fee": min_fee, "model_gate": "pass"}
    except ValueError as e:
        return {"model_gate": "refused: %s" % e}


def utxo_present(ws, address, txid, index):
    return any(u["txid"].hex() == txid and u["index"] == index
               for u in fetch_utxos(ws, address))


def submit(ws, tx, label, expect):
    """Submit and record. expect is 'accepted' or 'rejected'."""
    rec = {"label": label, "expect": expect, "tx": tx_summary(tx), "at": now(),
           "daa_at_submit": daa(ws)}
    try:
        low = _rpc(ws, "getBlockDagInfo", {}).get("sink")
    except Exception:                                    # never let bookkeeping stop a submit
        low = None
    try:
        res = _rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
        txid = res.get("transactionId", res) if isinstance(res, dict) else res
        rec["result"] = "ACCEPTED"
        rec["txid"] = txid
        rec["_low_block"] = low
        try:
            e = _rpc(ws, "getMempoolEntry", {"transactionId": txid, "includeOrphanPool": True,
                                             "filterTransactionPool": True})
            rec["mempool_entry"] = {"fee": e.get("fee"),
                                    "mass": (e.get("transaction") or {}).get("mass")}
        except RuntimeError as ex:
            rec["mempool_entry"] = "gone before the query (already mined): %s" % ex
    except RuntimeError as e:
        rec["result"] = "REJECTED"
        rec["node_error"] = str(e)
    rec["as_expected"] = (rec["result"] == "ACCEPTED") == (expect == "accepted")
    print("%-9s %s%s" % (rec["result"], label,
                         "" if rec["as_expected"] else "   <-- NOT AS EXPECTED"))
    if rec["result"] == "REJECTED":
        print("          %s" % rec["node_error"][:600])
    return rec


def measured_mass(ws, rec):
    """Find the accepted transaction in the blocks after the sink recorded at
    submit time, and keep what the node reports about it (MEASURED). Bookkeeping
    only: any failure is recorded as text and never raised."""
    low = rec.pop("_low_block", None)
    try:
        if not low:
            raise ValueError("no sink recorded")
        for _ in range(20):
            r = _rpc(ws, "getBlocks", {"lowHash": low, "includeBlocks": True,
                                       "includeTransactions": True})
            for blk in r.get("blocks", []):
                for t in blk.get("transactions", []):
                    vd = t.get("verboseData") or {}
                    if vd.get("transactionId") == rec["txid"]:
                        rec["node_reported"] = {"mass": t.get("mass"),
                                                "verbose": {k: v for k, v in vd.items()
                                                            if k not in ("transactionId", "hash", "blockHash")}}
                        return
            time.sleep(1.0)
        rec["node_reported"] = "transaction not found in the blocks after submit"
    except Exception as e:                               # noqa: BLE001
        rec["node_reported"] = "not captured: %s" % e


def confirm(ws, rec, spent, created, timeout=90):
    """After an acceptance: the spent outpoint(s) must leave their address and the
    new outpoint(s) must appear. spent / created: [(address, txid, index)]."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        gone = all(not utxo_present(ws, a, t, i) for a, t, i in spent)
        there = all(utxo_present(ws, a, t, i) for a, t, i in created)
        if gone and there:
            rec["confirmed_in_utxo_set"] = True
            rec["confirmed_after_s"] = round(time.time() - t0, 1)
            measured_mass(ws, rec)
            print("          confirmed in the UTXO set after %.1f s" % (time.time() - t0))
            return True
        time.sleep(1.5)
    rec["confirmed_in_utxo_set"] = False
    print("          NOT confirmed in the UTXO set within %d s" % timeout)
    return False


def still_unspent(ws, rec, spent):
    """After a rejection: the outpoint must still be there."""
    ok = all(utxo_present(ws, a, t, i) for a, t, i in spent)
    rec["outpoint_still_unspent"] = ok
    print("          outpoint still unspent: %s" % ok)
    return ok


def write(name, obj):
    os.makedirs(OUT, exist_ok=True)
    p = os.path.join(OUT, name)
    with open(p, "w") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote %s" % os.path.relpath(p, ROOT))


def model_of(tx, in_amounts, in_spk_lens):
    """The wallet's mass model for a built transaction dict (MODELLED)."""
    ins = [(len(i["signatureScript"]) // 2, sl, am)
           for i, sl, am in zip(tx["inputs"], in_spk_lens, in_amounts)]
    outs = [(len(o["scriptPublicKey"]) // 2 - 2, o["value"]) for o in tx["outputs"]]
    fee = sum(in_amounts) - sum(o["value"] for o in tx["outputs"])
    budget = sum(i["computeBudget"] for i in tx["inputs"])
    r = masses_for(ins, outs, fee, budget)
    r["fee_sompi"] = fee
    return r
