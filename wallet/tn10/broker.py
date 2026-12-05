#!/usr/bin/env python3
"""Anchor broker: query the vault UTXO and submit the keyless Path A spend to
a Kaspa node over wRPC (JSON encoding). Ours, no external app.

Transport: Kaspa wRPC JSON. Start the node with the JSON listener enabled
(it is NOT on by default):

    kaspad --testnet --netsuffix=10 --utxoindex --rpclisten-json=default
    # testnet JSON wRPC default port: 18210  ->  ws://127.0.0.1:18210

Envelope (workflow-rpc): request  {"id":N,"method":M,"params":P}
                         response {"id":N,"params":R} | {"id":N,"error":E}

Dependency: `websockets` (pip install websockets). The pure transaction
builder in build_spend.py needs no network and is unit-tested; this module is
the thin live layer, to be verified on the first funded run (see RUNBOOK-TN10).

    python3 -m wallet.tn10.broker <export_dir> [--node ws://127.0.0.1:18210] \
        [--address kaspatest:...] [--submit]

Without --submit it is a DRY RUN: derive the vault address, look up its UTXO
(if the node is reachable), build the spend tx, and print it. --submit also
broadcasts. No keys are ever handled.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import sys

from wallet import pqvault as pv
from wallet.tn10 import build_spend as bs

DEFAULT_NODE = "ws://127.0.0.1:18210"  # testnet-10 JSON wRPC


def _rpc(ws, method, params, _id=[0]):
    _id[0] += 1
    ws.send(json.dumps({"id": _id[0], "method": method, "params": params}))
    resp = json.loads(ws.recv())
    if resp.get("error"):
        raise RuntimeError("%s error: %s" % (method, resp["error"]))
    return resp.get("params", resp.get("result"))


def connect(node):
    try:
        from websockets.sync.client import connect as ws_connect
    except Exception as e:  # pragma: no cover
        raise SystemExit("needs `websockets` (pip install websockets): %s" % e)
    return ws_connect(node, max_size=8 * 1024 * 1024)


def get_utxo_for_address(ws, address):
    res = _rpc(ws, "getUtxosByAddresses", {"addresses": [address]})
    entries = res.get("entries", res) if isinstance(res, dict) else res
    return entries or []


def submit(ws, tx, allow_orphan=False):
    res = _rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": allow_orphan})
    return res.get("transactionId", res) if isinstance(res, dict) else res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("export_dir")
    ap.add_argument("--node", default=DEFAULT_NODE)
    ap.add_argument("--address", default=None, help="vault address (else derived)")
    ap.add_argument("--network", default="testnet")
    ap.add_argument("--submit", action="store_true")
    ap.add_argument("--descriptor", default=None,
                    help="pinned vault descriptor (wallet/tn10/vault_params.py); "
                         "REQUIRED for a real spend, since the redeem script "
                         "commits to the recovery params it records")
    a = ap.parse_args()

    if a.descriptor:
        desc = json.load(open(a.descriptor))
        params, ctx = bs.build_vault_params_from_descriptor(a.export_dir, desc)
    else:
        print("WARNING: no --descriptor; using PLACEHOLDER recovery params, so")
        print("         the derived address will not match a real funded vault.")
        params, ctx = bs.build_vault_params(a.export_dir)
    address = a.address or pv.vault_address(params, a.network)
    print("vault address:  %s" % address)

    utxo_amount = None
    try:
        ws = connect(a.node)
        try:
            utxos = get_utxo_for_address(ws, address)
            print("UTXOs found:    %d" % len(utxos))
            if utxos:
                u = utxos[0]
                ue = u.get("utxoEntry", u)
                utxo_amount = int(ue.get("amount", 0)) or None
                print("  outpoint:     %s" % json.dumps(u.get("outpoint", {})))
                print("  amount:       %s sompi" % utxo_amount)
        finally:
            ws.close()
    except SystemExit:
        raise
    except Exception as e:
        print("node not reachable (%s) -> dry run without UTXO lookup" % e)

    tx, meta = bs.build_spend_tx(a.export_dir, params, ctx, utxo_amount=utxo_amount)
    m = meta["masses"]
    print("built spend:    fee %d sompi (min relay %d), sig %d B, compute_budget %d"
          % (meta["fee_sompi"], meta["min_relay_fee_sompi"],
             meta["sig_script_bytes"], meta["compute_budget"]))
    print("mass:           size %d B, compute %d/%d, transient %d/%d, storage %d/%d, normalized %d"
          % (meta["size_bytes"], m["compute"], pv.BLOCK_COMPUTE_LIMIT,
             m["transient"], pv.BLOCK_TRANSIENT_LIMIT,
             m["storage"], pv.BLOCK_STORAGE_LIMIT, m["normalized"]))

    if a.submit:
        ws = connect(a.node)
        try:
            txid = submit(ws, tx)
            print("SUBMITTED txid: %s" % txid)
        finally:
            ws.close()
    else:
        print("dry run (pass --submit to broadcast). Note: the spend's outputs")
        print("must match the proof's bound context, and the vault UTXO must be")
        print("funded first. See docs/RUNBOOK-TN10.md.")


if __name__ == "__main__":
    main()
