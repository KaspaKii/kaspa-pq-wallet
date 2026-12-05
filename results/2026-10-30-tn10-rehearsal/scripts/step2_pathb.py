#!/usr/bin/env python3
"""Step 2: the bound v1 Path B at its horizon, three recoveries.

  1. a third-party redirect: the preimage, any other destination   (expect rejected)
  2. the pinned destination with a fee one sompi over the cap      (expect rejected)
  3. the pinned destination at the maximum fee                     (expect accepted)

The recovery tool (wallet/tn10/recover.py) refuses 1 and 2 locally, by design,
before the preimage is used. Here the transaction is built from the same pieces
and handed to the node directly. A rejected transaction is never relayed, so the
preimage stays on this node; case 3 is the honest recovery and does publish it.

  python3 results/2026-10-30-tn10-rehearsal/scripts/step2_pathb.py \
      --descriptor <vault descriptor> --funding-txid <txid>

Copyright (c) 2026 KiiLabs.
"""
import argparse
import binascii
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rh                                                    # noqa: E402
from rh import pv, connect, _rpc, fetch_utxos, kas           # noqa: E402
from wallet import kaspa_address                             # noqa: E402
from wallet.kaspa_address import address_to_script_pubkey    # noqa: E402
from wallet.tn10 import sighash as sh, recover               # noqa: E402
from wallet.tn10.vault_params import params_from             # noqa: E402


def raw_recovery(desc, utxo, dest_ver, dest_script, amount):
    """The recovery transaction exactly as recover.build lays it out, without
    its local refusals."""
    p = params_from(desc)
    redeem = pv.redeem_script(p)
    unlock = pv.unlock_script_path_b(binascii.unhexlify(desc["recovery_secret_hex"]), redeem)
    tx = {
        "version": 1,
        "inputs": [{"previousOutpoint": {"transactionId": utxo["txid"].hex(), "index": utxo["index"]},
                    "signatureScript": unlock.hex(), "sequence": 0, "sigOpCount": 0,
                    "computeBudget": recover.RECOVERY_COMPUTE_BUDGET, "verboseData": None}],
        "outputs": [{"value": amount, "scriptPublicKey": sh.spk_to_rpc(dest_ver, dest_script),
                     "verboseData": None, "covenant": None}],
        "lockTime": p.recovery_lock_time, "subnetworkId": "00" * 20, "gas": 0,
        "payload": "", "mass": 0, "verboseData": None}
    model = rh.masses_for([(len(unlock), len(utxo["spk_script"]), utxo["amount"])],
                          [(len(dest_script), amount)], utxo["amount"] - amount,
                          recover.RECOVERY_COMPUTE_BUDGET)
    model["unlock_bytes"] = len(unlock)
    return tx, model


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--descriptor", required=True)
    ap.add_argument("--funding-txid", default="")
    ap.add_argument("--out", default="step2-pathb.json")
    a = ap.parse_args()

    desc = json.load(open(a.descriptor))
    p = params_from(desc)
    vault = desc["address"]
    pinned = desc["recovery_address"]
    cap = p.recovery_max_fee
    lock = p.recovery_lock_time
    ws = connect(rh.NODE)
    record = {"step": "2: v1 bound Path B on TN10", "vault_address": vault,
              "pinned_recovery_address": pinned, "recovery_max_fee_sompi": cap,
              "recovery_lock_daa": lock, "funding_txid": a.funding_txid,
              "descriptor_fields_used": "address, recovery_address, recovery_lock_daa, "
                                        "recovery_max_fee (no secret is recorded)",
              "cases": []}
    try:
        while True:
            d = rh.daa(ws)
            if d > lock + 2:
                break
            print("virtual DAA %d, horizon %d: %d to go" % (d, lock, lock - d))
            time.sleep(min(30, max(1, (lock - d) / 11)))
        utxos = fetch_utxos(ws, vault)
        if len(utxos) != 1:
            raise SystemExit("expected exactly one UTXO at the vault, found %d" % len(utxos))
        u = utxos[0]
        record["vault_utxo"] = {"outpoint": "%s:%d" % (u["txid"].hex(), u["index"]),
                                "amount_sompi": u["amount"]}
        record["daa_when_horizon_checked"] = d
        spent = [(vault, u["txid"].hex(), u["index"])]
        print("vault %s holds %s at %s:%d" % (vault, kas(u["amount"]), u["txid"].hex(), u["index"]))

        pv_ver, pv_script = address_to_script_pubkey(pinned)

        # 1. third-party redirect: a P2SH of a hash nobody holds a script for, at an
        # ordinary 0.01 KAS fee. Keyless: no address here is anyone's.
        third = kaspa_address.encode_p2sh_address(
            hashlib.sha256(b"tn10-rehearsal-third-party-redirect").digest(), "testnet")
        t_ver, t_script = address_to_script_pubkey(third)
        fee1 = 1_000_000
        tx, model = raw_recovery(desc, u, t_ver, t_script, u["amount"] - fee1)
        rec = rh.submit(ws, tx, "1. third-party redirect (fee 0.01 KAS)", "rejected")
        rec.update(destination=third, fee_sompi=fee1, **model)
        rh.still_unspent(ws, rec, spent)
        record["cases"].append(rec)

        # 2. pinned destination, fee = cap + 1
        tx, model = raw_recovery(desc, u, pv_ver, pv_script, u["amount"] - (cap + 1))
        rec = rh.submit(ws, tx, "2. pinned destination, fee = cap + 1 sompi", "rejected")
        rec.update(destination=pinned, fee_sompi=cap + 1, **model)
        rh.still_unspent(ws, rec, spent)
        record["cases"].append(rec)

        # 3. the honest recovery at the maximum fee, built by the recovery tool itself
        tx, meta = recover.build(desc, u, pinned, cap)
        rec = rh.submit(ws, tx, "3. honest recovery, fee = cap (maximum)", "accepted")
        rec.update(destination=pinned, fee_sompi=cap,
                   model={"model": meta["masses"], "model_min_fee": meta["min_relay_fee"]},
                   unlock_bytes=meta["unlock_bytes"], redeem_bytes=meta["redeem_bytes"])
        if rec["result"] == "ACCEPTED":
            rh.confirm(ws, rec, spent, [(pinned, rec["txid"], 0)])
        record["cases"].append(rec)
    finally:
        ws.close()
    record["all_as_expected"] = all(c["as_expected"] for c in record["cases"]) and \
        record["cases"][-1].get("confirmed_in_utxo_set", False)
    rh.write(a.out, record)


if __name__ == "__main__":
    main()
