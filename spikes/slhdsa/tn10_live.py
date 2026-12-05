#!/usr/bin/env python3
"""One live testnet-10 spend of the in-script SLH-DSA vault: 2-of-3,
SLH-DSA-SHA2-128s. Modelled on spikes/wots/tn10_live.py.

    .venv/bin/python3 spikes/slhdsa/tn10_live.py [--node ws://127.0.0.1:18210] [--record out.json]

TESTNET-10 ONLY. It refuses any node that is not a synced testnet-10 node.
Everything happens in this one process, and the vault keys exist only in
memory: three SLH-DSA keys come from os.urandom, are used to sign, and are
dropped. Nothing secret is written; the record holds public data only. The
funding wallet's own key is used by the main checkout's `./pq send`, which
loads and signs internally (its key lives under that checkout's
wallet/tn10/keys/); this script never reads it.

Steps: derive the P2SH vault address; fund it with 1 TN10 KAS, the smallest
round amount that clears this spend's fee floor (about 0.33 KAS,
transient-bound) and keeps its storage mass far below its fee mass; wait for
the UTXO; build a spend paying both outputs back to the funding wallet;
declare the compute budget from the model's script units and the fee from
the transaction's mass; submit a wrong-digit spend and a tampered-output
spend and record the node's rejections; submit the valid spend and confirm
its outputs with getUtxosByAddresses.

If the node rejects the valid spend, the script records the exact response
and stops: no retry with other parameters. If the process dies after
funding, the TN10 KAS stay in the vault: the Path B recovery preimage is
never stored.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _p in (HERE, ROOT, os.path.join(ROOT, "spikes", "wots")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import slhdsa as sd                            # noqa: E402
import slh_script as ss                        # noqa: E402
import gen_slh_fixture as gf                   # noqa: E402
from wallet import kaspa_address               # noqa: E402
from wallet import pqvault as pv               # noqa: E402
from wallet.tn10 import broker                 # noqa: E402
from wallet.tn10.sighash import spk_from_rpc, spk_to_rpc   # noqa: E402

FUNDING = "kaspatest:qrcaey5exvc4jfazc37ae6m9ynr4mjwmgcl7txspcsnj9medg6f8yj4ldlma8"
K, N, SIGNING = 2, 3, [0, 2]
FUND_KAS = "1"
OUT1_SOMPI = 30_000_000                     # second output, 0.3 TN10 KAS, also to the funder
BUDGET_CEILING = 400                        # above the modelled worst case for 2-of-3 (389)
TAMPER_BUDGET = BUDGET_CEILING              # so a tampered spend fails on the script, not the meter


def log(record, key, value):
    record[key] = value
    print("%-26s %s" % (key, json.dumps(value) if not isinstance(value, str) else value), flush=True)


def pq_binary():
    """The `pq` of the main checkout, which holds the TN10 funding wallet
    (the path the LMS run used). Found from git, not hard-coded."""
    common = subprocess.run(["git", "-C", ROOT, "rev-parse", "--path-format=absolute",
                             "--git-common-dir"], capture_output=True, text=True, check=True)
    return os.path.join(os.path.dirname(common.stdout.strip()), "pq")


def rpc_tx(unlock, txid_hex, index, budget, outputs):
    return {
        "version": 1,
        "inputs": [{
            "previousOutpoint": {"transactionId": txid_hex, "index": index},
            "signatureScript": unlock.hex(),
            "sequence": 0,
            "sigOpCount": 0,
            "computeBudget": budget,
            "verboseData": None,
        }],
        "outputs": [{"value": amt, "scriptPublicKey": spk_to_rpc(ver, spk),
                     "verboseData": None, "covenant": None} for ver, spk, amt in outputs],
        "lockTime": 0,
        "subnetworkId": "00" * 20,
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }


def try_submit(conn, tx):
    try:
        return True, broker.submit(conn, tx)
    except RuntimeError as e:
        return False, str(e)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--node", default=broker.DEFAULT_NODE)
    ap.add_argument("--record", default=None)
    a = ap.parse_args(argv)
    rec = {}
    conn = broker.connect(a.node)
    keys = []
    try:
        si = broker._rpc(conn, "getServerInfo", {})
        log(rec, "server_info", si)
        if si.get("networkId") != "testnet-10" or not si.get("isSynced"):
            raise SystemExit("refusing: node is not a synced testnet-10 node")

        # Keys and policy, in memory only.
        keys = [sd.SigningKey() for _ in range(N)]
        daa = int(si["virtualDaaScore"])
        pol = ss.Policy(K, [k.pk for k in keys], pv.sha256(os.urandom(32)), daa + 864_000)
        redeem = ss.redeem_script(pol)
        vault_spk, rhash = pv.p2sh_script_public_key(redeem)
        vault = kaspa_address.encode_p2sh_address(rhash, "testnet")
        log(rec, "policy", "SLH-DSA-SHA2-128s %d-of-%d, redeem %d B, Path B lock DAA %d"
            % (K, N, len(redeem), daa + 864_000))
        log(rec, "vault_address", vault)

        # Price the spend before funding: sizes do not depend on the signature.
        fver, fspk = kaspa_address.address_to_script_pubkey(FUNDING)
        sig_len = len(ss.unlock_script(redeem, [(s, bytes(sd.SHA2_128S.sig_bytes)) for s in SIGNING]))
        in_amt = int(FUND_KAS) * pv.SOMPI_PER_KAS
        probe = pv.transaction_masses(1, [(sig_len, len(vault_spk), in_amt)],
                                      [(len(fspk), in_amt // 3), (len(fspk), OUT1_SOMPI)],
                                      budget_units=BUDGET_CEILING)
        floor_fee = pv.min_relay_fee_sompi(probe["normalized"])
        fee = -(-floor_fee * 11 // 10 // 1000) * 1000          # +10%, rounded up to 1,000 sompi
        log(rec, "priced_before_funding", {"unlock_bytes": sig_len, "masses_at_ceiling": probe,
                                           "floor_fee_sompi": floor_fee, "fee_sompi": fee})
        if in_amt - fee - OUT1_SOMPI <= 0:
            raise SystemExit("funding amount does not cover the fee")

        # Fund it from the funding wallet; ./pq signs, this process never sees that key.
        out = subprocess.run([pq_binary(), "send", vault, FUND_KAS, "-y"],
                             capture_output=True, text=True, timeout=180)
        sent = [ln.split()[-1] for ln in out.stdout.splitlines() if ln.startswith("sent")]
        log(rec, "funding_pq_output", [ln for ln in out.stdout.splitlines() if ln.strip()])
        if out.returncode != 0 or not sent:
            raise SystemExit("pq send failed: %s %s" % (out.stdout, out.stderr))
        fund_txid = sent[0]
        log(rec, "funding_txid", fund_txid)

        utxo = None
        for _ in range(150):
            for e in broker.get_utxo_for_address(conn, vault):
                if e["outpoint"]["transactionId"] == fund_txid:
                    utxo = e
            if utxo:
                break
            time.sleep(2)
        if not utxo:
            raise SystemExit("funding UTXO did not appear within 5 minutes")
        ue = utxo["utxoEntry"]
        index, in_amt = int(utxo["outpoint"]["index"]), int(ue["amount"])
        if spk_from_rpc(ue["scriptPublicKey"]) != (0, vault_spk):
            raise SystemExit("vault UTXO script does not match the redeem")
        log(rec, "vault_utxo", {"outpoint": "%s:%d" % (fund_txid, index), "amount": in_amt,
                                "block_daa_score": int(ue.get("blockDaaScore", 0))})

        outputs = [(fver, fspk, in_amt - fee - OUT1_SOMPI), (fver, fspk, OUT1_SOMPI)]

        # Sign: two of the three keys. No state to advance.
        txid = bytes.fromhex(fund_txid)
        m = pol.message(txid, index, in_amt, outputs)
        t0 = time.time()
        entries = [(s, keys[s].sign(m)) for s in SIGNING]
        sign_seconds = round(time.time() - t0, 2)
        unlock = ss.unlock_script(redeem, entries)
        assert len(unlock) == sig_len

        ctx = ss.TxContext(txid, index, in_amt, outputs)
        units = ss.run_p2sh(ctx, redeem, unlock).units
        budget = ss.covering_budget(units)
        masses, min_fee = pv.gate_spend(
            1, [(len(unlock), len(vault_spk), in_amt)],
            [(len(spk), amt) for _, spk, amt in outputs], fee, budget_units=budget)
        log(rec, "spend_shape", {"unlock_bytes": len(unlock), "redeem_bytes": len(redeem),
                                 "model_script_units": units, "compute_budget": budget,
                                 "masses_modelled": masses, "fee_sompi": fee,
                                 "min_relay_fee_sompi": min_fee,
                                 "outputs_sompi": [amt for _, _, amt in outputs],
                                 "signing_seconds_two_signatures": sign_seconds})

        # Tampered 1: one layer-0 WOTS+ chain value advanced a step (a wrong digit).
        s0, sig0 = entries[0]
        bad = ss.unlock_script(redeem, [(s0, gf.wrong_digit(keys[s0].pk, m, sig0))] + entries[1:])
        ok, res = try_submit(conn, rpc_tx(bad, fund_txid, index, TAMPER_BUDGET, outputs))
        log(rec, "tampered_wrong_digit", {"accepted": ok, "node_response": res})
        if ok:
            raise SystemExit("a wrong-digit spend was ACCEPTED")

        # Tampered 2: the valid unlock, output 0 one sompi lower (fee one higher).
        tout = [outputs[0][:2] + (outputs[0][2] - 1,), outputs[1]]
        ok, res = try_submit(conn, rpc_tx(unlock, fund_txid, index, TAMPER_BUDGET, tout))
        log(rec, "tampered_output", {"accepted": ok, "node_response": res})
        if ok:
            raise SystemExit("a tampered-output spend was ACCEPTED")

        # The valid spend. A rejection is a result: record it and stop.
        ok, res = try_submit(conn, rpc_tx(unlock, fund_txid, index, budget, outputs))
        log(rec, "valid_spend", {"accepted": ok, "node_response": res})
        if not ok:
            raise SystemExit("the valid spend was rejected; recorded, stopping")
        spend_txid = res
        try:
            me = broker._rpc(conn, "getMempoolEntry", {"transactionId": spend_txid,
                                                       "includeOrphanPool": False,
                                                       "filterTransactionPool": False})
            entry = me.get("mempoolEntry", me)
            log(rec, "mempool_entry", {"fee": entry.get("fee"), "isOrphan": entry.get("isOrphan"),
                                       "mass": (entry.get("transaction") or {}).get("mass"),
                                       "verboseData": (entry.get("transaction") or {}).get("verboseData")})
        except RuntimeError as e:
            log(rec, "mempool_entry", "not in mempool when queried: %s" % e)

        got = []
        for _ in range(150):
            got = [e for e in broker.get_utxo_for_address(conn, FUNDING)
                   if e["outpoint"]["transactionId"] == spend_txid]
            if len(got) == 2:
                break
            time.sleep(2)
        log(rec, "spend_outputs_in_utxo_set", sorted(
            [{"index": int(e["outpoint"]["index"]), "amount": int(e["utxoEntry"]["amount"]),
              "block_daa_score": int(e["utxoEntry"].get("blockDaaScore", 0))} for e in got],
            key=lambda d: d["index"]))
        log(rec, "vault_utxos_after", len(broker.get_utxo_for_address(conn, vault)))
    finally:
        for k in keys:
            k.drop_secrets()
        conn.close()
        if a.record:
            with open(a.record, "w") as f:
                json.dump(rec, f, indent=1)
                f.write("\n")


if __name__ == "__main__":
    main(sys.argv[1:])
