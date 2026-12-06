#!/usr/bin/env python3
"""TN10 funding wallet: build, sign and broadcast a P2PK spend.

TESTNET-10 ONLY. This is the tool that moves test coin from the throwaway
funding key into a vault address so the on-chain anchor has something to
spend. It is deliberately separate from the vault spend path, which is
KEYLESS and never touches this module.

The signature hashing in wallet/tn10/sighash.py is pinned against the real
rusty-kaspa implementation by wallet/conformance/sighash_conformance.rs for
both transaction versions.

  python3 -m wallet.tn10.fund --balance
  python3 -m wallet.tn10.fund --to kaspatest:... --amount 10000000000 [--submit]
  python3 -m wallet.tn10.fund --to kaspatest:... --sweep [--submit]

Without --submit everything is built and signed but nothing is broadcast.

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv                                    # noqa: E402
from wallet.kaspa_address import address_to_script_pubkey            # noqa: E402
from wallet.tn10 import keytool, sighash as sh                       # noqa: E402
from wallet.tn10.broker import connect, _rpc                         # noqa: E402

DEFAULT_NODE = "ws://127.0.0.1:18210"
DEFAULT_KEY = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "keys", "tn10-funding.testnet-only.json")
DEFAULT_FEE = 1_000_000          # 0.01 TN10 KAS: far above min relay, still trivial
SOMPI = 100_000_000

# Not a consensus rule: an economics floor. KIP-9 storage mass is dominated by
# the SMALLEST output, so a small change output can cost more in fee than it is
# worth and can even push the transaction past the block storage limit. Below
# this, change is folded into the fee instead of created. (WC-RT-30.)
CHANGE_FLOOR = 50_000_000        # 0.5 KAS


def kas(sompi):
    return "%.8f KAS" % (sompi / SOMPI)


def fetch_utxos(ws, address):
    res = _rpc(ws, "getUtxosByAddresses", {"addresses": [address]})
    entries = res.get("entries", res) if isinstance(res, dict) else res
    out = []
    for e in entries or []:
        op, ue = e["outpoint"], e["utxoEntry"]
        spk_ver, spk_script = sh.spk_from_rpc(ue["scriptPublicKey"])
        out.append({
            "txid": bytes.fromhex(op["transactionId"]),
            "index": int(op["index"]),
            "amount": int(ue["amount"]),
            "spk_version": spk_ver,
            "spk_script": spk_script,
            "daa": int(ue.get("blockDaaScore", 0)),
            "is_coinbase": bool(ue.get("isCoinbase", False)),
            # A covenant UTXO (a token) names its covenant; plain KAS is None.
            "covenant_id": (bytes.fromhex(ue["covenantId"])
                            if ue.get("covenantId") else None),
        })
    out.sort(key=lambda u: -u["amount"])
    return out


def spendable(utxos, virtual_daa, coinbase_maturity=100):
    """Coinbase outputs are not spendable until they mature. Including one
    makes the whole transaction rejected, and the error does not say which
    input was the problem (WC-RT-32)."""
    ready, held = [], []
    for u in utxos:
        if u["is_coinbase"] and virtual_daa - u["daa"] < coinbase_maturity:
            held.append(u)
        else:
            ready.append(u)
    return ready, held


def select(utxos, needed):
    """Largest-first, fewest inputs. Each extra input costs mass and a signature."""
    chosen, total = [], 0
    for u in utxos:
        chosen.append(u)
        total += u["amount"]
        if total >= needed:
            return chosen, total
    raise SystemExit("insufficient funds: have %s, need %s" % (kas(total), kas(needed)))


def build_signed(secret, our_spk, chosen, outputs, fee):
    """outputs: list of (script_bytes, spk_version, value[, covenant]), where
    covenant is (authorizing_input, covenant_id32) or None. The covenant is
    signed (v1 sighash) and sent (to_rpc) as given. Returns a signed Tx.

    Everything is re-checked here, at the last point before a signature
    exists. WC-RT-30: this builder used to sign and broadcast with no mass or
    fee check of any kind, which made a zero-value output, a negative fee and
    an unminable dust change output all reachable from the documented CLI."""
    total_in = sum(u["amount"] for u in chosen)
    outputs = [tuple(o) + (None,) * (4 - len(o)) for o in outputs]
    total_out = sum(o[2] for o in outputs)
    if any(o[2] <= 0 for o in outputs):
        raise SystemExit("refusing to create a zero or negative output")
    if fee <= 0:
        raise SystemExit("refusing to build a transaction with a non-positive fee")
    if total_in - total_out != fee:
        raise SystemExit("inputs minus outputs (%d) does not equal the stated fee (%d)"
                         % (total_in - total_out, fee))
    try:
        masses, min_fee = pv.gate_spend(
            1, [(66, len(u["spk_script"]), u["amount"]) for u in chosen],
            [(len(script), v, cov is not None) for script, _, v, cov in outputs],
            fee, budget_units=sh.COMPUTE_BUDGET_PER_SIG_OP)
    except ValueError as e:
        raise SystemExit("local gate refused this transaction: %s" % e)
    print("mass:     size %d B, compute %d, transient %d, storage %d, min fee %d"
          % (masses["size"], masses["compute"], masses["transient"],
             masses["storage"], min_fee))
    tx = sh.Tx(
        version=1,
        inputs=[sh.Input(u["txid"], u["index"], sequence=0,
                         compute_budget=sh.COMPUTE_BUDGET_PER_SIG_OP) for u in chosen],
        outputs=[sh.Output(v, script, spk_ver, covenant=cov)
                 for (script, spk_ver, v, cov) in outputs],
    )
    utxos = [sh.Utxo(u["amount"], u["spk_script"], u["spk_version"]) for u in chosen]
    for i, u in enumerate(chosen):
        if u["spk_script"] != our_spk:
            raise SystemExit("input %d is not ours; refusing to sign" % i)
        if u.get("covenant_id"):
            raise SystemExit("input %d is a covenant UTXO; a P2PK signature does not "
                             "spend it" % i)
        tx.inputs[i].signature_script = sh.sign_input_p2pk(tx, i, utxos, secret)
    return tx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", default=DEFAULT_KEY)
    ap.add_argument("--node", default=DEFAULT_NODE)
    ap.add_argument("--to", help="destination address")
    ap.add_argument("--amount", type=int, help="sompi to send")
    ap.add_argument("--sweep", action="store_true", help="send everything minus the fee")
    ap.add_argument("--fee", type=int, default=DEFAULT_FEE)
    ap.add_argument("--balance", action="store_true")
    ap.add_argument("--submit", action="store_true")
    a = ap.parse_args()

    secret, pubkey, address = keytool.load(a.key)
    our_ver, our_spk = address_to_script_pubkey(address)
    print("wallet:   %s" % address)

    ws = connect(a.node)
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
        utxos, immature = spendable(fetch_utxos(ws, address), daa)
        if immature:
            print("skipping %d immature coinbase UTXO(s)" % len(immature))
        total = sum(u["amount"] for u in utxos)
        print("balance:  %s across %d UTXO(s)" % (kas(total), len(utxos)))
        if a.balance or not a.to:
            for u in utxos:
                print("  %s:%d  %s  daa %d" % (u["txid"].hex(), u["index"],
                                               kas(u["amount"]), u["daa"]))
            return

        dest_ver, dest_spk = address_to_script_pubkey(a.to)
        if a.fee <= 0:
            raise SystemExit("--fee must be positive")
        if a.sweep:
            chosen, got = utxos, total
            amount = got - a.fee
            if amount <= 0:
                raise SystemExit("fee exceeds balance")
            outputs = [(dest_spk, dest_ver, amount)]
        else:
            if a.amount is None:
                raise SystemExit("--amount or --sweep required with --to")
            if a.amount <= 0:
                raise SystemExit("--amount must be positive")
            chosen, got = select(utxos, a.amount + a.fee)
            outputs = [(dest_spk, dest_ver, a.amount)]
            change = got - a.amount - a.fee
            if change >= CHANGE_FLOOR:
                outputs.append((our_spk, our_ver, change))
            elif change > 0:
                print("change of %s is below the %s floor; folding it into the "
                      "fee rather than creating a UTXO that costs more in "
                      "storage mass than it holds" % (kas(change), kas(CHANGE_FLOOR)))
                a.fee += change

        tx = build_signed(secret, our_spk, chosen, outputs, a.fee)
        rpc_tx = sh.to_rpc(tx)
        spent = sum(o[2] for o in outputs)
        print("inputs:   %d (%s)" % (len(chosen), kas(got)))
        for script, ver, v in outputs:
            print("output:   %s -> %s" % (kas(v), script.hex()))
        print("fee:      %s" % kas(got - spent))
        print("sig len:  %d B" % len(tx.inputs[0].signature_script))

        if not a.submit:
            print("\nDRY RUN. Pass --submit to broadcast.")
            print(json.dumps(rpc_tx)[:400] + " ...")
            return
        res = _rpc(ws, "submitTransaction", {"transaction": rpc_tx, "allowOrphan": False})
        print("SUBMITTED: %s" % json.dumps(res))
    finally:
        ws.close()


if __name__ == "__main__":
    main()
