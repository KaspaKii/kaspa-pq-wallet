#!/usr/bin/env python3
"""Path B recovery: spend a vault with the preimage and the timelock, no zk.

This is the escape hatch, and it is the reason the vault design keeps the zk
toolchain off the funds-safety critical path. If the consensus verifier ever
stops accepting the receipts a funded vault was built around, Path A dies and
this is the only way out. An escape hatch that has never been exercised is a
claim, not a hatch, so this module exists to exercise it for real.

It needs no proof, no prover and no network beyond a node: the redeem script's
else branch checks a 32-byte preimage against the committed hash and enforces
an absolute DAA timelock. On a bound vault (WC-RT-65) it also pins the single
output to the recovery destination and caps the fee, so --to defaults to that
destination and anything else is refused before the preimage is used.

  python3 -m wallet.tn10.recover --descriptor <file> [--to <address>] [--submit]

Copyright (c) 2026 KiiLabs.
"""
import argparse
import binascii
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from wallet import pqvault as pv                                  # noqa: E402
from wallet.kaspa_address import address_to_script_pubkey         # noqa: E402
from wallet.tn10 import sighash as sh                             # noqa: E402
from wallet.tn10.broker import connect, _rpc                      # noqa: E402
from wallet.tn10.fund import fetch_utxos, kas                     # noqa: E402
from wallet.tn10.vault_params import params_from                  # noqa: E402

# Path B runs no zk opcode. The declared budget only has to cover ordinary
# script units, most of which the free per-input allowance already covers.
RECOVERY_COMPUTE_BUDGET = 10


def build(desc, utxo, dest_address, fee):
    if not desc.get("recovery_secret_hex"):
        # X12: a descriptor restored without its secret ended in KeyError
        raise SystemExit("this descriptor holds no recovery secret. Rebuild it from "
                         "the shares with:  python3 -m wallet.tn10.custody rebuild "
                         "--shares <files> --into <descriptor>")
    p = params_from(desc)
    redeem = pv.redeem_script(p)
    # WC-RT-33: re-derive rather than trust. A descriptor missing its
    # script_variant defaults to the legacy shape, which yields a different
    # redeem script and a P2SH that is not the funded one. Without this check
    # the tool builds, gates, prints a clean summary, broadcasts an
    # unspendable transaction, and reveals the recovery preimage while doing
    # it. The preimage is single-use in spirit: burning it for nothing is the
    # worst outcome here, worse than failing loudly.
    from wallet import kaspa_address
    _, h = pv.p2sh_script_public_key(redeem)
    derived = kaspa_address.encode_p2sh_address(h, desc.get("network", "testnet"))
    if derived != desc["address"]:
        raise SystemExit("re-derived vault address %s != the descriptor's %s"
                         % (derived, desc["address"]))
    spk = pv.p2sh_script_public_key(redeem)[0]
    if utxo["spk_script"] != spk:
        raise SystemExit("this UTXO is not locked by the descriptor's redeem script")
    dest_ver, dest_spk = address_to_script_pubkey(dest_address)
    amount = utxo["amount"] - fee
    if amount <= 0:
        raise SystemExit("fee exceeds the vault balance")
    # WC-RT-65: a bound Path B pays one pinned destination with a capped fee.
    # Check that here, before the preimage goes anywhere: a transaction the
    # script refuses still publishes the preimage.
    try:
        bound = pv.check_recovery_spend(
            p, utxo["amount"], [(pv.spk_to_bytes(dest_ver, dest_spk), amount)])
    except ValueError as e:
        raise SystemExit("refusing before the preimage is used: %s" % e)
    if not bound:
        print("WARNING: this vault's Path B binds no output (WC-RT-65). Once this "
              "transaction is broadcast, anyone who sees the preimage can spend the "
              "same outpoint to themselves. Roll the vault while Path A works.")

    preimage = binascii.unhexlify(desc["recovery_secret_hex"])
    if pv.sha256(preimage) != p.recovery_hash:
        raise SystemExit("descriptor preimage does not match its own recovery hash")
    unlock = pv.unlock_script_path_b(preimage, redeem)

    try:
        masses, min_fee = pv.gate_spend(
            1, [(len(unlock), len(utxo["spk_script"]), utxo["amount"])],
            [(len(dest_spk), amount)], fee, budget_units=RECOVERY_COMPUTE_BUDGET)
    except ValueError as e:
        raise SystemExit("recovery transaction rejected by the local gate: %s" % e)

    tx = {
        "version": 1,
        "inputs": [{
            "previousOutpoint": {"transactionId": utxo["txid"].hex(), "index": utxo["index"]},
            "signatureScript": unlock.hex(),
            "sequence": 0,
            "sigOpCount": 0,
            "computeBudget": RECOVERY_COMPUTE_BUDGET,
            "verboseData": None,
        }],
        "outputs": [{
            "value": amount,
            "scriptPublicKey": sh.spk_to_rpc(dest_ver, dest_spk),
            "verboseData": None, "covenant": None,
        }],
        # The absolute horizon the redeem script enforces. Consensus will not
        # accept the transaction until the DAA score reaches it, so this is
        # also what makes the "too early" case fail at the node rather than
        # only inside the script.
        "lockTime": p.recovery_lock_time,
        "subnetworkId": "00" * 20,
        "gas": 0,
        "payload": "",
        "mass": 0,
        "verboseData": None,
    }
    meta = {"amount": amount, "fee": fee, "size": masses["size"], "masses": masses,
            "min_relay_fee": min_fee, "unlock_bytes": len(unlock),
            "lock_time": p.recovery_lock_time, "redeem_bytes": len(redeem)}
    return tx, meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--descriptor", required=True)
    ap.add_argument("--to", help="destination; a bound vault pays only its pinned "
                                 "recovery address, which is the default")
    ap.add_argument("--node", default="ws://127.0.0.1:18210")
    ap.add_argument("--fee", type=int, default=1_000_000)
    ap.add_argument("--submit", action="store_true")
    ap.add_argument("--replace", action="store_true",
                    help="submit as a replacement (RBF) of a recovery already in the "
                         "mempool, to raise its fee; plain submits refuse a double "
                         "spend. A bound vault caps the fee in its script")
    a = ap.parse_args()

    desc = json.load(open(a.descriptor))
    a.to = a.to or desc.get("recovery_address")
    if not a.to:
        raise SystemExit("this vault's Path B is unbound: pass --to")
    ws = connect(a.node)
    try:
        daa = int(_rpc(ws, "getBlockDagInfo", {})["virtualDaaScore"])
        utxos = fetch_utxos(ws, desc["address"])
        print("vault:        %s" % desc["address"])
        print("virtual DAA:  %d" % daa)
        print("recovery at:  %d (%s)"
              % (desc["recovery_lock_daa"],
                 "reached" if daa >= desc["recovery_lock_daa"]
                 else "%d to go, about %.1f min" % (desc["recovery_lock_daa"] - daa,
                                                    (desc["recovery_lock_daa"] - daa) / 11.6 / 60)))
        if not utxos:
            raise SystemExit("no UTXO at the vault address")
        if len(utxos) > 1:
            print("NOTE: %d UTXOs at this address; this tool recovers the "
                  "largest only, so re-run until the address is empty" % len(utxos))
        u = utxos[0]
        print("utxo:         %s:%d  %s" % (u["txid"].hex(), u["index"], kas(u["amount"])))
        if a.submit and daa <= desc["recovery_lock_daa"]:
            raise SystemExit(
                "the horizon has not been reached (%d to go); consensus would "
                "reject this as not-finalized. Re-run after DAA %d."
                % (desc["recovery_lock_daa"] - daa + 1, desc["recovery_lock_daa"] + 1))

        tx, meta = build(desc, u, a.to, a.fee)
        m = meta["masses"]
        print("recovery tx:  %s out, fee %d (min relay %d), unlock %d B, lockTime %d"
              % (kas(meta["amount"]), meta["fee"], meta["min_relay_fee"],
                 meta["unlock_bytes"], meta["lock_time"]))
        print("mass:         size %d B, compute %d, transient %d, storage %d, normalized %d"
              % (meta["size"], m["compute"], m["transient"], m["storage"], m["normalized"]))

        if not a.submit:
            print("\nDRY RUN. Pass --submit to broadcast.")
            return
        try:
            if a.replace:
                res = _rpc(ws, "submitTransactionReplacement", {"transaction": tx})
            else:
                res = _rpc(ws, "submitTransaction", {"transaction": tx, "allowOrphan": False})
            print("SUBMITTED: %s" % json.dumps(res))
        except RuntimeError as e:
            print("REJECTED: %s" % e)
            raise SystemExit(1)
    finally:
        ws.close()


if __name__ == "__main__":
    main()
