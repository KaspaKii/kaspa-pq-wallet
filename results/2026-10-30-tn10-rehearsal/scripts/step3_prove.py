#!/usr/bin/env python3
"""Step 3, phase 1: the real 2-of-3 proof for a v1 vault spend, no submission.

`pq vault spend` proves and submits in one go. The merged two-input case has to
be submitted BEFORE the honest spend (afterwards the outpoint is gone and the
node would refuse it for a missing input, which proves nothing), so this runs
the same prover with the same environment and stops at the export.

The proof binds the vault's largest UTXO and two outputs: --pay KAS to the
funding wallet and the rest, less the fee, back to it as change.

  python3 results/2026-10-30-tn10-rehearsal/scripts/step3_prove.py \
      --vault <name> --pay 2 --fee 1

Copyright (c) 2026 KiiLabs.
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rh                                                    # noqa: E402
from rh import connect, fetch_utxos, kas                     # noqa: E402
from wallet import cli                                       # noqa: E402
from wallet.kaspa_address import address_to_script_pubkey    # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vault", required=True)
    ap.add_argument("--pay", required=True)
    ap.add_argument("--fee", default="1")
    ap.add_argument("--out", default="step3-prove.json")
    a = ap.parse_args()

    name, path, d = cli.find_vault(a.vault)
    _, _, my_addr = cli.funding_wallet()
    v_ver, v_spk = address_to_script_pubkey(my_addr)
    amt, fee = cli.amount(a.pay), cli.amount(a.fee)
    ws = connect(rh.NODE)
    try:
        us = fetch_utxos(ws, d["address"])
    finally:
        ws.close()
    if not us:
        raise SystemExit("vault %s is empty" % name)
    u = us[0]
    change = u["amount"] - amt - fee
    if change <= 0:
        raise SystemExit("no change left")
    print("vault %s: proving the spend of %s:%d (%s): pay %s, change %s, fee %s"
          % (name, u["txid"].hex(), u["index"], kas(u["amount"]), kas(amt), kas(change), kas(fee)))
    export = os.path.join(cli.PROVER, "proof-export", "rh-%s" % name)
    t0 = time.time()
    # The built binary directly, as `cargo run` would exec it: no build lock is
    # held while a twenty-minute proof runs, so other cargo commands are free.
    tail = cli.run(
        [os.path.join(cli.PROVER, "target", "release", "prove_vault_tn10")], cwd=cli.PROVER,
        env={"PQ_KEYDIR": "keys/tn10-vault", "PQ_EXPORT": os.path.relpath(export, cli.PROVER),
             "PQ_TXID": u["txid"].hex(), "PQ_INDEX": str(u["index"]),
             "PQ_AMOUNT": str(u["amount"]),
             "PQ_OUT0": "%d:%s:%d" % (v_ver, v_spk.hex(), amt),
             "PQ_OUT1": "%d:%s:%d" % (v_ver, v_spk.hex(), change)},
        label="prove")
    wall = time.time() - t0
    log = os.path.join(rh.OUT, "logs", "step3-prove.log")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, "w") as f:
        for line in tail:
            if re.search(r"seed|secret|mnemonic|private", line, re.I):
                continue
            f.write(line + "\n")
    sizes = {n: os.path.getsize(os.path.join(export, n)) for n in sorted(os.listdir(export))
             if n.endswith(".hex") or n.endswith(".json")}
    rec = {"step": "3, phase 1: v1 Path A proof", "vault": d["address"],
           "outpoint": "%s:%d" % (u["txid"].hex(), u["index"]), "input_sompi": u["amount"],
           "pay_sompi": amt, "change_sompi": change, "fee_sompi": fee,
           "wall_clock_s_including_cargo_start": round(wall, 1),
           "export_file_bytes_hex_chars": sizes, "export_dir": os.path.relpath(export, cli.ROOT)}
    rh.write(a.out, rec)


if __name__ == "__main__":
    main()
